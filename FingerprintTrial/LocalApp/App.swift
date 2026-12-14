import SwiftUI
import AppKit
import Darwin

func readPipeChunk(_ file: FileHandle) -> Data {
    return file.availableData
}

struct Event: Decodable { let kind: String; let message: String }
struct Verdict {
    var completion: Event?
    var sawReady = false
    mutating func take(_ event: Event) {
        if event.kind == "ready" && completion == nil { sawReady = true; return }
        guard ["match", "noMatch", "error"].contains(event.kind) else { return }
        if completion != nil {
            completion = Event(kind: "error", message: "读头回报不一致。本次未通过。")
        } else { completion = event }
    }
    func approved(_ code: Int32, _ mode: String) -> Bool {
        return code == 0 && mode == "verify" && sawReady && completion?.kind == "match"
    }
}

let runtimePath = FileManager.default.homeDirectoryForCurrentUser
    .appendingPathComponent("Library/Application Support/ClevoFingerprintTrial/Reader-v2", isDirectory: true)

enum LocalAction: String, CaseIterable, Identifiable {
    case calculator = "计算器"
    case textEdit = "文本编辑"
    var id: Self { self }
    var path: String {
        switch self {
        case .calculator: return "/System/Applications/Calculator.app"
        case .textEdit: return "/System/Applications/TextEdit.app"
        }
    }
}

final class Model: ObservableObject {
    @Published var status = "使用本机已有的加密模板。不会创建或修改模板。"
    @Published var mode = ""
    @Published var ready = false
    private var child: Process?
    private var input: FileHandle?
    private var runID = UUID()
    private var expired: DispatchWorkItem?
    private var confirmed = false

    var templateExists: Bool {
        let path = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/ClevoFingerprintTrial/fingerprint.c78")
        return FileManager.default.fileExists(atPath: path.path)
    }
    func cancel() {
        confirmed = false
        if mode.isEmpty { return }
        expired?.cancel()
        ready = false
        status = "正在取消…"
        runID = UUID()
        try? input?.close()
        input = nil
        if let process = child, process.isRunning {
            process.terminate()
            DispatchQueue.main.asyncAfter(deadline: .now() + 4) { [weak self, weak process] in
                guard let self, let process, self.child === process, process.isRunning else { return }
                _ = Darwin.kill(process.processIdentifier, SIGKILL)
            }
        }
    }
    func advance() {
        guard ready else { return }
        ready = false
        confirmed = true
        status = "准备读头，请等触摸提示。"
        do { try input?.write(contentsOf: Data("go\n".utf8)) } catch { cancel() }
    }
    func start(_ target: LocalAction, _ phrase: String) {
        let action = "verify"
        guard mode.isEmpty, child == nil, !phrase.isEmpty, templateExists else { return }
        confirmed = false
        guard let worker = Bundle.main.url(forResource: "verify", withExtension: "py") else {
            status = "应用缺少比对组件。"; return
        }
        let py = runtimePath.appendingPathComponent("matcher/.venv/bin/python")
        guard FileManager.default.isExecutableFile(atPath: py.path),
              FileManager.default.isReadableFile(atPath: worker.path),
              FileManager.default.isReadableFile(atPath: runtimePath.appendingPathComponent("vendor.cab").path) else {
            status = "缺少本地读头组件。请运行新版安装脚本。"; return
        }
        guard var secret = try? JSONEncoder().encode(phrase) else { return }
        secret.append(10)
        let task = Process(), send = Pipe(), recv = Pipe()
        task.executableURL = py
        task.arguments = ["-BEs", "-u", worker.path, runtimePath.path]
        task.environment = ["HOME": FileManager.default.homeDirectoryForCurrentUser.path,
                            "PATH": "/usr/bin:/bin:/usr/local/bin"]
        task.standardInput = send
        task.standardOutput = recv
        task.standardError = FileHandle.nullDevice
        let id = UUID()
        do { try task.run() } catch { status = "无法启动读头组件。"; return }
        child = task
        runID = id
        mode = action
        status = "正在检查模板和读头…"
        input = send.fileHandleForWriting
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            var verdict = Verdict()
            var buffer = Data()
            while true {
                let data = readPipeChunk(recv.fileHandleForReading)
                if data.isEmpty { break }
                buffer.append(data)
                if buffer.count > 65536 { task.terminate(); break }
                while let end = buffer.firstIndex(of: 10) {
                    let chunk = buffer.prefix(upTo: end)
                    buffer.removeSubrange(...end)
                    guard let event = try? JSONDecoder().decode(Event.self, from: chunk) else {
                        verdict.take(Event(kind: "error", message: "读头回报无法识别。")); continue
                    }
                    verdict.take(event)
                    if event.kind == "ready" || event.kind == "status" {
                        DispatchQueue.main.async { [weak self] in
                            guard let self, self.runID == id else { return }
                            self.status = event.message
                            self.ready = event.kind == "ready"
                        }
                    }
                }
            }
            task.waitUntilExit()
            if !buffer.isEmpty { verdict.take(Event(kind: "error", message: "读头回报不完整。")) }
            let final = verdict
            DispatchQueue.main.async { [weak self] in
                guard let self, self.child === task else { return }
                self.child = nil
                try? self.input?.close()
                self.input = nil
                self.expired?.cancel()
                self.mode = ""
                self.ready = false
                guard self.runID == id else { self.status = "已取消。"; return }
                if self.confirmed && final.approved(task.terminationStatus, action) {
                    self.status = "已匹配，正在打开\(target.rawValue)…"
                    let url = URL(fileURLWithPath: target.path)
                    let options = NSWorkspace.OpenConfiguration()
                    NSWorkspace.shared.openApplication(at: url, configuration: options) { _, error in
                        DispatchQueue.main.async { [weak self] in
                            guard let self, self.runID == id else { return }
                            self.status = error == nil ? "已打开\(target.rawValue)。" : "匹配通过，但目标应用未能打开。"
                        }
                    }
                } else {
                    let event = final.completion
                    self.status = event?.kind == "match" ? "采样未正常结束，未打开应用。" :
                        event?.message ?? "读头没有正常返回，未打开应用。"
                }
                self.confirmed = false
            }
        }
        do { try input?.write(contentsOf: secret) } catch { cancel() }
        secret.resetBytes(in: 0..<secret.count)
        if runID == id {
            let expiry = DispatchWorkItem { [weak self] in self?.cancel() }
            expired = expiry
            DispatchQueue.main.asyncAfter(deadline: .now() + 90, execute: expiry)
        }
    }
}

struct MainView: View {
    @StateObject private var model = Model()
    @State private var phrase = ""
    @AppStorage("clevoLocalAction") private var target: LocalAction = .calculator
    var body: some View {
        VStack(alignment: .leading, spacing: 17) {
            Image(systemName: "touchid").font(.system(size: 38))
                .foregroundStyle(Color.accentColor).accessibilityHidden(true)
            Text("Clevo 指纹助手").font(.largeTitle.bold())
            Text("匹配后打开选定的本机应用").foregroundStyle(.secondary)
            if model.mode.isEmpty && model.templateExists {
                Picker("打开", selection: $target) {
                    ForEach(LocalAction.allCases) { value in Text(value.rawValue).tag(value) }
                }
                SecureField("已有模板的口令（不是 Mac 登录密码）", text: $phrase)
                Button("开始指纹比对") {
                    model.start(target, phrase)
                    phrase = ""
                }
                .keyboardShortcut(.defaultAction).disabled(phrase.isEmpty)
            } else if model.mode.isEmpty {
                Text("没有找到已有模板。这个版本不会重新录入。")
            } else {
                HStack {
                    Button("准备好了") { model.advance() }.disabled(!model.ready)
                    Button("取消") { model.cancel() }
                }
            }
            Text(model.status).font(.callout).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            Divider()
            Text("只打开普通应用。不解锁 Mac 或密码库，不保存口令。").font(.footnote)
        }
        .padding(26).frame(width: 490).fixedSize(horizontal: false, vertical: true)
        .onReceive(NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.willSleepNotification)) { _ in
            phrase = ""; model.cancel()
        }
        .onReceive(NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.sessionDidResignActiveNotification)) { _ in
            phrase = ""; model.cancel()
        }
        .onDisappear { model.cancel() }
    }
}

// Regression: the worker sends a short line, then waits for the UI reply.
func testPipeHandshake() throws {
    let process = Process(), output = Pipe(), input = Pipe()
    process.executableURL = URL(fileURLWithPath: "/bin/sh")
    process.arguments = ["-c", "printf 'ready\\n'; IFS= read -r answer; [ \"$answer\" = go ] || exit 1; printf 'done\\n'"]
    process.standardInput = input
    process.standardOutput = output
    process.standardError = FileHandle.nullDevice
    try process.run()
    let finished = DispatchSemaphore(value: 0)
    DispatchQueue.global().async {
        var buffer = Data()
        while !buffer.contains(10) {
            let chunk = readPipeChunk(output.fileHandleForReading)
            precondition(!chunk.isEmpty, "worker exited before readiness")
            buffer.append(chunk)
        }
        precondition(String(decoding: buffer, as: UTF8.self) == "ready\n", "bad ready frame")
        try! input.fileHandleForWriting.write(contentsOf: Data("go\n".utf8))
        var end = Data()
        while true {
            let chunk = readPipeChunk(output.fileHandleForReading)
            if chunk.isEmpty { break }
            end.append(chunk)
        }
        precondition(String(decoding: end, as: UTF8.self) == "done\n", "bad completion frame")
        process.waitUntilExit()
        precondition(process.terminationStatus == 0)
        finished.signal()
    }
    if finished.wait(timeout: .now() + 4) != .success {
        process.terminate()
        throw NSError(domain: "ClevoPipeRegression", code: 1)
    }
}

@main struct ClevoTrial: App {
    init() {
        _ = Darwin.signal(SIGPIPE, SIG_IGN)
        if CommandLine.arguments.dropFirst().first == "--self-test" {
            precondition(runtimePath.lastPathComponent == "Reader-v2")
            precondition(runtimePath.path.hasPrefix(FileManager.default.homeDirectoryForCurrentUser.path + "/Library/Application Support/"))
            print("PASS: worker path is independent of the app bundle location")
            var result = Verdict()
            var unprompted = Verdict()
            unprompted.take(Event(kind: "match", message: ""))
            precondition(!unprompted.approved(0, "verify"))
            precondition(LocalAction.allCases.allSatisfy { FileManager.default.fileExists(atPath: $0.path) })
            result.take(Event(kind: "ready", message: ""))
            precondition(!result.approved(0, "verify"))
            result.take(Event(kind: "match", message: ""))
            precondition(result.approved(0, "verify"))
            precondition(!result.approved(1, "verify") && !result.approved(0, "enroll"))
            result.take(Event(kind: "match", message: ""))
            precondition(!result.approved(0, "verify"))
            print("PASS: missing, failed, duplicate and wrong-mode responses cannot unlock")
            do { try testPipeHandshake() } catch {
                fputs("FAIL: short readiness frame did not complete pipe handshake\n", stderr)
                exit(1)
            }
            print("PASS: short worker readiness frame arrives before worker receives confirmation")
            exit(0)
        }
    }
    var body: some Scene { Window("Clevo 指纹助手", id: "main") { MainView() } }
}
