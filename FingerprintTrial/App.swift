import SwiftUI
import AppKit
import Darwin

func readPipeChunk(_ file: FileHandle) -> Data {
    return file.availableData
}

struct Event: Decodable { let kind: String; let message: String }
struct Verdict {
    var completion: Event?
    mutating func take(_ event: Event) {
        guard ["match", "noMatch", "enrolled", "error"].contains(event.kind) else { return }
        if completion != nil {
            completion = Event(kind: "error", message: "读头回报不一致。本次未通过。")
        } else { completion = event }
    }
    func approved(_ code: Int32, _ mode: String) -> Bool {
        return code == 0 && mode == "verify" && completion?.kind == "match"
    }
}

let runtimePath = FileManager.default.homeDirectoryForCurrentUser
    .appendingPathComponent("Library/Application Support/ClevoFingerprintTrial/Reader-v2", isDirectory: true)

final class Model: ObservableObject {
    @Published var status = "先录入指纹，或使用这版应用已经录入的模板。"
    @Published var mode = ""
    @Published var ready = false
    @Published var unlocked = false
    private var child: Process?
    private var input: FileHandle?
    private var runID = UUID()
    private var expired: DispatchWorkItem?
    private var lockTimer: DispatchWorkItem?

    var templateExists: Bool {
        let path = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/ClevoFingerprintTrial/fingerprint.c78")
        return FileManager.default.fileExists(atPath: path.path)
    }
    func lock() {
        lockTimer?.cancel()
        unlocked = false
    }
    func cancel() {
        lock()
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
        status = "准备读头，请等触摸提示。"
        do { try input?.write(contentsOf: Data("go\n".utf8)) } catch { cancel() }
    }
    func start(_ action: String, _ phrase: String) {
        guard mode.isEmpty, child == nil, !phrase.isEmpty else { return }
        lock()
        let worker = runtimePath.appendingPathComponent("gui_worker.py")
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
        task.arguments = ["-BEs", "-u", worker.path, action]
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
                if final.approved(task.terminationStatus, action) {
                    self.unlocked = true
                    self.status = "已打开试用便笺。30 秒后自动锁回。"
                    let timer = DispatchWorkItem { [weak self] in self?.lock() }
                    self.lockTimer = timer
                    DispatchQueue.main.asyncAfter(deadline: .now() + 30, execute: timer)
                } else {
                    let event = final.completion
                    self.status = event?.kind == "match" ? "读取未正常结束，未打开便笺。" :
                        event?.message ?? "读头没有正常返回，未通过。"
                }
            }
        }
        do { try input?.write(contentsOf: secret) } catch { cancel() }
        secret.resetBytes(in: 0..<secret.count)
        if runID == id {
            let expiry = DispatchWorkItem { [weak self] in self?.cancel() }
            expired = expiry
            DispatchQueue.main.asyncAfter(deadline: .now() + (action == "enroll" ? 300 : 90), execute: expiry)
        }
    }
}

struct MainView: View {
    @StateObject private var model = Model()
    @State private var phrase = ""
    @State private var repeatPhrase = ""
    var body: some View {
        VStack(alignment: .leading, spacing: 17) {
            Image(systemName: model.unlocked ? "lock.open" : "touchid").font(.system(size: 38))
                .foregroundStyle(model.unlocked ? Color.green : Color.accentColor)
                .accessibilityHidden(true)
            Text("Clevo 指纹试用").font(.largeTitle.bold())
            Text("内置读头 · 仅用于这个应用").foregroundStyle(.secondary)
            if model.unlocked {
                Text("试用便笺").font(.headline)
                Text("内置指纹可以控制这个应用里的操作。这里不保存你的秘密。")
                Button("立即锁回") { model.lock() }
            } else if model.mode.isEmpty {
                if !model.templateExists {
                    Text("首次录入：5 次参考、2 次同指、2 次异指。请使用独立的模板口令，不要用 Mac 登录密码。")
                }
                SecureField("模板口令", text: $phrase)
                if !model.templateExists {
                    SecureField("再输一次模板口令", text: $repeatPhrase)
                }
                Button(model.templateExists ? "用指纹打开试用便笺" : "开始录入") {
                    model.start(model.templateExists ? "verify" : "enroll", phrase)
                    phrase = ""
                    repeatPhrase = ""
                }
                .keyboardShortcut(.defaultAction)
                .disabled(model.templateExists ? phrase.isEmpty : phrase.count < 12 || phrase != repeatPhrase)
            } else {
                HStack {
                    Button("准备好了") { model.advance() }.disabled(!model.ready)
                    Button("取消") { model.cancel() }
                }
            }
            Text(model.status).font(.callout).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            Divider()
            Text("不用 sudo，不接管系统锁屏，不把指纹或口令发送出去。").font(.footnote)
        }
        .padding(26).frame(width: 490).fixedSize(horizontal: false, vertical: true)
        .onReceive(NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.willSleepNotification)) { _ in
            phrase = ""; repeatPhrase = ""; model.cancel()
        }
        .onReceive(NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.sessionDidResignActiveNotification)) { _ in
            phrase = ""; repeatPhrase = ""; model.cancel()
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
    var body: some Scene { Window("Clevo 指纹试用", id: "main") { MainView() } }
}
