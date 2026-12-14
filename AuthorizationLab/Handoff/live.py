#!/usr/bin/env python3
"""Test a real Clevo scan through the lab plug-in callback, without installing it.

Runs as the desktop user. No system authorization rule or template is written.
The plug-in can approve only the simulated test callback in invoke.c.
"""
import argparse
import getpass
import json
import os
from pathlib import Path
import selectors
import socket
import stat
import subprocess
import sys
import tempfile
import time
import warnings

from test import HERE, LABEL, command, initializer, receive

RUNTIME = Path.home() / "Library/Application Support/ClevoFingerprintTrial/Reader-v2"
APP_DIR = RUNTIME.parent
SAFE_PATH = "/usr/bin:/bin:/usr/local/bin"
MAX_FRAME = 8192


def checked_child():
    if sys.platform != "darwin" or os.getuid() == 0:
        raise RuntimeError("在 Intel Mac 的普通用户会话运行，不用 sudo。")
    for p in (APP_DIR, RUNTIME):
        mode = p.lstat()
        if not stat.S_ISDIR(mode.st_mode) or mode.st_uid != os.getuid() or mode.st_mode & 0o022:
            raise RuntimeError("本地图形应用的运行目录不安全。")
    for path in (RUNTIME/"gui_worker.py", RUNTIME/"vendor.cab"):
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise RuntimeError("本地图形应用的读头组件不安全。")
    template = APP_DIR/"fingerprint.c78"
    if not template.is_file() or template.is_symlink():
        raise RuntimeError("没有找到已录入的图形 App 模板；这个工具不会帮你重录。")
    py = RUNTIME/"matcher/.venv/bin/python"
    if not os.access(py, os.X_OK):
        raise RuntimeError("没有找到图形 App 的读头运行环境。")
    return [str(py), "-BEs", "-u", str(RUNTIME/"gui_worker.py"), "verify"]


def read_worker(argv, phrase, confirm, report, seconds=75):
    """Return 1 only for a new, single match from a successfully exited worker.
    Return 0 only for a clean no-match, 2 for cancellation, and 3 for errors.
    No device data is returned.
    """
    env = {"HOME": str(Path.home()), "PATH": SAFE_PATH}
    p = subprocess.Popen(argv, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL, bufsize=0)
    deadline = time.monotonic() + seconds
    result = None
    count = 0
    pending = b""
    try:
        p.stdin.write(json.dumps(phrase).encode("utf-8") + b"\n")
        phrase = None
        with selectors.DefaultSelector() as selector:
            selector.register(p.stdout, selectors.EVENT_READ)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not selector.select(remaining):
                    return 3
                data = os.read(p.stdout.fileno(), 4096)
                if not data:
                    break
                pending += data
                if len(pending) > MAX_FRAME:
                    return 3
                while b"\n" in pending:
                    line, pending = pending.split(b"\n", 1)
                    try:
                        payload = json.loads(line)
                    except (ValueError, UnicodeError):
                        return 3
                    if (type(payload) is not dict or set(payload) != {"kind","message"} or
                            any(type(v) is not str for v in payload.values()) or result is not None):
                        return 3
                    kind, message = payload["kind"], payload["message"]
                    if kind == "ready":
                        count += 1
                        if count > 3 or not confirm(message, deadline):
                            return 2
                        p.stdin.write(b"go\n")
                    elif kind == "status":
                        report(message)
                    elif kind in {"match", "noMatch", "error"}:
                        result = kind
                    else:
                        return 3
        if pending or time.monotonic() >= deadline:
            return 3
        if p.wait(timeout=max(0.05, deadline-time.monotonic())) != 0 or not count:
            return 3
        return {"match": 1, "noMatch": 0}.get(result, 3)
    except (OSError, subprocess.TimeoutExpired):
        return 3
    except KeyboardInterrupt:
        return 2
    finally:
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
        p.stdin.close()
        p.stdout.close()


def report(message):
    # Treat worker strings as data; never replay terminal control characters.
    print("".join(c for c in message if c.isprintable())[:280], flush=True)


def confirm(message, deadline):
    report(message.replace("再点「准备好了」", "再按回车"))
    with selectors.DefaultSelector() as selector:
        selector.register(sys.stdin, selectors.EVENT_READ)
        return bool(selector.select(max(0, deadline-time.monotonic()))) and sys.stdin.readline() == "\n"


def build(stage, server):
    command("xcrun", "swiftc", HERE/"signer.swift", "-o", stage/"signer")
    generated = command(stage/"signer", "generate", data=b"")
    if len(generated) != 97:
        raise RuntimeError("unexpected ephemeral test key")
    scope = os.urandom(32)
    (stage/"lab_config.h").write_text(initializer(generated[32:], scope, server.getsockname()[1]))
    command("xcrun", "clang", "-DCLEVO_HANDOFF_LAB", "-std=c17", "-Wall", "-Wextra", "-Werror",
            "-I", stage, "-bundle", HERE.parent/"Mechanism.c", HERE/"peer.c",
            "-framework", "Security", "-framework", "CoreFoundation", "-o", stage/"plugin")
    command("xcrun", "clang", "-std=c17", "-Wall", "-Wextra", "-Werror", HERE/"invoke.c",
            "-framework", "Security", "-o", stage/"invoke")
    return generated[:32], scope


def handoff(stage, server, private, scope, decision, right=None):
    expect = "allow" if decision == 1 else "deny"
    client = [stage/"request", right, expect] if right else [stage/"invoke", stage/"plugin", expect]
    with subprocess.Popen(client,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as p:
        try:
            with server.accept()[0] as connection:
                connection.settimeout(2)
                challenge = receive(connection)
                if not challenge.startswith(LABEL + scope):
                    raise RuntimeError("插件请求不属于本轮测试。")
                mark = bytes([decision])
                signature = command(stage/"signer", "sign", data=private + challenge + mark)
                connection.sendall(mark + bytes([len(signature)]) + signature)
            out, _ = p.communicate(timeout=5)
            if p.returncode or not out.rstrip().endswith(f"LAB_VERDICT: {expect}".encode()):
                raise RuntimeError("插件没有返回预期的测试判定。")
            return expect
        finally:
            if p.poll() is None:
                p.kill()


FAKE = r'''
import json, sys, time
mode = sys.argv[1]
sys.stdin.readline()
def out(k):
    print(json.dumps({"kind":k,"message":"fixture"}),flush=True)
if mode != "no-ready":
    out("ready")
    if sys.stdin.readline() != "go\n": sys.exit(3)
if mode == "timeout":
    time.sleep(10)
out("noMatch" if mode == "different" else "match")
if mode == "duplicate": out("match")
sys.exit(1 if mode == "bad-exit" else 0)
'''


def main():
    p = argparse.ArgumentParser(description=__doc__)
    m = p.add_mutually_exclusive_group()
    m.add_argument("--check", action="store_true")
    m.add_argument("--self-test", action="store_true")
    args = p.parse_args()
    if args.check:
        py,*_ = checked_child()
        command(py, "-BEs", "-c",
                "import sys; sys.path.insert(0,sys.argv[1]); from matcher.score_pair import geometry; geometry(); from Cryptodome.Cipher import AES; from clevo0078 import USB; USB()",
                RUNTIME)
        print("READY: 已录入模板和读头环境就绪；未打开读头、未读取模板内容。")
        return
    if not args.self_test and not (sys.stdin.isatty() and sys.stdout.isatty()):
        p.error("从本机终端启动测试，模板口令只在那里输入。")
    with tempfile.TemporaryDirectory(prefix="clevo-handoff-live-") as temp, socket.socket() as server:
        stage = Path(temp)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        server.settimeout(4)
        private, scope = build(stage, server)
        if args.self_test:
            for mode, wanted in [("matching", 1), ("different", 0), ("cancel", 2),
                                 ("no-ready", 3), ("duplicate", 3), ("bad-exit", 3), ("timeout", 3)]:
                decision = read_worker([sys.executable, "-IB", "-c", FAKE, mode],
                                       "synthetic-fixture-only",
                                       lambda _m,_d: mode != "cancel", lambda _m: None,
                                       seconds=1 if mode == "timeout" else 8)
                if decision != wanted:
                    raise RuntimeError(f"unexpected fixture decision for {mode}: {decision}")
                verdict = handoff(stage, server, private, scope, decision)
                print(f"{mode}: {verdict}", flush=True)
            print("PASS: worker-to-plug-in boundary, no real biometric or policy used.")
            return
        argv = checked_child()
        print("开始真实读头联调。不会修改系统授权规则；不会重录或保存图像。")
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            phrase = getpass.getpass("现有模板口令（仅在本机终端输入）：")
        decision = read_worker(argv, phrase, confirm, report)
        phrase = None
        verdict = handoff(stage, server, private, scope, decision)
        print("REAL_READER_TEST:", "MATCH → LAB ALLOW" if verdict == "allow" else
              ("CANCEL → LAB DENY" if decision == 2 else "NO MATCH/ERROR → LAB DENY"))
        print("这是独立插件回调；没有获得任何系统权限。")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
    except (OSError, subprocess.SubprocessError, RuntimeError, getpass.GetPassWarning) as exc:
        print(f"STOP: {exc}", file=sys.stderr)
        sys.exit(1)
