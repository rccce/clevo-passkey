#!/usr/bin/env python3
"""Two real controls against one isolated, short-lived macOS test right.

Never grants a login, screen-unlock, admin, or Keychain right. Requires a
local operator for both controls and macOS sudo. Main rules never referenced.
"""
import argparse
from contextlib import contextmanager
import getpass
import os
from pathlib import Path
import plistlib
import signal
import socket
import subprocess
import sys
import tempfile
import uuid
import warnings

from live import build, checked_child, confirm, handoff, read_worker, report
from test import HERE, command

PARENT = Path("/Library/Security/SecurityAgentPlugins")
SEC = "/usr/bin/security"
SUDO = "/usr/bin/sudo"
MECHANISM = "clevo-lab-only"


def preflight():
    child = checked_child()
    if os.uname().machine != "x86_64" or Path("/dev/console").stat().st_uid != os.getuid():
        raise RuntimeError("请在当前已登录的 Intel Mac 桌面会话中运行。")
    if not PARENT.is_dir() or PARENT.resolve() != PARENT or PARENT.stat().st_uid != 0:
        raise RuntimeError("系统插件目录不符合预期，没有进行任何更改。")
    return child


@contextmanager
def desktop_rule(stage):
    token = str(uuid.uuid4().int)
    right = "io.clevo0078.lab.handoff." + token
    name = "ClevoAuthDesktopLab" + token
    destination = PARENT / (name + ".bundle")
    source = stage / (name + ".bundle")
    own_bundle = write_attempted = False

    def admin(*args, data=None, check=True):
        return subprocess.run([SUDO, "-n", *args], check=check, input=data,
                              capture_output=True, timeout=12)

    def right_status():
        return admin(SEC, "authorizationdb", "read", right, check=False)

    def absent(result):
        return result.returncode > 0 and not result.stdout.strip() and result.stderr.strip() == b"NO (-60005)"

    def bundle_clean():
        if not os.path.lexists(destination):
            return True
        if not own_bundle:
            return False
        for leaf in ("Contents/MacOS/ClevoAuthLab", "Contents/Info.plist",
                     "Contents/_CodeSignature/CodeResources"):
            admin("/bin/rm", "-f", destination / leaf)
        for path in ("Contents/MacOS", "Contents/_CodeSignature", "Contents", ""):
            d = destination / path
            if d.exists():
                admin("/bin/rmdir", d)
        return not os.path.lexists(destination)

    macos = source / "Contents/MacOS"
    macos.mkdir(parents=True)
    info = source / "Contents/Info.plist"
    info.write_bytes(plistlib.dumps({
        "CFBundleIdentifier": "io.clevo0078.lab.DesktopHandoff." + token,
        "CFBundleExecutable": "ClevoAuthLab", "CFBundlePackageType": "BNDL", "CFBundleVersion": "1",
    }))
    executable = macos / "ClevoAuthLab"
    command("/bin/cp", stage/"plugin", executable)
    command("/usr/bin/codesign", "--sign", "-", "--timestamp=none", source)
    command("/usr/bin/codesign", "--verify", "--strict", source)
    resources = source / "Contents/_CodeSignature/CodeResources"
    if not resources.is_file():
        raise RuntimeError("缺少签名资源，没有安装。")
    print("同指和异指对照符合预期。现在使用 sudo 注册临时测试规则；请按 macOS 提示授权。", flush=True)
    subprocess.run([SUDO, "-v"], check=True)
    if os.path.lexists(destination) or not absent(right_status()):
        raise RuntimeError("不能证明新的测试对象不存在；未修改任何规则。")
    print(f"LAB_RIGHT: {right}\nLAB_BUNDLE: {destination}", flush=True)
    try:
        admin("/bin/mkdir", "-m", "755", destination)
        own_bundle = True
        admin("/usr/bin/install", "-d", "-o", "root", "-g", "wheel", "-m", "755",
              destination/"Contents/MacOS", destination/"Contents/_CodeSignature")
        for f, mode in ((info,"644"),(executable,"755"),(resources,"644")):
            admin("/usr/bin/install", "-o", "root", "-g", "wheel", "-m", mode,
                  f, destination/f.relative_to(source))
        command("/usr/bin/codesign", "--verify", "--strict", destination)
        policy = {"class": "evaluate-mechanisms", "mechanisms": [name + ":" + MECHANISM],
                  "tries": 1, "shared": False}
        write_attempted = True
        admin(SEC, "authorizationdb", "write", right, data=plistlib.dumps(policy))
        rc = right_status()
        actual = plistlib.loads(rc.stdout) if rc.returncode == 0 else {}
        if any(actual.get(k) != v for k, v in policy.items()):
            raise RuntimeError("临时规则读回不匹配，未请求该权限。")
        yield right
    finally:
        old = {sig: signal.signal(sig, signal.SIG_IGN)
               for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
        clean_rule = clean_bundle = False
        try:
            try:
                if write_attempted and not absent(right_status()):
                    admin(SEC, "authorizationdb", "remove", right)
                clean_rule = absent(right_status())
            except Exception:
                pass
            try:
                clean_bundle = bundle_clean()
            except Exception:
                pass
        finally:
            for sig, handler in old.items():
                signal.signal(sig, handler)
        print(f'CLEANUP: {"PASS" if clean_rule and clean_bundle else "CHECK NEEDED"} '
              f"(right_absent={int(clean_rule)} bundle_absent={int(clean_bundle)})", flush=True)
        if not (clean_rule and clean_bundle):
            raise RuntimeError("未能确认清理。请不要重跑，保留上面的 LAB_RIGHT 与 LAB_BUNDLE。")


def compile_request(stage):
    command("xcrun", "clang", "-std=c17", "-Wall", "-Wextra", "-Werror",
            HERE/"request.c", "-framework", "Security", "-o", stage/"request")


def on_signal(*_):
    raise KeyboardInterrupt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    argv = preflight()
    with tempfile.TemporaryDirectory(prefix="clevo-live-desktop-engine-") as path, socket.socket() as server:
        stage = Path(path)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        server.settimeout(4)
        private, scope = build(stage, server)
        compile_request(stage)
        if args.check:
            print("DESKTOP_PREFLIGHT: PASS（独立客户端与插件已编译；未读取模板或改授权规则）")
            return
        if not sys.stdin.isatty() or not sys.stdout.isatty():
            raise RuntimeError("请在本机终端开启此测试。")
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(sig, on_signal)
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            phrase = getpass.getpass("现有指纹模板口令（只在本机输入）：")
        print("第一轮：用录入的食指。等提示后再轻触。", flush=True)
        matched = read_worker(argv, phrase, confirm, report)
        if matched != 1:
            raise RuntimeError("第一轮没有确认同指匹配，未安装插件、未改授权规则。")
        print("第二轮：换另一根手指。等提示后再轻触。", flush=True)
        rejected = read_worker(argv, phrase, confirm, report)
        phrase = None
        if rejected != 0:
            raise RuntimeError("第二轮没有取得一次明确的异指拒绝，未安装插件、未改授权规则。")
        # No fingerprint images, mutable score, template, or passphrase enter the plug-in.
        with desktop_rule(stage) as right:
            deny = handoff(stage, server, private, scope, rejected, right)
            print(f"异指系统结果: LAB {deny.upper()}", flush=True)
            allow = handoff(stage, server, private, scope, matched, right)
            print(f"同指系统结果: LAB {allow.upper()}", flush=True)
        print("DESKTOP_ENGINE: PASS（真实读头结果已通过独立测试权限；未触及锁屏或登录规则）",
              flush=True)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("已取消。", file=sys.stderr)
        sys.exit(130)
    except (OSError, subprocess.SubprocessError, RuntimeError, TimeoutError, getpass.GetPassWarning) as exc:
        print(f"STOP: {exc}", file=sys.stderr)
        sys.exit(1)
