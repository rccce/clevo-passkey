#!/usr/bin/env python3
"""Temporary, synthetic laboratory. No real authorization rules or biometric files."""
from contextlib import contextmanager, nullcontext
import os
import platform
import plistlib
import re
import sys
from pathlib import Path
import socket
import subprocess
import tempfile
import time

HERE = Path(__file__).resolve().parent
LABEL = b"CLEVO-AUTHZ-LAB-1"
DECISION = {"matching": 1, "different": 0, "cancelled": 2}
NBYTES = len(LABEL) + 64


def command(*args, data=None):
    return subprocess.run(args, input=data, check=True, capture_output=True, timeout=90).stdout


def initializer(public, scope, port):
    def array(name, value):
        return f"static const unsigned char {name}[] = {{{','.join(map(str, value))}}};"
    return f"#define LAB_PORT {port}\n{array('lab_public_key', public)}\n{array('lab_scope', scope)}\n"


def receive(sock):
    data = bytearray()
    while len(data) < NBYTES:
        chunk = sock.recv(NBYTES - len(data))
        if not chunk:
            raise EOFError("missing challenge")
        data.extend(chunk)
    return bytes(data)


@contextmanager
def isolated_rule(stage, executable):
    right = "io.clevo0078.lab.handoff." + os.environ["GITHUB_RUN_ID"]
    bundle = Path("/Library/Security/SecurityAgentPlugins/ClevoAuthHandoffLab.bundle")
    security = "/usr/bin/security"

    def sudo(*args, data=None, check=True):
        return subprocess.run(("/usr/bin/sudo", "-n", *args), input=data, check=check,
                              capture_output=True, timeout=12)

    def right_absent():
        item = sudo(security, "authorizationdb", "read", right, check=False)
        return item.returncode > 0 and not item.stdout.strip() and item.stderr.strip() == b"NO (-60005)"

    if os.path.lexists(bundle) or not right_absent():
        raise RuntimeError("lab test objects already exist or cannot be verified")
    source = stage / bundle.name
    macos = source / "Contents/MacOS"
    macos.mkdir(parents=True)
    (source / "Contents/Info.plist").write_bytes(plistlib.dumps({
        "CFBundleIdentifier": "io.clevo0078.lab.HandoffTest",
        "CFBundleExecutable": "ClevoAuthLab",
        "CFBundlePackageType": "BNDL",
        "CFBundleVersion": "1",
    }))
    command("/bin/cp", executable, macos/"ClevoAuthLab")
    command("/usr/bin/codesign", "--sign", "-", "--timestamp=none", source)
    installed = write_attempted = False
    try:
        sudo("/bin/mkdir", "-m", "755", bundle)
        installed = True
        sudo("/usr/bin/ditto", source, bundle)
        sudo("/usr/sbin/chown", "-R", "root:wheel", bundle)
        policy = {"class": "evaluate-mechanisms", "mechanisms": ["ClevoAuthHandoffLab:clevo-lab-only"],
                  "tries": 1, "shared": False}
        write_attempted = True
        sudo(security, "authorizationdb", "write", right, data=plistlib.dumps(policy))
        readback = plistlib.loads(sudo(security, "authorizationdb", "read", right).stdout)
        if any(readback.get(k) != v for k,v in policy.items()):
            raise RuntimeError("lab policy readback mismatch")
        yield right
    finally:
        errors = []
        try:
            if write_attempted and not right_absent():
                sudo(security, "authorizationdb", "remove", right)
            if not right_absent():
                errors.append("right still present")
        except Exception:
            errors.append("right cleanup failed")
        try:
            if installed:
                sudo("/bin/rm", "-r", "--", bundle)
            if os.path.lexists(bundle):
                errors.append("bundle still present")
        except Exception:
            errors.append("bundle cleanup failed")
        if errors:
            raise RuntimeError("; ".join(errors))
        print("CLEANUP: verified temporary right and bundle are absent", flush=True)


def require_hosted_intel():
    if not (
        os.environ.get("GITHUB_ACTIONS") == "true" and
        os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted" and
        re.fullmatch(r"[0-9]+", os.environ.get("GITHUB_RUN_ID", "")) and
        platform.system() == "Darwin" and platform.machine() == "x86_64"
    ):
        raise SystemExit("Engine mode is restricted to disposable GitHub-hosted Intel macOS.")


def main(engine=False):
    if engine:
        require_hosted_intel()
    with tempfile.TemporaryDirectory(prefix="clevo-authz-handoff-") as temp, socket.socket() as server:
        stage = Path(temp)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        server.settimeout(4)
        command("xcrun", "swiftc", HERE/"signer.swift", "-o", stage/"signer")
        generated = command(stage/"signer", "generate", data=b"")
        if len(generated) != 97:
            raise RuntimeError("unexpected key format")
        private, public = generated[:32], generated[32:]
        scope = os.urandom(32)
        (stage/"lab_config.h").write_text(initializer(public, scope, server.getsockname()[1]))
        command("xcrun", "clang", "-DCLEVO_HANDOFF_LAB", "-std=c17", "-Wall", "-Wextra", "-Werror",
                "-I", stage, "-bundle", HERE.parent/"Mechanism.c", HERE/"peer.c",
                "-framework", "Security", "-framework", "CoreFoundation", "-o", stage/"plugin")
        command("xcrun", "clang", "-std=c17", "-Wall", "-Wextra", "-Werror", HERE/"invoke.c",
                "-framework", "Security", "-o", stage/"invoke")
        if engine:
            command("xcrun", "clang", "-std=c17", "-Wall", "-Wextra", "-Werror", HERE/"request.c",
                    "-framework", "Security", "-o", stage/"request")
        with (isolated_rule(stage, stage/"plugin") if engine else nullcontext(None)) as right:
            client = [stage/"request", right] if engine else [stage/"invoke", stage/"plugin"]
            original = None
            for scenario in ("matching", "different", "cancelled", "tampered", "replay", "timeout"):
                before = time.monotonic()
                expected = "allow" if scenario == "matching" else "deny"
                with subprocess.Popen([*client, expected],
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
                    try:
                        with server.accept()[0] as peer:
                            peer.settimeout(3)
                            challenge = receive(peer)
                            if not challenge.startswith(LABEL + scope):
                                raise RuntimeError("wrong build scope")
                            if scenario == "timeout":
                                # Keep connection open until the plug-in hits its own deadline.
                                out, err = proc.communicate(timeout=4)
                            else:
                                verdict = DECISION.get(scenario, 1)
                                signature = command(stage/"signer", "sign",
                                                    data=private + challenge + bytes([verdict]))
                                if scenario == "matching":
                                    original = signature
                                if scenario == "tampered":
                                    signature = signature[:-1] + bytes([signature[-1] ^ 1])
                                if scenario == "replay":
                                    signature = original
                                peer.sendall(bytes([verdict, len(signature)]) + signature)
                        if scenario != "timeout":
                            out, err = proc.communicate(timeout=4)
                        if proc.returncode or not out.rstrip().endswith(f"LAB_VERDICT: {expected}".encode()):
                            raise RuntimeError(f"{scenario} failed: {proc.returncode}; {err.decode(errors='replace')}")
                        print(f"{scenario}: {expected} ({time.monotonic()-before:.2f}s)", flush=True)
                    finally:
                        if proc.poll() is None:
                            proc.kill()
        print("PASS: " + ("system authorization engine" if engine else "isolated plug-in callback") + "; signed matching; different, cancelled, tampered, replayed and timed-out decisions refused")


if __name__ == "__main__":
    if sys.argv[1:] not in ([], ["--engine"]):
        raise SystemExit(2)
    main(engine=sys.argv[1:] == ["--engine"])
