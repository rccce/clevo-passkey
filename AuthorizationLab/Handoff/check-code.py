#!/usr/bin/env python3
"""Lab-only private-pipe request binding. No system policy or USB access."""
from contextlib import nullcontext
import os
from pathlib import Path
import re
import secrets
import select
import socket
import subprocess
import sys
import tempfile
import time

from live import build, handoff
from test import command, isolated_rule, require_hosted_intel

HERE = Path(__file__).resolve().parent
ENV = {"PATH": "/usr/bin:/bin"}
READY = b"ready\n"
CHALLENGE_LEN = 64
MAX_RESPONSE = 2 * (CHALLENGE_LEN + 3)
SOURCE = r"""
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    const char *mode = argv[1];
    if (!strcmp(mode, "build-tag")) return puts(MARK) < 0;
    if (puts("ready") < 0 || fflush(stdout) != 0) return 2;
    char challenge[66];
    if (!fgets(challenge, sizeof(challenge), stdin) ||
        strlen(challenge) != 65 || challenge[64] != '\n') return 2;
    challenge[64] = '\0';
    if (!strcmp(mode, "exit")) return 2;
    if (!strcmp(mode, "timeout")) { sleep(10); return 2; }
    if (!strcmp(mode, "replay") && argc == 3)
        return puts(argv[2]) < 0;
    if (!strcmp(mode, "altered")) challenge[0] = challenge[0] == 'a' ? 'b' : 'a';
    if (!strcmp(mode, "malformed")) return puts("ALLOW") < 0;
    const int decision = strcmp(mode, "different") != 0;
    if (printf("%s %d\n", challenge, decision) < 0) return 2;
    if (!strcmp(mode, "duplicate") && printf("%s %d\n", challenge, decision) < 0) return 2;
    return 0;
}
"""


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=60)


def build_peers(stage):
    verifier = stage / "verify"
    run("xcrun", "clang", "-Wall", "-Wextra", "-Werror", HERE / "check-code.c",
        "-framework", "Security", "-framework", "CoreFoundation", "-o", verifier)
    source = stage / "fixture.c"
    source.write_text(SOURCE)
    pins = {}
    for name, mark in (("intended", "ready"), ("other", "imitation")):
        binary = stage / name
        run("xcrun", "clang", "-Wall", "-Wextra", "-Werror", f'-DMARK="{mark}"', source, "-o", binary)
        run("/usr/bin/codesign", "-s", "-", "--timestamp=none", "-i",
            "io.clevo0078.lab.fixture", binary)
        run("/usr/bin/codesign", "--verify", "--strict", binary)
        info = run("/usr/bin/codesign", "-d", "--verbose=4", binary).stderr
        match = re.search(r"^CDHash=([0-9a-f]{40})$", info, re.MULTILINE)
        if match is None:
            raise RuntimeError("Expected a CodeDirectory hash")
        pins[name] = match.group(1)
    if pins["intended"] == pins["other"]:
        raise RuntimeError("Expected two distinct builds")
    return verifier, pins["intended"]


def read_bounded(pipe, deadline, limit, stop_at_line=False):
    data = bytearray()
    while len(data) <= limit:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([pipe], [], [], remaining)[0]:
            raise TimeoutError
        chunk = os.read(pipe.fileno(), 1 if stop_at_line else limit + 1 - len(data))
        if not chunk:
            return bytes(data)
        data += chunk
        if stop_at_line and data.endswith(b"\n"):
            return bytes(data)
    raise ValueError("oversized frame")


def request(stage, verifier, pin, name, mode, previous=None):
    with subprocess.Popen([stage / name, mode, *([previous] if previous else [])],
                          env=ENV, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, bufsize=0, close_fds=True) as p:
        try:
            # The parent owns this child's lifetime and both anonymous pipe ends.
            # The fixture stays waiting without a request until the kernel-backed
            # code check completes. PID is not accepted from any message.
            ready = read_bounded(p.stdout, time.monotonic() + 5, 24, stop_at_line=True)
            check = subprocess.run([verifier, str(p.pid), pin], capture_output=True, text=True, timeout=5)
            if (check.returncode, check.stdout.strip()) == (1, "CODE_REJECTED"):
                return "wrong-build", 3, None
            if (check.returncode, check.stdout.strip()) != (0, "CODE_MATCH") or ready != READY:
                return "setup-error", 3, None
            challenge = secrets.token_hex(CHALLENGE_LEN // 2).encode()
            deadline = time.monotonic() + 1.5
            p.stdin.write(challenge + b"\n")
            p.stdin.close()
            reply = read_bounded(p.stdout, deadline, MAX_RESPONSE)
            if p.wait(timeout=max(0, deadline - time.monotonic())):
                return "worker-error", 3, None
            prefix = challenge + b" "
            if reply == prefix + b"1\n":
                return "fresh-match", 1, reply.decode().rstrip("\n")
            if reply == prefix + b"0\n":
                return "fresh-deny", 0, None
            return "invalid-response", 3, None
        except (TimeoutError, subprocess.TimeoutExpired):
            return "timeout", 3, None
        except (OSError, ValueError):
            return "transport-error", 3, None
        finally:
            if p.poll() is None:
                p.kill()


def main(engine=False):
    if engine:
        require_hosted_intel()
    with tempfile.TemporaryDirectory(prefix="clevo-code-lab-") as directory, socket.socket() as server:
        stage = Path(directory)
        verifier, pin = build_peers(stage)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        server.settimeout(4)
        private, scope = build(stage, server)
        previous = None
        cases = (
            ("intended", "match", "fresh-match", "allow"),
            ("intended", "different", "fresh-deny", "deny"),
            ("other", "match", "wrong-build", "deny"),
            ("intended", "replay", "invalid-response", "deny"),
            ("intended", "altered", "invalid-response", "deny"),
            ("intended", "malformed", "invalid-response", "deny"),
            ("intended", "duplicate", "invalid-response", "deny"),
            ("intended", "exit", "worker-error", "deny"),
            ("intended", "timeout", "timeout", "deny"),
        )
        if engine:
            command("xcrun", "clang", "-std=c17", "-Wall", "-Wextra", "-Werror",
                    HERE / "request.c", "-framework", "Security", "-o", stage / "request")
        with (isolated_rule(stage, stage / "plugin") if engine else nullcontext(None)) as right:
            for name, mode, expected_status, expected_verdict in cases:
                status, decision, recorded = request(stage, verifier, pin, name, mode,
                                                     previous if mode == "replay" else None)
                if name == "intended" and mode == "match":
                    if not recorded:
                        raise RuntimeError("Missing valid reply to use for replay control")
                    previous = recorded
                verdict = handoff(stage, server, private, scope, decision, right)
                if (status, verdict) != (expected_status, expected_verdict):
                    raise RuntimeError(f"Unexpected result for {name}/{mode}: {status}, {verdict}")
                print(f"{name}/{mode}: {status} -> LAB {verdict.upper()}", flush=True)
    target = "a disposable system test right" if engine else "a standalone plug-in"
    print(f"PASS: private-pipe binding with simulated native children and {target}.")


if __name__ == "__main__":
    if sys.argv[1:] not in ([], ["--engine"]):
        raise SystemExit(2)
    main(engine=sys.argv[1:] == ["--engine"])
