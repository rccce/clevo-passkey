# SPDX-License-Identifier: LGPL-2.1-or-later
"""Offline checks on synthetic random texture, NOT biometric test data."""
import random
import re
import subprocess
from pathlib import Path

CLI = Path(__file__).resolve().with_name("sigfm-pair")
N = 144 * 56

def texture(seed):
    rng = random.Random(seed)
    return bytes(rng.randrange(256) for _ in range(N))

def run(payload, expected=0):
    p = subprocess.run([str(CLI)], input=payload, capture_output=True, timeout=30)
    if p.returncode != expected or (expected and p.stdout):
        raise SystemExit("sigfm-pair selftest failed (expected %d, got %d)" %
                         (expected, p.returncode))
    if not expected:
        if not re.fullmatch(rb"[0-9]{1,9}\n", p.stdout):
            raise SystemExit("invalid score output")
        return int(p.stdout)

def main():
    a, b = texture(31), texture(43)
    varied = bytes(v if i % 5 else 128 for i, v in enumerate(a))
    run(a + b[:-1], 2)
    run(a + b + b"!", 2)
    run(bytes(N) + b, 3)
    run(a + bytes(N), 3)
    score, control = run(a + varied), run(a + b)
    if not 0 <= control < 105 <= score <= 118572300:
        raise SystemExit("unexpected synthetic texture score")
    print("SIGFM offline self-test OK: changed=%d, unrelated=%d" % (score, control))

if __name__ == "__main__":
    main()
