#!/usr/bin/env python3
"""Compile and verify two disposable helper processes; no policy or USB access."""
from pathlib import Path
import re
import select
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=60)


def main():
    with tempfile.TemporaryDirectory(prefix="clevo-code-lab-") as directory:
        stage = Path(directory)
        verifier = stage / "verify"
        run("xcrun", "clang", "-Wall", "-Wextra", "-Werror", HERE / "check-code.c",
            "-framework", "Security", "-framework", "CoreFoundation", "-o", verifier)
        source = stage / "fixture.c"
        source.write_text('#include <stdio.h>\nint main(void) { puts(MARK); '
                          'fflush(stdout); return getchar() == EOF; }\n')
        pins = {}
        for mark in ("intended", "other"):
            binary = stage / mark
            run("xcrun", "clang", f'-DMARK="{mark}"', source, "-o", binary)
            run("/usr/bin/codesign", "-s", "-", "--timestamp=none", "-i",
                "io.clevo0078.lab.fixture", binary)
            run("/usr/bin/codesign", "--verify", "--strict", binary)
            info = run("/usr/bin/codesign", "-d", "--verbose=4", binary).stderr
            match = re.search(r"^CDHash=([0-9a-f]{40})$", info, re.MULTILINE)
            if match is None:
                raise RuntimeError("Expected a CodeDirectory hash")
            pins[mark] = match.group(1)
        if pins["intended"] == pins["other"]:
            raise RuntimeError("Expected two distinct builds")
        for mark, expected in (("intended", (0, "CODE_MATCH")), ("other", (1, "CODE_REJECTED"))):
            with subprocess.Popen([stage / mark], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as p:
                try:
                    if not select.select([p.stdout], [], [], 5)[0] or p.stdout.readline().strip() != mark.encode():
                        raise RuntimeError("Fixture did not report ready")
                    result = subprocess.run([verifier, str(p.pid), pins["intended"]],
                                            capture_output=True, text=True, timeout=5)
                    if (result.returncode, result.stdout.strip()) != expected:
                        raise RuntimeError(f"Unexpected code check for {mark}: {result!r}")
                    print(f"{mark}: {result.stdout.strip()}")
                finally:
                    p.kill()
    print("PASS: fixed-build code check only; no authorization rights changed.")


if __name__ == "__main__":
    main()
