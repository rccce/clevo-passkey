#!/bin/bash
set -euo pipefail
cd -P -- "$(dirname -- "$0")"
[[ "$(uname -s)" == Darwin && "$(uname -m)" == x86_64 ]] || { echo 'This build expects Intel macOS.'; exit 2; }
output="$(mktemp -d "${TMPDIR:-/tmp}/clevo-auth-lab.XXXXXXXX")"
bundle="$output/ClevoAuthLab.bundle"
mkdir -p "$bundle/Contents/MacOS"
cp Info.plist "$bundle/Contents/"
xcrun clang -arch x86_64 -std=c17 -Wall -Wextra -Werror -fvisibility=hidden -bundle \
  Mechanism.c -framework Security -o "$bundle/Contents/MacOS/ClevoAuthLab"
/usr/bin/plutil -lint "$bundle/Contents/Info.plist"
test "$(xcrun lipo -archs "$bundle/Contents/MacOS/ClevoAuthLab")" = x86_64
xcrun clang -arch x86_64 -std=c17 -Wall -Wextra -Werror tests/test.c -framework Security -o "$output/test-plugin"
"$output/test-plugin" "$bundle/Contents/MacOS/ClevoAuthLab"
printf 'Intel bundle compiled and checked in a standalone process: %s\n' "$bundle"
printf 'Not installed and not loaded by the system authorization service.\n'
