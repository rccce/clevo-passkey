#!/bin/bash
# Must only be invoked on the disposable GitHub-hosted Intel runner.
set -Eeuo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted &&
   "${GITHUB_RUN_ID:-}" =~ ^[0-9]+$ && "$(uname -s):$(uname -m)" == Darwin:x86_64 ]] ||
    { echo 'Refusing: requires GitHub-hosted disposable Intel macOS runner.'; exit 2; }
cd -P -- "$(dirname -- "$0")"
dir="$(mktemp -d "${RUNNER_TEMP:?}/clevo-authz-engine.XXXXXXXX")"
right="io.clevo0078.lab.authorization.deny.$GITHUB_RUN_ID"
bundle=/Library/Security/SecurityAgentPlugins/ClevoAuthLab.bundle
our_bundle=no
our_right=no
bounded() {
    python3 - "$@" <<'PYBOUND'
import subprocess, sys
limit, *argv = sys.argv[1:]
try:
    proc = subprocess.run(argv, timeout=float(limit))
except subprocess.TimeoutExpired:
    print(f"TIMEOUT after {limit}s: {argv[0]}", file=sys.stderr, flush=True)
    sys.exit(124)
sys.exit(proc.returncode if proc.returncode >= 0 else 128 - proc.returncode)
PYBOUND
}
cleanup() {
    echo 'STAGE: cleanup start'
    if [[ "$our_right" == yes ]]; then
        bounded 10 sudo -n /usr/bin/security authorizationdb remove "$right" || return 1
    fi
    if [[ "$our_bundle" == yes ]]; then
        bounded 10 sudo -n /bin/rm -r -- "$bundle" || return 1
    fi
    echo 'STAGE: cleanup complete'
}
trap cleanup EXIT
if sudo -n /usr/bin/security authorizationdb read "$right" >/dev/null 2>&1; then
    echo 'Refusing to overwrite an existing test rule.' >&2; exit 2
fi
[[ ! -e "$bundle" && ! -L "$bundle" ]] ||
    { echo 'Refusing to overwrite an existing bundle.' >&2; exit 2; }
s="$dir/ClevoAuthLab.bundle"
mkdir -p "$s/Contents/MacOS"
cp Info.plist "$s/Contents/"
xcrun clang -arch x86_64 -std=c17 -Wall -Wextra -Werror -fvisibility=hidden -bundle \
    Mechanism.c -framework Security -o "$s/Contents/MacOS/ClevoAuthLab"
xcrun clang -arch x86_64 -std=c17 -Wall -Wextra -Werror tests/request-deny.c \
    -framework Security -o "$dir/request-deny"
/usr/bin/codesign --sign - --timestamp=none "$s"
/usr/bin/codesign --verify --strict "$s"
sudo -n /bin/mkdir -m 755 "$bundle"
our_bundle=yes
sudo -n /usr/bin/ditto "$s" "$bundle"
sudo -n /usr/sbin/chown -R root:wheel "$bundle"
sudo -n /bin/chmod -R go-w "$bundle"
cat <<'PLIST' | sudo -n /usr/bin/security authorizationdb write "$right"
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>class</key><string>evaluate-mechanisms</string>
<key>mechanisms</key><array><string>ClevoAuthLab:clevo-lab-only</string></array>
<key>shared</key><false/>
<key>tries</key><integer>1</integer>
<key>comment</key><string>Disposable deny-only workflow test. Grants no system right.</string>
</dict></plist>
PLIST
our_right=yes
sudo -n /usr/bin/security authorizationdb read "$right" > "$dir/current.plist"
/usr/libexec/PlistBuddy -c 'Print :mechanisms:0' "$dir/current.plist" | grep -Fx 'ClevoAuthLab:clevo-lab-only'
test "$(/usr/libexec/PlistBuddy -c 'Print :tries' "$dir/current.plist")" = 1
start="$(date '+%Y-%m-%d %H:%M:%S')"
echo 'STAGE: run authorization client (20-second limit)'
result=0
bounded 20 "$dir/request-deny" "$right" || result=$?
echo "STAGE: authorization client exited: $result"
sleep 2
# A missing marker is never treated as successful execution, even if the right was denied.
echo 'STAGE: read invocation marker (12-second limit)'
if bounded 12 sudo -n /usr/bin/log show --start "$start" --style compact --predicate \
      'eventMessage == "CLEVO_AUTHZ_LAB_INVOKED_DENY_V1" OR eventMessage == "CLEVO_AUTHZ_LAB_REPORTED_DENY_V1"' >"$dir/result.txt" &&
      grep -q 'CLEVO_AUTHZ_LAB_INVOKED_DENY_V1$' "$dir/result.txt" &&
      grep -q 'CLEVO_AUTHZ_LAB_REPORTED_DENY_V1$' "$dir/result.txt" &&
      [[ "$result" == 0 ]]; then
    echo 'PASS: the macOS authorization engine invoked the lab plug-in and the custom right was denied.'
else
    echo 'FAIL: invocation and denial were not both proved. No production policy was changed.' >&2
    exit 1
fi
