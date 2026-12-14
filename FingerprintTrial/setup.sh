#!/bin/bash
set -euo pipefail
umask 077
cd -P -- "$(dirname -- "$0")"
case "${1:-}" in ""|--prepare-only) ;; *) exit 2 ;; esac
[[ "$(uname -s):$(uname -m)" == Darwin:x86_64 && "$EUID" != 0 ]] || { echo '请在 Intel Mac 上用普通用户运行。'; exit 2; }
app="$PWD/Clevo Fingerprint Trial.app"
if [[ -e "$app" ]]; then
    [[ ! -L "$app" ]] && /usr/bin/codesign --verify --strict "$app" || exit 2
else
    bash build-app.sh
fi
state="$HOME/Library/Application Support/ClevoFingerprintTrial"
runtime="$state/Reader-v2"
for dir in "$state" "$runtime"; do
    [[ ! -L "$dir" ]] || { echo '拒绝使用符号链接作为读头运行目录。'; exit 2; }
    if [[ ! -e "$dir" ]]; then /bin/mkdir -m 700 "$dir"; fi
    [[ -d "$dir" && -O "$dir" ]] || { echo '读头运行目录不属于当前用户。'; exit 2; }
done
if [[ ! -f "$runtime/gui_worker.py" ]]; then
    test -z "$(/bin/ls -A "$runtime")" || { echo '读头目录已有未完成安装。'; exit 2; }
    /usr/bin/ditto Reader "$runtime"
else
    /usr/bin/cmp Reader/gui_worker.py "$runtime/gui_worker.py" || { echo '读头组件版本不符，未覆盖。'; exit 2; }
fi
pinned=b33eda1f698b34bc3c15da727c17c7858e7b3a6cf3bd140897f0798a129ff00d
check() { [[ "$(/usr/bin/shasum -a 256 "$1" | /usr/bin/cut -d' ' -f1)" == "$pinned" ]]; }
if [[ ! -f "$runtime/vendor.cab" ]] || ! check "$runtime/vendor.cab"; then
    tmp="$(mktemp "$runtime/.vendor.XXXXXXXX")"
    trap 'rm -f -- "$tmp"' EXIT
    old="$HOME/Downloads/clevo-0078-vendor.cab"
    previous="$HOME/Downloads/clevo-fingerprint-trial-intel/Clevo Fingerprint Trial/Reader/vendor.cab"
    if [[ -f "$old" ]] && check "$old"; then
        cp "$old" "$tmp"
    elif [[ -f "$previous" ]] && check "$previous"; then
        cp "$previous" "$tmp"
    else
        /usr/bin/curl -fL --proto '=https' --max-time 90 --max-filesize 4194304 \
          'https://catalog.s.download.windowsupdate.com/d/msdownload/update/driver/drvs/2018/05/fc272977-aa07-4c5c-9615-db6aa19ebeea_a39db82f80f6d8eaed8812310dbfac481ffe638b.cab' -o "$tmp"
    fi
    check "$tmp" || { echo '原厂 CAB 校验不符，未打开读头。'; exit 2; }
    mv -f "$tmp" "$runtime/vendor.cab"
fi
(cd "$runtime"; /bin/bash setup-local.sh)
(cd "$runtime"; matcher/.venv/bin/python -BEs -c 'import sys; sys.path.insert(0, "."); from clevo0078 import USB; USB(); print("libusb OK")')
echo '读头组件已准备好。'
if [[ "${1:-}" != --prepare-only ]]; then /usr/bin/open "$PWD/Clevo Fingerprint Trial.app"; fi
