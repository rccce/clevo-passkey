#!/bin/bash
set -euo pipefail
umask 077
cd -P -- "$(dirname -- "$0")"
[[ "$(uname -s):$(uname -m)" == Darwin:x86_64 && "$EUID" != 0 ]] || { echo '请在 Intel Mac 上用普通用户运行。'; exit 2; }
app="$PWD/Clevo Fingerprint Trial.app"
if [[ -e "$app" ]]; then
    [[ ! -L "$app" ]] && /usr/bin/codesign --verify --strict "$app" || exit 2
else
    bash build-app.sh
fi
pinned=b33eda1f698b34bc3c15da727c17c7858e7b3a6cf3bd140897f0798a129ff00d
check() { [[ "$(/usr/bin/shasum -a 256 "$1" | /usr/bin/cut -d' ' -f1)" == "$pinned" ]]; }
if [[ ! -f Reader/vendor.cab ]] || ! check Reader/vendor.cab; then
    tmp="$(mktemp "$PWD/Reader/.vendor.XXXXXXXX")"
    trap 'rm -f -- "$tmp"' EXIT
    old="$HOME/Downloads/clevo-0078-vendor.cab"
    if [[ -f "$old" ]] && check "$old"; then
        cp "$old" "$tmp"
    else
        /usr/bin/curl -fL --proto '=https' --max-time 90 --max-filesize 4194304 \
          'https://catalog.s.download.windowsupdate.com/d/msdownload/update/driver/drvs/2018/05/fc272977-aa07-4c5c-9615-db6aa19ebeea_a39db82f80f6d8eaed8812310dbfac481ffe638b.cab' -o "$tmp"
    fi
    check "$tmp" || { echo '原厂 CAB 校验不符，未打开读头。'; exit 2; }
    mv -f "$tmp" Reader/vendor.cab
fi
bash Reader/setup-local.sh
Reader/matcher/.venv/bin/python -BEs -c 'import sys; sys.path.insert(0, "Reader"); from clevo0078 import USB; USB(); print("libusb OK")'
echo '安装完成。保留所在文件夹，在 Finder 打开 Clevo Fingerprint Trial.app。'
/usr/bin/open "$PWD/Clevo Fingerprint Trial.app"
