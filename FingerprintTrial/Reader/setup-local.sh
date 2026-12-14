#!/usr/bin/env bash
set -euo pipefail
umask 077
cd -P -- "$(dirname -- "$0")"
if [ "$#" -ne 0 ]; then
    echo '用法：bash setup-local.sh' >&2
    exit 2
fi
if [ "$(id -u)" -eq 0 ]; then
    echo '请用普通用户运行，不要 sudo。' >&2
    exit 1
fi
bash matcher/build.sh --wheel
matcher/.venv/bin/python -IB -m pip --disable-pip-version-check install --only-binary=:all: pycryptodomex==3.24.2
matcher/.venv/bin/python -IBE -c 'from Cryptodome.Cipher import AES; assert AES.block_size==16; print("本地模板加密依赖 OK")'
printf '%s\n' '已准备好。运行：bash fingerprint.sh enroll'
