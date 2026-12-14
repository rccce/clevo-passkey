#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -euo pipefail
umask 077
cd -P -- "$(dirname -- "$0")"
if [ "$#" -gt 1 ]; then echo "usage: bash build.sh [--wheel|--native]" >&2; exit 2; fi
mode=${1:---wheel}
python=${PYTHON:-python3}
cxx=${CXX:-c++}
command -v "$python" >/dev/null || { echo "需要 Python 3" >&2; exit 1; }
command -v "$cxx" >/dev/null || { echo "需要 Xcode 命令行工具 (c++)" >&2; exit 1; }
tmp=$(mktemp -d "./.build.XXXXXXXX")
trap 'rm -f "$tmp/geometry.so" "$tmp/sigfm-pair"; rmdir "$tmp" 2>/dev/null || true' EXIT
case "$mode" in
--wheel)
    case "$("$python" -IB -c 'import sys; print("%d.%d"%sys.version_info[:2])')" in
        3.9) numpy=2.0.2 ;;
        3.10) numpy=2.2.6 ;;
        3.11) numpy=2.4.6 ;;
        3.12|3.13|3.14|3.15) numpy=2.5.5 ;;
        *) echo "请使用标准 CPython 3.9 至 3.15（非 free-threaded）。" >&2; exit 1 ;;
    esac
    link=-shared
    if [ "$(uname -s)" = Darwin ]; then link=-dynamiclib; fi
    "$cxx" -std=c++17 -O2 -fPIC "$link" geometry.cpp -o "$tmp/geometry.so"
    if [ -L .venv ] || { [ -d .venv ] && [ ! -f .venv/pyvenv.cfg ]; }; then
        echo "无法安全使用 matcher/.venv，请在新解压的目录构建。" >&2
        exit 1
    fi
    "$python" -IB -m venv .venv
    .venv/bin/python -IB -m pip --disable-pip-version-check install --only-binary=:all: \
        "numpy==$numpy" "opencv-python-headless==5.1.0.95"
    .venv/bin/python -IB -c 'import cv2; print("OpenCV",cv2.__version__); cv2.SIFT_create()'
    cat > "$tmp/sigfm-pair" <<'WRAP'
#!/bin/sh
set -eu
cd -P -- "$(dirname -- "$0")"
exec .venv/bin/python -IB ./score_pair.py
WRAP
    chmod 700 "$tmp/sigfm-pair"
    mv -f "$tmp/geometry.so" geometry.so
    ;;
--native)
    if ! command -v pkg-config >/dev/null; then echo "需要 pkg-config 和 OpenCV 开发库。" >&2; exit 1; fi
    if command -v brew >/dev/null; then
        for package in opencv opencv@4; do
            prefix=$(brew --prefix "$package" 2>/dev/null || true)
            if [ -n "$prefix" ] && [ -d "$prefix/lib/pkgconfig" ]; then
                export PKG_CONFIG_PATH="$prefix/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
            fi
        done
    fi
    if pkg-config --exists 'opencv4 >= 4.5'; then pkg=opencv4
    elif pkg-config --exists opencv5; then pkg=opencv5
    else echo "未找到 OpenCV C++ 开发库，请改用 bash matcher/build.sh --wheel。" >&2; exit 1; fi
    echo "OpenCV $(pkg-config --modversion "$pkg")"
    # Complete standard headers otherwise included transitively by libstdc++.
    "$cxx" -std=c++17 -O2 -include algorithm -include cmath -include iterator \
        -include tuple -include string -include cstdlib $(pkg-config --cflags "$pkg") \
        pair.cpp sigfm/sigfm.cpp $(pkg-config --libs "$pkg") -o "$tmp/sigfm-pair"
    ;;
*) echo "usage: bash build.sh [--wheel|--native]" >&2; exit 2 ;;
esac
mv -f "$tmp/sigfm-pair" sigfm-pair
"$python" -IB selftest.py
