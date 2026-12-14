#!/bin/bash
set -euo pipefail
umask 077
here="$(cd "$(dirname "$0")" && pwd)"
output="$1"
[[ -d "$output" ]]
app="$output/Clevo 指纹助手.app"
[[ ! -e "$app" && ! -L "$app" ]]
stage="$(mktemp -d "$output/.clevo-build.XXXXXX")"
trap 'rm -rf -- "$stage"' EXIT
build="$stage/Clevo 指纹助手.app"
mkdir -p "$build/Contents/MacOS" "$build/Contents/Resources"
cp "$here/Info.plist" "$build/Contents/"
cp "$here/verify.py" "$here/../Reader/matcher/consensus.py" "$build/Contents/Resources/"
/usr/bin/xcrun swiftc -swift-version 5 -parse-as-library -target x86_64-apple-macosx14.0 "$here/App.swift" -o "$build/Contents/MacOS/ClevoFingerprintLocal"
"$build/Contents/MacOS/ClevoFingerprintLocal" --self-test
/usr/bin/codesign --sign - --timestamp=none "$build"
/usr/bin/codesign --verify --strict "$build"
mv "$build" "$app"
