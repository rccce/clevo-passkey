#!/bin/bash
set -euo pipefail
umask 077
cd -P -- "$(dirname -- "$0")"
app="$PWD/Clevo Fingerprint Trial.app"
[[ ! -L "$app" && ! -e "$app" ]] || { echo '应用已存在，保留原应用以免覆盖。'; exit 2; }
temp="$(mktemp -d "$PWD/.build.XXXXXXXX")"
build="$temp/Clevo Fingerprint Trial.app"
trap 'rm -rf -- "$temp"' EXIT
mkdir -p "$build/Contents/MacOS"
cp Info.plist "$build/Contents/"
/usr/bin/xcrun swiftc -swift-version 5 -parse-as-library -target x86_64-apple-macosx14.0 App.swift -o "$build/Contents/MacOS/ClevoFingerprint"
"$build/Contents/MacOS/ClevoFingerprint" --self-test
/usr/bin/codesign --sign - --timestamp=none "$build"
/usr/bin/codesign --verify --strict "$build"
mv "$build" "$app"
