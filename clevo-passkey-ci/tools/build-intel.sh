#!/usr/bin/env bash
set -euo pipefail
cd -P -- "$(dirname -- "$0")/.."
[[ "$(uname -s)" == Darwin && "$(uname -m)" == x86_64 ]] || { echo 'Requires macOS Intel runner' >&2; exit 1; }
xcodegen generate --spec project.yml
derived="$PWD/.ci-derived"
mkdir -p dist
{
  uname -m
  sw_vers
  xcodebuild -version
  xcrun --sdk macosx --show-sdk-version
  xcodegen --version
} > dist/build-info.txt
xcodebuild -project ClevoPasskey.xcodeproj -scheme ClevoPasskey \
  -configuration Release -destination 'generic/platform=macOS' -derivedDataPath "$derived" \
  ARCHS=x86_64 ONLY_ACTIVE_ARCH=NO CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO build
app="$derived/Build/Products/Release/ClevoPasskey.app"
appex="$app/Contents/PlugIns/ClevoProvider.appex"
test -x "$app/Contents/MacOS/ClevoPasskey"
test -x "$appex/Contents/MacOS/ClevoProvider"
for binary in "$app/Contents/MacOS/ClevoPasskey" "$appex/Contents/MacOS/ClevoProvider"; do
  test "$(xcrun lipo -archs "$binary")" = x86_64
done
test "$(/usr/libexec/PlistBuddy -c 'Print :NSExtension:NSExtensionPointIdentifier' "$appex/Contents/Info.plist")" = com.apple.authentication-services-credential-provider-ui
/usr/bin/ditto -c -k --keepParent "$app" dist/ClevoPasskey-Intel-Unsigned.zip
/usr/bin/unzip -tq dist/ClevoPasskey-Intel-Unsigned.zip
(cd dist; /usr/bin/shasum -a 256 ClevoPasskey-Intel-Unsigned.zip > SHA256SUMS)
