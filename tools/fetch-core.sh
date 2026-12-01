#!/usr/bin/env bash
set -euo pipefail
VERSION=v26.11.9
ASSET=Xray-android-arm64-v8a.zip
BASE="https://github.com/XTLS/Xray-core/releases/download/$VERSION"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
curl -fL --retry 3 "$BASE/$ASSET" -o "$T/$ASSET"
echo "edcefc25b9b3195b11e18624c8269a969d6aabc39c6298a9a5ab29de15d46f3b  $T/$ASSET" | sha256sum -c -
unzip -q "$T/$ASSET" -d "$T/core"
mkdir -p app/src/main/jniLibs/arm64-v8a
install -m 755 "$T/core/xray" app/src/main/jniLibs/arm64-v8a/libxray.so
find "$T/core" -maxdepth 1 -iname 'license*' -exec cp {} app/src/main/assets/xray-license.txt \;
file app/src/main/jniLibs/arm64-v8a/libxray.so
