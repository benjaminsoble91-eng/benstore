#!/bin/sh
# Builds BSNoVPN.dylib (No-VPN mode, Snowstore 2.23+). Loaded by its own LC_LOAD_WEAK_DYLIB in Benstore's binary,
# next to BSStrip.dylib, so BSStrip and its fixed offsets are untouched. Usage: SDK=/path/to/iPhoneOS.sdk ./build_novpn.sh
set -e
cd "$(dirname "$0")"
: "${SDK:?set SDK to an iPhoneOS .sdk folder}"
clang -target arm64-apple-ios14.0 -isysroot "$SDK" -fobjc-arc -O2 -Wall -Wextra -Wno-unused-parameter \
  -fuse-ld=lld -dynamiclib -install_name @executable_path/BSNoVPN.dylib \
  -framework Foundation -framework UIKit -lobjc -Wl,-adhoc_codesign -o BSNoVPN.dylib src/BSNoVPN.m
echo "built BSNoVPN.dylib"
