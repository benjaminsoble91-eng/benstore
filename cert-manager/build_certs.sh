#!/bin/sh
# Builds BSCerts.dylib (certificate manager, Snowstore 2.25+). Needs clang + ld64.lld, an iOS SDK, the base-1.46 source
# (SL, for Benstore's signer) and libdeps for iOS (tools/build_deps.sh).
# Usage: SDK=/path/to/iPhoneOS16.5.sdk SL=/path/to/base-1.46 DEPS=/path/to/ios/libdeps.a ./build_certs.sh
set -e
cd "$(dirname "$0")"
: "${SDK:?set SDK}" "${SL:?set SL to the base-1.46 source}" "${DEPS:?set DEPS to the iOS libdeps.a from tools/build_deps.sh}"
TP=$SL/third_party
GEN=$(mktemp -d); trap 'rm -rf $GEN' EXIT
sh tools/patch_core.sh "$SL" "$GEN"   # keep app extensions + sign them (2.30)
clang -target arm64-apple-ios15.0 -isysroot "$SDK" -O2 -fobjc-arc -fvisibility=hidden -Wall -Wno-unused-parameter -Wno-unused-function \
  -I$TP/mbedtls/include -I$TP/libplist/include -I$TP/miniz -include $SL/build/plist_rename.h -I$SL/core -Iapp \
  -fuse-ld=lld -dynamiclib -install_name @executable_path/BSCerts.dylib \
  app/BSCerts.m app/bscert_core.c app/bscert_sign.c $GEN/sl_flow.c $GEN/sl_sign.c $SL/core/sl_util.c $SL/core/sl_zip.c "$DEPS" \
  -framework Foundation -framework UIKit -framework Security -framework UniformTypeIdentifiers -lz -lobjc \
  -Wl,-adhoc_codesign -o BSCerts.dylib
echo "built BSCerts.dylib"
