#!/bin/sh
# Builds SnowstoreBuddy.ipa from a Snowstore IPA (2.30+): BSBuddy.dylib + an extra LC_LOAD_WEAK_DYLIB in the Benstore binary,
# a new bundle ID / name / URL scheme, and a build number high enough that the buddy never offers itself Snowstore updates.
# Needs clang + ld64.lld, the iOS SDK, base-1.46 (for miniz) and the iOS libdeps.a (cert-manager/tools/build_deps.sh).
# Usage: SDK=... SL=/path/to/base-1.46 DEPS=/path/to/ios/libdeps.a ./build_buddy.sh Snowstore.ipa SnowstoreBuddy.ipa
set -e
cd "$(dirname "$0")"
: "${SDK:?set SDK}" "${SL:?set SL}" "${DEPS:?set DEPS}"
IN=${1:?Snowstore IPA}; OUT=${2:?output IPA}
case "$IN" in /*) ;; *) IN=$OLDPWD/$IN;; esac; case "$OUT" in /*) ;; *) OUT=$OLDPWD/$OUT;; esac
T=$(mktemp -d); trap 'rm -rf $T' EXIT
clang -target arm64-apple-ios15.0 -isysroot "$SDK" -O2 -fobjc-arc -fvisibility=hidden -Wall -Wno-unused-parameter \
  -I$SL/third_party/miniz -fuse-ld=lld -dynamiclib -install_name @executable_path/BSBuddy.dylib \
  app/BSBuddy.m "$DEPS" -framework Foundation -framework UIKit -framework UniformTypeIdentifiers -lz -lobjc \
  -Wl,-dead_strip -Wl,-adhoc_codesign -o $T/BSBuddy.dylib
python3 - "$IN" "$OUT" "$T" <<'PY'
import sys, zipfile, plistlib, subprocess, os
src, dst, T = sys.argv[1:4]; A = 'Payload/Benstore.app/'
zin = zipfile.ZipFile(src)
open(T + '/Benstore', 'wb').write(zin.read(A + 'Benstore'))
here = os.getcwd()
subprocess.check_call([sys.executable, os.path.join(here, 'tools/inject.py'), T + '/Benstore', T + '/Benstore.patched', '@executable_path/BSBuddy.dylib'])
zout = zipfile.ZipFile(dst, 'w', zipfile.ZIP_DEFLATED, compresslevel=9)
for info in zin.infolist():
    d = zin.read(info.filename)
    if info.filename == A + 'Benstore': d = open(T + '/Benstore.patched', 'rb').read()
    elif info.filename == A + 'Info.plist':
        fmt = plistlib.FMT_BINARY if d.startswith(b'bplist') else plistlib.FMT_XML
        p = plistlib.loads(d); snow = p['CFBundleShortVersionString']
        assert p['CFBundleIdentifier'] == 'com.mymculture.benstore', p['CFBundleIdentifier']
        p['CFBundleIdentifier'] = 'com.mymculture.snowstorebuddy'
        p['CFBundleDisplayName'] = p['CFBundleName'] = 'Snowstore Buddy'
        p['CFBundleShortVersionString'] = '1.0'; p['CFBundleVersion'] = '900000'   # above any Snowstore build: no self-updates
        p['BSBuddyBuiltFrom'] = snow
        p['CFBundleURLTypes'] = [{'CFBundleURLName': 'com.mymculture.snowstorebuddy', 'CFBundleURLSchemes': ['snowstorebuddy']}]
        d = plistlib.dumps(p, fmt=fmt)
    zi = zipfile.ZipInfo(info.filename, info.date_time); zi.external_attr = info.external_attr; zi.create_system = info.create_system
    zi.compress_type = zipfile.ZIP_STORED if info.filename.endswith('/') else zipfile.ZIP_DEFLATED
    zout.writestr(zi, d)
    if info.filename == A + 'BSCerts.dylib':
        zi = zipfile.ZipInfo(A + 'BSBuddy.dylib', info.date_time); zi.external_attr = info.external_attr; zi.create_system = info.create_system
        zi.compress_type = zipfile.ZIP_DEFLATED; zout.writestr(zi, open(T + '/BSBuddy.dylib', 'rb').read())
zout.close()
print('built', dst, 'from Snowstore', snow)
PY
