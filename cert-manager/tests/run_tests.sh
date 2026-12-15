#!/bin/sh
# Linux tests for the cert manager's C side (p12 / profile / zip reading, and a full sign of a tiny app with
# Benstore's signer + the imported-certificate glue). Needs clang, openssl, python3, zip.
# Usage: sh tests/run_tests.sh /path/to/base-1.46 [libdeps.a for Linux]
# (libdeps.a: SL=... OUT=/tmp/deps sh tools/build_deps.sh -> /tmp/deps/linux/libdeps.a)
set -e
cd "$(dirname "$0")/.."
SL=${1:?usage: run_tests.sh /path/to/base-1.46 [libdeps.a]}
DEPS=${2:-/tmp/bscert-deps/linux/libdeps.a}
[ -f "$DEPS" ] || SL=$SL OUT=$(dirname "$(dirname "$DEPS")") sh tools/build_deps.sh
TP=$SL/third_party
F=$(mktemp -d); W=$(mktemp -d); trap 'rm -rf $F $W' EXIT

# ---- fixtures ----
cd $F
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 3650 -subj "/CN=Test WWDR CA/O=Test" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout leaf.key -out leaf.csr -subj "/UID=ABCDE12345/CN=iPhone Distribution: Test Co (ABCDE12345)/OU=ABCDE12345/O=Test Co/C=US" 2>/dev/null
printf "keyUsage=critical,digitalSignature\nextendedKeyUsage=codeSigning\n" > ext
openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 365 -extfile ext -out leaf.pem 2>/dev/null
openssl x509 -in leaf.pem -outform DER -out leaf.der
openssl req -x509 -newkey rsa:2048 -nodes -keyout other.key -out other.pem -days 30 -subj "/CN=Other/OU=ZZZZZ99999" 2>/dev/null
openssl x509 -in other.pem -outform DER -out other.der
openssl pkcs12 -export -inkey leaf.key -in leaf.pem -certfile ca.pem -passout pass:test123 -out modern.p12
openssl pkcs12 -export -inkey leaf.key -in leaf.pem -passout pass:test123 -certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-3DES -macalg sha1 -out tdes.p12
openssl pkcs12 -export -inkey leaf.key -in leaf.pem -passout pass:test123 -certpbe NONE -out plaincert.p12
openssl pkcs12 -export -inkey leaf.key -in leaf.pem -passout pass:test123 -nomac -out nomac.p12
openssl pkcs12 -export -legacy -inkey leaf.key -in leaf.pem -passout pass:test123 -out rc2.p12 2>/dev/null ||
  openssl pkcs12 -export -inkey leaf.key -in leaf.pem -passout pass:test123 -certpbe PBE-SHA1-RC2-40 -keypbe PBE-SHA1-3DES -macalg sha1 -out rc2.p12
python3 - "$F" <<'PY'
import base64, plistlib, sys, datetime, os
d = sys.argv[1]; leaf = open(os.path.join(d, 'leaf.der'), 'rb').read()
now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
def prof(name, appid, devices, all_devices=False):
    p = {'AppIDName': 'Wildcard', 'Name': name, 'UUID': '11111111-2222-3333-4444-555555555555', 'TeamName': 'Test Co',
         'TeamIdentifier': ['ABCDE12345'], 'CreationDate': now, 'ExpirationDate': now + datetime.timedelta(days=360),
         'DeveloperCertificates': [leaf], 'Platform': ['iOS'], 'Version': 1,
         'Entitlements': {'application-identifier': appid, 'keychain-access-groups': ['ABCDE12345.*'],
                          'get-task-allow': False, 'com.apple.developer.team-identifier': 'ABCDE12345'}}
    if all_devices: p['ProvisionsAllDevices'] = True
    else: p['ProvisionedDevices'] = devices
    return plistlib.dumps(p)
open(os.path.join(d, 'profile.plist'), 'wb').write(prof('Test Ad Hoc', 'ABCDE12345.*', ['00008120-001a2b3c4d5e6f70', '00008030-000000000000002E']))
open(os.path.join(d, 'explicit.plist'), 'wb').write(prof('Test Enterprise', 'ABCDE12345.com.other.app', [], True))
PY
openssl cms -sign -nodetach -binary -outform DER -in profile.plist -signer ca.pem -inkey ca.key -out profile.mobileprovision
openssl cms -sign -nodetach -binary -outform DER -in explicit.plist -signer ca.pem -inkey ca.key -out explicit.mobileprovision
# a zip like the ones certificate shops send: p12 + profile + a password note (+ macOS junk)
mkdir -p z/MyCert z/__MACOSX/MyCert; cp modern.p12 "z/MyCert/Test Co.p12"; cp profile.mobileprovision "z/MyCert/Test Co.mobileprovision"
printf "Thanks for your order!\nPassword: test123\n" > "z/MyCert/password.txt"; echo junk > z/__MACOSX/MyCert/._x.p12
(cd z && zip -qr ../certs.zip .)
# a tiny app: thin arm64 Mach-O with __LINKEDIT + LC_CODE_SIGNATURE room, Info.plist
mkdir -p Payload/Demo.app
python3 - Payload/Demo.app/Demo <<'PY'
import struct, sys
def seg(name, vmaddr, vmsize, fileoff, filesize, prot):
    return struct.pack('<II16sQQQQiiII', 0x19, 72, name, vmaddr, vmsize, fileoff, filesize, prot, prot, 0, 0)
sb = struct.pack('>III', 0xfade0cc0, 12, 0) + b'\0' * 4
cmds = (seg(b'__PAGEZERO', 0, 0x100000000, 0, 0, 0) + seg(b'__TEXT', 0x100000000, 0x4000, 0, 0x4000, 5) +
        seg(b'__LINKEDIT', 0x100004000, 0x4000, 0x4000, len(sb), 1) + struct.pack('<IIII', 0x1d, 16, 0x4000, len(sb)))
hdr = struct.pack('<IiiIIIII', 0xfeedfacf, 0x100000c, 0, 2, 4, len(cmds), 0x200085, 0)
open(sys.argv[1], 'wb').write((hdr + cmds).ljust(0x4000, b'\0') + sb)
PY
chmod +x Payload/Demo.app/Demo
python3 -c "import plistlib; open('Payload/Demo.app/Info.plist','wb').write(plistlib.dumps({'CFBundleIdentifier':'com.example.demo','CFBundleExecutable':'Demo','CFBundleName':'Demo','CFBundleShortVersionString':'1.2','CFBundleVersion':'3'}))"
zip -qr app.ipa Payload
cd - >/dev/null

# ---- build + run ----
clang -g -fsanitize=address,undefined -fno-omit-frame-pointer -Wall -Wextra -Wno-unused-parameter -Wno-sign-compare -Wno-missing-field-initializers \
  -I$TP/mbedtls/include -I$TP/libplist/include -I$TP/miniz -I$SL/core -Iapp -o $W/t \
  tests/test_bscert.c app/bscert_core.c app/bscert_sign.c $SL/core/sl_flow.c $SL/core/sl_sign.c $SL/core/sl_util.c $SL/core/sl_zip.c $DEPS -lm 2>&1 | grep -v "core/sl_" || true
ASAN_OPTIONS=detect_leaks=0 $W/t $F $W

# ---- check what was signed ----
python3 - $W/installed.ipa $F/profile.mobileprovision <<'PY'
import zipfile, plistlib, sys
z = zipfile.ZipFile(sys.argv[1]); a = 'Payload/Demo.app/'
info = plistlib.loads(z.read(a + 'Info.plist'))
assert info['CFBundleIdentifier'] == 'com.example.demo.ABCDE12345', info['CFBundleIdentifier']
assert z.read(a + 'embedded.mobileprovision') == open(sys.argv[2], 'rb').read(), 'embedded profile changed'
exe = z.read(a + 'Demo')
i = exe.find(b'<?xml'); ents = plistlib.loads(exe[i:exe.find(b'</plist>', i) + 8])
assert ents['application-identifier'] == 'ABCDE12345.com.example.demo.ABCDE12345', ents
assert ents['keychain-access-groups'] == ['ABCDE12345.com.example.demo.ABCDE12345'], ents
assert ents['get-task-allow'] is False
assert b'iPhone Distribution: Test Co (ABCDE12345)' in exe, 'no CMS signature with the certificate'
assert a + '_CodeSignature/CodeResources' in z.namelist()
print('signed app OK: bundle ID, embedded profile, entitlements (wildcard filled in), signature')
PY
echo "all cert manager tests passed"
