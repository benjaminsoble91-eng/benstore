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
F=$(mktemp -d); W=$(mktemp -d); G=$(mktemp -d); trap 'rm -rf $F $W $G' EXIT
sh tools/patch_core.sh $SL $G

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
# 2.30: certificate shops' profiles grant Network Extension types as an array (Flarestore-style single App ID too)
for fn, aid in (('ne.plist', 'ABCDE12345.*'), ('ne-explicit.plist', 'ABCDE12345.net.elephant5983.ursama-jor4178')):
    p = plistlib.loads(prof('Test NE', aid, [], True)); e = p['Entitlements']
    e['com.apple.developer.networking.networkextension'] = ['app-proxy-provider', 'content-filter-provider', 'packet-tunnel-provider', 'dns-proxy', 'dns-settings', 'relay', 'app-push-provider']
    e['com.apple.developer.networking.vpn.api'] = ['allow-vpn']
    e['com.apple.security.application-groups'] = ['group.net.elephant5983.shared']
    e['aps-environment'] = 'production'
    open(os.path.join(d, fn), 'wb').write(plistlib.dumps(p))
PY
openssl cms -sign -nodetach -binary -outform DER -in profile.plist -signer ca.pem -inkey ca.key -out profile.mobileprovision
openssl cms -sign -nodetach -binary -outform DER -in explicit.plist -signer ca.pem -inkey ca.key -out explicit.mobileprovision
openssl cms -sign -nodetach -binary -outform DER -in ne.plist -signer ca.pem -inkey ca.key -out ne.mobileprovision
openssl cms -sign -nodetach -binary -outform DER -in ne-explicit.plist -signer ca.pem -inkey ca.key -out ne-explicit.mobileprovision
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
# 2.30: a LocalDevVPN-shaped app: main app + PlugIns/TunnelProv.appex, both fake-signed with the entitlements they ask for
mkdir -p vpn/Payload/VPN.app/PlugIns/TunnelProv.appex
python3 - vpn/Payload/VPN.app <<'PY'
import struct, sys, plistlib, os
def macho(path, ents):
    def seg(name, vmaddr, vmsize, fileoff, filesize, prot):
        return struct.pack('<II16sQQQQiiII', 0x19, 72, name, vmaddr, vmsize, fileoff, filesize, prot, prot, 0, 0)
    eb = struct.pack('>II', 0xfade7171, 8 + len(ents)) + ents
    sb = struct.pack('>III', 0xfade0cc0, 12 + 8 + len(eb), 1) + struct.pack('>II', 5, 20) + eb
    cmds = (seg(b'__PAGEZERO', 0, 0x100000000, 0, 0, 0) + seg(b'__TEXT', 0x100000000, 0x4000, 0, 0x4000, 5) +
            seg(b'__LINKEDIT', 0x100004000, 0x4000, 0x4000, len(sb), 1) + struct.pack('<IIII', 0x1d, 16, 0x4000, len(sb)))
    hdr = struct.pack('<IiiIIIII', 0xfeedfacf, 0x100000c, 0, 2, 4, len(cmds), 0x200085, 0)
    open(path, 'wb').write((hdr + cmds).ljust(0x4000, b'\0') + sb); os.chmod(path, 0o755)
a = sys.argv[1]; NE = 'com.apple.developer.networking.networkextension'
macho(a + '/VPN', plistlib.dumps({NE: ['packet-tunnel-provider'], 'com.apple.developer.networking.vpn.api': ['allow-vpn']}))
macho(a + '/PlugIns/TunnelProv.appex/TunnelProv', plistlib.dumps({NE: ['packet-tunnel-provider'], 'com.apple.security.application-groups': ['group.com.jkcoxson.x'], 'keychain-access-groups': ['OLDTEAM123.com.jkcoxson.LocalDevVPN']}))
open(a + '/Info.plist', 'wb').write(plistlib.dumps({'CFBundleIdentifier': 'com.jkcoxson.LocalDevVPN', 'CFBundleExecutable': 'VPN', 'CFBundleName': 'LocalDevVPN', 'CFBundleShortVersionString': '1.4.0', 'CFBundleVersion': '1'}))
open(a + '/PlugIns/TunnelProv.appex/Info.plist', 'wb').write(plistlib.dumps({'CFBundleIdentifier': 'com.jkcoxson.LocalDevVPN.TunnelProv', 'CFBundleExecutable': 'TunnelProv', 'CFBundlePackageType': 'XPC!', 'NSExtension': {'NSExtensionPointIdentifier': 'com.apple.networkextension.packet-tunnel', 'NSExtensionPrincipalClass': 'TunnelProv.PacketTunnelProvider'}}))
os.makedirs(a + '/Watch/W.app', exist_ok=True); open(a + '/Watch/W.app/x', 'w').write('x')
PY
(cd vpn && zip -qr ../vpn.ipa Payload)
cd - >/dev/null

# ---- build + run ----
clang -g -fsanitize=address,undefined -fno-omit-frame-pointer -Wall -Wextra -Wno-unused-parameter -Wno-sign-compare -Wno-missing-field-initializers \
  -I$TP/mbedtls/include -I$TP/libplist/include -I$TP/miniz -I$SL/core -Iapp -o $W/t \
  tests/test_bscert.c app/bscert_core.c app/bscert_sign.c $G/sl_flow.c $G/sl_sign.c $SL/core/sl_util.c $SL/core/sl_zip.c $DEPS -lm 2>&1 | grep -v "core/sl_\|/sl_flow.c\|/sl_sign.c" || true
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
# ---- 2.30: the app extension is kept, renamed under the app's new ID, has the profile and its own entitlements ----
python3 - $W $F <<'PY'
import zipfile, plistlib, sys
W, F = sys.argv[1], sys.argv[2]; NE = 'com.apple.developer.networking.networkextension'
def ents(b):
    i = b.find(b'<?xml'); return plistlib.loads(b[i:b.find(b'</plist>', i) + 8])
for fn, prof, aid_main, aid_ext in (('installed-vpn.ipa', 'ne.mobileprovision', 'ABCDE12345.com.jkcoxson.LocalDevVPN.ABCDE12345', 'ABCDE12345.com.jkcoxson.LocalDevVPN.ABCDE12345.TunnelProv'),
                                    ('installed-vpn-explicit.ipa', 'ne-explicit.mobileprovision', 'ABCDE12345.net.elephant5983.ursama-jor4178', 'ABCDE12345.net.elephant5983.ursama-jor4178')):
    z = zipfile.ZipFile(W + '/' + fn); a = 'Payload/VPN.app/'; x = a + 'PlugIns/TunnelProv.appex/'; names = z.namelist()
    assert x + 'TunnelProv' in names, (fn, 'extension stripped')
    assert not any(n.startswith(a + 'Watch') for n in names), 'Watch app kept'
    mi = plistlib.loads(z.read(a + 'Info.plist')); xi = plistlib.loads(z.read(x + 'Info.plist'))
    assert mi['CFBundleIdentifier'] == 'com.jkcoxson.LocalDevVPN.ABCDE12345', mi['CFBundleIdentifier']
    assert xi['CFBundleIdentifier'] == mi['CFBundleIdentifier'] + '.TunnelProv', xi['CFBundleIdentifier']   # Bundle.main.bundleIdentifier + ".TunnelProv"
    assert z.read(x + 'embedded.mobileprovision') == open(F + '/' + prof, 'rb').read(), 'extension has no profile'
    me, xe = ents(z.read(a + 'VPN')), ents(z.read(x + 'TunnelProv'))
    assert me['application-identifier'] == aid_main and 'packet-tunnel-provider' in me[NE], me
    assert xe['application-identifier'] == aid_ext, xe
    assert xe[NE] == ['packet-tunnel-provider'], xe
    assert 'com.apple.security.application-groups' not in xe and 'aps-environment' not in xe, xe
    assert xe['keychain-access-groups'] == (['ABCDE12345.*'] if 'explicit' in fn else [aid_ext]), xe
    assert xe['com.apple.developer.team-identifier'] == 'ABCDE12345' and xe['get-task-allow'] is False, xe
    assert b'iPhone Distribution: Test Co (ABCDE12345)' in z.read(x + 'TunnelProv'), 'extension not signed with the certificate'
    cr = plistlib.loads(z.read(a + '_CodeSignature/CodeResources'))
    assert 'PlugIns/TunnelProv.appex/TunnelProv' in cr['files2'] and 'PlugIns/TunnelProv.appex/_CodeSignature/CodeResources' in cr['files2'], 'app seal misses the extension'
    print('NE app OK (%s): extension kept, %s, own profile + entitlements %s' % (fn, xi['CFBundleIdentifier'], xe[NE]))
PY
echo "all cert manager tests passed"
