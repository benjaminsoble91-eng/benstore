# Certificate manager (Snowstore 2.25)

Use a signing certificate you bought (Flarestore and similar shops: a `.p12`, its password and a `.mobileprovision`,
usually in a `.zip`) instead of the free Apple ID. Apps signed with it last as long as the certificate/profile
(usually a year) instead of 7 days, and there's no 3-app limit.

## Importing a certificate

1. Settings → Apple ID → **Certificates (.p12)** → **Import Certificate…**
2. Pick the **.zip** you got from the shop (the `.p12` and `.mobileprovision` can be in any folder inside it), or pick the
   `.p12` and `.mobileprovision` together. Sharing the zip/.p12 to Snowstore or choosing it with Add App works too.
3. If the zip has a password `.txt` (e.g. `Password: abc123`), it's tried automatically. Otherwise Snowstore asks for it.
4. The list shows the certificate name, team, profile type and expiry. Tap a certificate to sign new apps with it, or
   **Apple ID** to go back. Swipe left to delete.

The password goes in the iPhone's Keychain (this device only); the files stay in Snowstore's private folder.

## How it works

- `app/BSCerts.m`: BSCerts.dylib (UI, storage, hooks). It hooks `-[BSStore installSource:cache:forced:ctx:app:]`: a new app
  added while a certificate is selected, or an app that was installed with one, is signed with Benstore's own signer
  (`base-1.46/core`, compiled into the dylib like BSLC.dylib) using the imported certificate + profile, then installed with
  Benstore's own `sl_device_install` (same pairing file / LocalDevVPN / No-VPN relay as before). Everything else
  (Snowstore itself, apps installed with an Apple ID) goes the original way. Apple ID sign-in is put off until a job really
  needs it, so you can install with a certificate without being signed in.
- `app/bscert_sign.c`: supplies the profile (instead of Apple's `downloadTeamProvisioningProfile`) and fills in wildcard App IDs
  (`TEAMID.*` → `TEAMID.<bundle id>` in `application-identifier` and `keychain-access-groups`).
- `app/bscert_core.c`: .p12 reader (MAC/password check, AES/PBES2, 3DES, unencrypted bags; RC2 certificate bags via iOS's
  `SecPKCS12Import`), profile reader (team, expiry, type, devices, whether it includes the certificate), zip scanner.
- Bundle IDs get the certificate's team ID appended, like Apple ID installs. An explicit (non-wildcard) profile signs only its own bundle ID.

## Build / test

    SL=/path/to/base-1.46 OUT=/tmp/deps SDK=/path/to/iPhoneOS16.5.sdk sh tools/build_deps.sh
    SDK=... SL=... DEPS=/tmp/deps/ios/libdeps.a ./build_certs.sh       # BSCerts.dylib
    sh tests/run_tests.sh /path/to/base-1.46 /tmp/deps/linux/libdeps.a   # Linux tests (OpenSSL fixtures, full sign of a test app)

Ship like BSZipIPA: `python3 addon/tools/inject.py <2.24 binary> <out> @executable_path/BSCerts.dylib`, put BSCerts.dylib in
`Payload/Benstore.app/`, bump the version.

## Limits

- Installing with a certificate needs Wi-Fi (the Experimental cellular-install path isn't wired up for it).
- An app already on the phone from a different team must be deleted before it can be installed with the certificate.
- Snowstore itself keeps using the Apple ID (re-signing it with another team would lose its Keychain).
- Revocation isn't checked yet (the list says "revocation not checked").

## 2.26: no 3-app limit

- While a certificate is selected, the Apps tab slot meter shows ∞ (the meter is rewritten after -[BSAppsVC updateSetupCard]); otherwise it counts only Apple ID apps.
- Apps signed with a certificate never count toward the Apple ID's 3 slots.
- -[BSStore makeRoom:ctx:installing:retry:backup:] (3-app limit / park picker) is skipped for certificate installs.
- -[BSApp lifeFraction] runs over 365 days for certificate apps; the text already uses the real expiry.
- -[BSStore refreshOne:ctx:]: Refresh All (and background refresh) skips certificate apps until 30 days before expiry; they are never re-signed with the Apple ID.
