# Snowstore Buddy

A second copy of Snowstore with its own bundle ID (`com.mymculture.snowstorebuddy`, name "Snowstore Buddy"). You install it once with your
certificate, so it stays valid as long as the certificate does. When Snowstore (signed with your Apple ID) expires, open the buddy: it
re-signs Snowstore with the same certificate and installs it over the expired copy.

Download: https://benjaminsoble91-eng.github.io/benstore/buddy/SnowstoreBuddy.ipa

## Use it

1. In Snowstore 2.30+, pick your Flarestore certificate under Settings → Apple ID → Certificates, then install SnowstoreBuddy.ipa
   (Files / share sheet). It is signed with the certificate. It installs as com.mymculture.snowstorebuddy.<TEAM>, next to Snowstore.
2. Open Snowstore Buddy once and set it up the way you set up Snowstore. Import the certificate under Settings → Apple ID → Certificates
   (the Flarestore zip, whose password is read from its .txt, or .p12 + .mobileprovision; the password goes in the Keychain), then do the
   pairing / LocalDevVPN (or No-VPN) setup. No Apple ID is needed.
3. When Snowstore expires (or any time), open the buddy and tap **Re-sign latest Snowstore**. It downloads the IPA that update.json points
   to, checks its sha256, signs it with the certificate (BSCerts: single-App-ID profiles, app extensions) and installs it over Wi-Fi.
   **Re-sign an IPA from Files…** does the same with a Snowstore IPA you pick.

The prompt appears each time the buddy launches. To see it again, swipe the buddy away and reopen it.

## What happens to Snowstore and its data

- The buddy keeps Snowstore's bundle ID: the one already on the iPhone (com.mymculture.benstore, or com.mymculture.benstore.<TEAM>), or
  com.mymculture.benstore if none is installed. So you get no duplicate.
- **The first time** (Snowstore currently signed with your Apple ID), iOS refuses to let another team replace it
  (MismatchedApplicationIdentifierEntitlement). The buddy says so. Delete Snowstore from the Home Screen, then re-sign again. Deleting
  Snowstore removes its data: settings, pairing, imported certificates and its app list. Apps it installed stay on the iPhone. Set Snowstore up
  again afterwards: pairing, then import the certificate.
- **After that**, re-signing with the same certificate replaces Snowstore in place and keeps its data.
- A Snowstore signed with a certificate can't update or refresh itself with the Apple ID, because that would be a different team again. Update it
  from the buddy: "Re-sign latest Snowstore" installs the newest version.

## Limits

- Needs Wi-Fi and the same install connection as any Snowstore install (LocalDevVPN or the No-VPN relay, plus pairing in the buddy).
- If the certificate is revoked, the buddy and everything signed with it stop opening. That includes the re-signed Snowstore. Re-signing with a
  revoked certificate fails. Use another certificate, or go back to the Apple ID (delete and reinstall Snowstore the usual way).
- The buddy never refreshes itself with an Apple ID. To renew it, install SnowstoreBuddy.ipa again from Snowstore with a valid certificate.
- The buddy is a full Snowstore underneath, so it can install other apps too. Snowstore stays the place for that.

## Build

`app/BSBuddy.m` is the only new code. It adds the prompt and wraps `-[BSStore installSource:cache:forced:ctx:app:]`: for the install it started, it
passes Snowstore's bundle ID as `forced`, so BSCerts keeps it instead of picking a new one. It also refuses Apple ID self-refresh. Signing,
certificate import and installing are Snowstore's own code (BSCerts.dylib, Benstore's installer).

    SDK=/path/to/iPhoneOS16.5.sdk SL=/path/to/base-1.46 DEPS=/path/to/ios/libdeps.a sh build_buddy.sh ../Benstore.ipa SnowstoreBuddy.ipa

This compiles BSBuddy.dylib and adds `LC_LOAD_WEAK_DYLIB @executable_path/BSBuddy.dylib` with `tools/inject.py`. It sets the bundle ID, name and URL scheme
(snowstorebuddy), version 1.0, and build 900000, so the buddy never offers itself Snowstore updates. 1.0 is built from Snowstore 2.30.
