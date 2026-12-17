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
- Bundle IDs get the certificate's team ID appended, like Apple ID installs. An explicit (single App ID) profile works the same way: its entitlements are signed in unchanged and each app keeps its own bundle ID (2.28+).

## Build / test

    SL=/path/to/base-1.46 OUT=/tmp/deps SDK=/path/to/iPhoneOS16.5.sdk sh tools/build_deps.sh
    SDK=... SL=... DEPS=/tmp/deps/ios/libdeps.a ./build_certs.sh       # BSCerts.dylib
    sh tests/run_tests.sh /path/to/base-1.46 /tmp/deps/linux/libdeps.a   # Linux tests (OpenSSL fixtures, full sign of a test app)

Ship like BSZipIPA: `python3 addon/tools/inject.py <2.24 binary> <out> @executable_path/BSCerts.dylib`, put BSCerts.dylib in
`Payload/Benstore.app/`, bump the version.

## Limits

- On cellular, certificate installs (and moving/re-signing Snowstore with a certificate) need Settings → Advanced → Cellular installs (Experimental) and LocalDevVPN, like Apple ID installs (2.33). Without that option, cellular can't install. No-VPN mode works on the Wi-Fi with the relay only.
- An app already on the phone from a different team must be deleted before it can be installed with the certificate.
- Snowstore itself keeps using the Apple ID (re-signing it with another team would lose its Keychain).
- Revocation isn't checked yet (the list says "revocation not checked").

## 2.26: no 3-app limit

- While a certificate is selected, the Apps tab slot meter shows ∞ (the meter is rewritten after -[BSAppsVC updateSetupCard]); otherwise it counts only Apple ID apps.
- Apps signed with a certificate never count toward the Apple ID's 3 slots.
- -[BSStore makeRoom:ctx:installing:retry:backup:] (3-app limit / park picker) is skipped for certificate installs.
- -[BSApp lifeFraction] runs over 365 days for certificate apps; the text already uses the real expiry.
- -[BSStore refreshOne:ctx:]: Refresh All (and background refresh) skips certificate apps until 30 days before expiry; they are never re-signed with the Apple ID.

## 2.27: never replaces an app

- Root cause of 2.26's 'a 4th app replaces one': Snowstore and iOS key apps by bundle ID, and installing with an ID that's already used overwrites that app on the phone. Snowstore's installIPA then drops the old entry, or later shelves it as 'isn't on this iPhone anymore'. 2.26 only skipped makeRoom, but no limit error or picker is involved here. It happened when a certificate install reused an ID: a single-App-ID profile gives every app the same ID, and so do two copies of the same app under a wildcard profile.
- New apps signed with a certificate get an unused ID (bscert_pick_bundle_id): original ID + team, then .copy2, .copy3 and so on. A single-App-ID profile refuses a second app with a clear message.
- No silent fallback: if a certificate is selected but can't be used (ctx layout check failed), installs stop with an error instead of using the Apple ID.
- Apple ID mode: the 'Out of room' picker (-[ui storeChooseApp:message:options:] during makeRoom) hides certificate apps.
- The meter reads like '3/∞ apps' (the number of apps signed with a certificate). It redraws on BSChanged, which fires when you pick, clear or delete a certificate.
- Tests: installs 5 copies of the same app in certificate mode, models Snowstore's dedupe and iOS replacement, and asserts nothing is removed.

## 2.28: single-App-ID profiles

- FlareStore-style profiles have one fixed App ID (e.g. TEAM.net.elephant5983.ursama-jor4178). It was parsed correctly from Entitlements/application-identifier, but 2.25-2.26 forced every app to that bundle ID, and 2.27 refused a second app. ESign, Feather and zsign keep the app's own bundle ID and use the profile's entitlements as they are. iOS installs that, though features tied to the App ID (alternate icons, keychain groups, push) may not work in apps whose bundle ID differs from it. 2.28 does the same: sl_dev_profile only checks wildcard profiles, and bscert_pick_bundle_id names apps for explicit profiles like for '*'.
- Counter: in certificate mode N = every app Snowstore installed that's on the phone (userApps, not counting Snowstore itself).

## 2.29: files that aren't IPAs

- 'Couldn't unpack the app: not a valid IPA (zip)' is miniz's mz_zip_reader_init_file failing: the file has no zip end record, or it couldn't be opened. The Apple ID path fails the same way. bscert_sniff_ipa reads the first 4 KB and the last 66 KB and names what the file really is: HTML, JSON, Git LFS pointer, .deb, Mach-O, gzip/7z/rar/xar, plist, a cut-off zip, or empty.
- -[BSStore installIPA:] (every install entry point: Files, share sheet, Sources downloads, zip/remote installs) refuses such a file with that reason. The certificate unpack step also reports it, plus errno if the file couldn't be opened.
- Tests: the sniffer against a real zip, a cut-off copy, HTML, an LFS pointer, GitHub JSON, a .deb, a Mach-O and an empty file. Optional env BSCERT_REAL_IPA / BSCERT_REAL_DEB run real files (RainTweak.ipa v1.2.0 and its .deb were checked).

## 2.30: app extensions (VPN apps)

- Root cause of 'LocalDevVPN installs but won't connect': base-1.46's sl_flow_install_cached always signs with strip_extensions = 1, which deletes PlugIns/, Extensions/ and Watch/ (it saves App IDs on free Apple IDs). BSCerts compiles that same sl_flow.c, so certificate installs lost every extension too. LocalDevVPN's NETunnelProviderProtocol.providerBundleIdentifier is Bundle.main.bundleIdentifier + ".TunnelProv" (ContentView.swift), so the system had no packet-tunnel provider to start. (Even with the folder kept, sl_sign.c's walk() signs nested bundles with no entitlements and keeps their original bundle ID, which isn't under the renamed app's ID.)
- tools/patch_core.sh makes BSCerts' own copies of sl_flow.c and sl_sign.c with two one-line hooks (the build fails if either doesn't apply): strip_extensions = bscert_strip_extensions() (0 for certificate installs) and walk() signs each nested bundle with bscert_nested_ents(dir). Apple ID installs (Benstore's own core) are unchanged.
- Before signing (sl_dev_profile), each .appex in PlugIns/ and Extensions/ gets a bundle ID under the app's new one (bscert_nested_bundle_id: "<old app ID>.X" becomes "<new app ID>.X", others "<new app ID>.<last part>"), the certificate's profile as embedded.mobileprovision, and a fresh seal. Watch apps are still removed.
- Extension entitlements (bscert_appex_entitlements): what its binary was signed with (bscert_macho_entitlements reads the fake-signed IPA's entitlement blob, thin or fat), limited to what the profile grants. Array values are intersected, so networkextension stays [packet-tunnel-provider]. application-identifier is TEAM.<extension ID> for wildcard profiles, or the profile's fixed one. team-identifier and get-task-allow come from the profile. Anything the profile lacks is left out and named in the log. Extensions are signed before the app seals them (inner first).
- The main app's entitlements are unchanged (the profile's, wildcard filled in).
- Tests: a LocalDevVPN-shaped app (main + PlugIns/TunnelProv.appex + Watch) with a wildcard and a FlareStore-style single-App-ID profile that grant Network Extension. They check that the extension is kept with ID <app>.TunnelProv, its profile, entitlements and certificate signature, the app's seal covering it, the refresh path, and the Watch app gone. The real LocalDevVPN 1.4.0 IPA was run through it with BSCERT_REAL_IPA.
- Apps installed with 2.25-2.29 have no extensions in their cache; delete and install them again to get them.

## 2.31: re-sign Snowstore with a certificate

- Certificates screen: new section "Snowstore Itself", one row per certificate, "Re-sign Snowstore with this cert".
- resign_self signs the running bundle (NSBundle.mainBundle.bundlePath) with bscert_install_cached, forced bundle ID = the current one (in place) or com.mymculture.benstore.<TEAM> (copy alongside). Connects with -[BSStore connect:] (cellular too with Cellular installs, since 2.33), runs inside -[BSStore run:].
- The running team is read from the running app's embedded.mobileprovision. Same team as the certificate: in place, with sl_rp_set_self_install so Snowstore closes for iOS to finish. Different team: the alert offers the copy alongside, or trying in place (iOS refuses with MismatchedApplicationIdentifierEntitlement; the error explains).
- h_src: cache "_self" (Snowstore's own update/refresh) uses self_cert(), the imported certificate whose team signed the running Snowstore, if there is one.

## 2.32: moving Snowstore to a certificate automatically

- One tap: a "Move Snowstore to this cert" banner on the Certificates screen (and "Move Snowstore to cert" on the Settings row) while Snowstore isn't running on an imported certificate's team. Confirm once.
- build_migration packs BSStore.docs into core.zip (everything except app caches) and caches.zip (Apps/<cacheDir>/), with bscert_zip_tree (miniz, stored), plus migrate.plist: the NSUserDefaults domain, every Keychain generic password of the app (certificate and Apple ID passwords), the old bundle ID and a move id. bscert_set_migrate_dir puts that folder in the signed copy as BSMigrate/ (prepare_app; any other sign removes BSMigrate/). It isn't encrypted: it only exists inside the app bundle on the iPhone (the install goes over the local pairing connection), and a key would have to sit next to it.
- The copy is com.mymculture.benstore.<TEAM> (iOS won't let another team replace the Apple ID app). After the install Snowstore opens it (LSApplicationWorkspace; if iOS blocks that, the message says to tap it).
- Copy, first launch (constructor, before BSStore loads): import_migration unzips core.zip into Application Support/Benstore, restores defaults and Keychain items, points account.plist BenstoreBundleID at itself, and unpacks caches.zip in the background. BSMigratedID stops it running twice (the bundle is read-only, so the payload can't be deleted; the next in-place re-sign drops it).
- Then remove_old_snowstore: connect (pairing + VPN), check that the old bundle ID is installed with executable "Benstore", and sl_device_uninstall it. Never any other app. It retries on later launches if the connection isn't up.
- auto_self_check (on foreground, at most every 6 h): re-sign in place when the running profile expires within 5 days or the certificate has a newer profile. "_self" updates and refreshes use the certificate and the running bundle ID.
- Tests: core/caches zip round-trip.

## 2.33: certificate installs on cellular

- On cellular with Cellular installs (Experimental) on, -[BSStore connect:] sets ctx.deferred and doesn't connect. cert_install used to refuse then. Now, like the Apple ID path, it signs and packs with dev NULL (bscert_install_cached leaves <cache>/install.ipa), calls -[BSStore cellularDataOff], connects, installs install.ipa with sl_device_install, and calls -[BSStore finishCellular:] (data back on). In a batch (ctx.batch, Refresh All) data stays off for the next app; refreshAll / cleanup: finish up.
- resign_self (move / re-sign Snowstore, auto re-sign, "_self" updates) does the same. An in-place re-sign sets selfInstalling while asking for data off, so CellularDataOffPending is saved and the next launch asks to turn data back on.
- remove_old_snowstore calls -[BSStore goLive:] when the connection is deferred; cleanup: turns data back on.
- Limits: without the Cellular installs option, connect: fails on cellular as before. No-VPN mode works on its Wi-Fi only. Headless (background) jobs on cellular are refused by connect:, as for the Apple ID.

## 2.34: the Settings "Apple ID" row opens Certificates

- Settings > Apple ID, signed in: row 0 is "Apple ID" (detail: the email). -[BSSettingsVC tableView:didSelectRowAtIndexPath:] only handles Sign In (signed out), row 2 (App IDs) and row 3 (Sign Out), so row 0 did nothing. BSCerts' h_select passed it through unchanged.
- Now h_select opens BSCertsVC for section 0 row 0 when BSStore.signedIn (and still for the added "Certificates (.p12)" row). Signed out, row 0 is "Sign In" and goes to the original handler. If there is no navigation controller, the screen is presented in one.
- The Certificates screen's "Apple ID (free, 7 days)" row is explicitly selectable; the "Move Snowstore to this cert" header clips its contents.
