# Snowstore (formerly Benstore)

On-device iOS sideloader (Apple ID signing) + installer for Mac. The repo, bundle ID and update feed keep the benstore name so every older version can still update.

- **Mac installer:** [Snowstore-Installer.zip](https://benjaminsoble91-eng.github.io/benstore/Snowstore-Installer.zip)
- **iPhone app:** [Benstore.ipa](https://benjaminsoble91-eng.github.io/benstore/Benstore.ipa)
- **Snowstore Buddy (certificate re-signer):** [SnowstoreBuddy.ipa](https://benjaminsoble91-eng.github.io/benstore/buddy/SnowstoreBuddy.ipa). See below.

Both apps check `update.json` here and update themselves with one tap.

**Downgrade:** [all past versions](https://benjaminsoble91-eng.github.io/benstore/versions.html). Open the page in Safari, tap Get, then Share → Benstore. `update.json` → `versions` lists every build with its checksum.



## Snowstore Buddy: re-sign Snowstore with your certificate

A small companion that keeps Snowstore alive with a certificate (like Flarestore's) when the Apple ID signature expires.

1. In Snowstore 2.30+, select your certificate (Settings → Apple ID → Certificates) and install [SnowstoreBuddy.ipa](https://benjaminsoble91-eng.github.io/benstore/buddy/SnowstoreBuddy.ipa). It's signed with the certificate and has its own bundle ID, so it doesn't replace Snowstore.
2. Open the buddy, import the same certificate there (zip, or .p12 + .mobileprovision) and do the pairing / LocalDevVPN setup.
3. When Snowstore expires, open the buddy and tap **Re-sign latest Snowstore** (or pick an IPA from Files). Snowstore keeps its bundle ID and is replaced in place over Wi-Fi.

The first switch from Apple ID to certificate needs Snowstore deleted first (iOS won't let a different team replace an app), and that removes Snowstore's data. After that, re-signs keep it. Details and limits are in [buddy/README.md](buddy/README.md).

## New in 2.23 to 2.30

- **VPN apps with a certificate (2.30):** app extensions (like LocalDevVPN's packet tunnel) are kept, renamed under the app's new bundle ID and signed with their own entitlements, so VPN, widget and share extensions work. Delete LocalDevVPN and install it again.
- **Clear install errors (2.29):** a download that isn't really an IPA (a .deb tweak, a web page, a JSON error, an LFS pointer or a cut-off download) gets a plain explanation instead of 'not a valid IPA (zip)'.
- **Single-App-ID certificates (2.28):** certificates whose profile has one fixed App ID (like FlareStore's) install any number of apps. Each app keeps its own bundle ID, like ESign and Feather. The certificate counter counts every installed app.
- **Certificate installs never replace an app (2.27):** each new app gets its own bundle ID, the meter reads like 3/∞ apps, and the Apple ID Out of room picker skips certificate apps.
- **No 3-app limit with a certificate (2.26):** while a certificate is selected the slot meter shows ∞; certificate apps don't use Apple ID slots, never trigger the swap-out picker, and show their real (about 1-year) expiry.
- **Certificate manager (2.25+):** sign apps with a certificate you bought (e.g. Flarestore) instead of your Apple ID. Settings → Apple ID → Certificates (.p12) → Import Certificate, then pick the shop's .zip (or the .p12 + .mobileprovision). See [cert-manager/README.md](cert-manager/README.md).
- **No-VPN mode (2.23+):** install without LocalDevVPN through a relay on your Wi-Fi. See [no-vpn/README.md](no-vpn/README.md).
- **Zip files (2.24+):** add a .zip instead of an .ipa (Files picker or Share → Snowstore) as long as it is an app: it has Payload/<Name>.app inside, or wraps a single .ipa.

## Certificate manager (2.25)

Bought a certificate (e.g. from Flarestore)? Settings → Apple ID → **Certificates (.p12)** → **Import Certificate…**, pick the
.zip it came in (or the .p12 + .mobileprovision) and enter the password if Snowstore doesn't find it in the zip. Select the
certificate and new apps are signed with it instead of your Apple ID. Details: [cert-manager/README.md](cert-manager/README.md).

## Source and license

Benstore 1.81 and later include [LiveContainer](https://github.com/LiveContainer/LiveContainer) (AGPL-3.0), so Benstore is offered under AGPL-3.0.

Source: [source/](https://benjaminsoble91-eng.github.io/benstore/source/)
