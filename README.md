# Snowstore (formerly Benstore)

On-device iOS sideloader (Apple ID signing) + installer for Mac. The repo, bundle ID and update feed keep the benstore name so every older version can still update.

- **Mac installer:** [Snowstore-Installer.zip](https://benjaminsoble91-eng.github.io/benstore/Snowstore-Installer.zip)
- **iPhone app:** [Benstore.ipa](https://benjaminsoble91-eng.github.io/benstore/Benstore.ipa)

Both apps check `update.json` here and update themselves with one tap.

**Downgrade:** [all past versions](https://benjaminsoble91-eng.github.io/benstore/versions.html). Open the page in Safari, tap Get, then Share → Benstore. `update.json` → `versions` lists every build with its checksum.


## New in 2.23 to 2.34

- **Settings Apple ID row opens Certificates (2.34):** tapping the "Apple ID" row in Settings → Apple ID (while signed in) now opens the Certificates screen, the same as the "Certificates (.p12)" row below it. Before, that row did nothing.
- **Certificate installs on cellular (2.33):** with Settings → Advanced → Cellular installs (Experimental) on and LocalDevVPN connected, apps signed with an imported certificate install on cellular like Apple ID installs do (turn off Cellular Data for a few seconds when asked). Moving or re-signing Snowstore with the certificate works on cellular too.
- **Move Snowstore to your certificate automatically (2.32):** one tap on "Move Snowstore to this cert" (Settings → Apple ID → Certificates). Snowstore installs itself signed with the certificate with your settings, pairing, apps and certificates, the new copy removes the old Apple ID Snowstore by itself, and it re-signs itself before the profile expires.
- **Re-sign Snowstore with a certificate (2.31):** Settings → Apple ID → Certificates → Snowstore Itself → "Re-sign Snowstore with this cert". Already signed by that cert's team: replaced in place, data kept. Signed with your Apple ID: a cert-signed copy is installed next to it as com.mymculture.benstore.<TEAM> (iOS won't let another team replace it in place). A cert-signed Snowstore updates itself with the cert.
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
