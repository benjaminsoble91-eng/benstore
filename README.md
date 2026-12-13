# Snowstore (formerly Benstore)

On-device iOS sideloader (Apple ID signing) + installer for Mac. The repo, bundle ID and update feed keep the benstore name so every older version can still update.

- **Mac installer:** [Snowstore-Installer.zip](https://benjaminsoble91-eng.github.io/benstore/Snowstore-Installer.zip)
- **iPhone app:** [Benstore.ipa](https://benjaminsoble91-eng.github.io/benstore/Benstore.ipa)

Both apps check `update.json` here and update themselves with one tap.

**Downgrade:** [all past versions](https://benjaminsoble91-eng.github.io/benstore/versions.html). Open the page in Safari, tap Get, then Share → Benstore. `update.json` → `versions` lists every build with its checksum.


## Source and license

Benstore 1.81 and later include [LiveContainer](https://github.com/LiveContainer/LiveContainer) (AGPL-3.0), so Benstore is offered under AGPL-3.0. Zip files (2.24+): you can add a .zip instead of an .ipa (Files picker or Share → Snowstore) as long as it is an app, i.e. it has Payload/<Name>.app inside or wraps a single .ipa.

No-VPN mode (2.23+): install without LocalDevVPN through a relay on your Wi-Fi. See [no-vpn/README.md](no-vpn/README.md).

Source: [source/](https://benjaminsoble91-eng.github.io/benstore/source/)
