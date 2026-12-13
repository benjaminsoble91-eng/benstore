# No-VPN mode (Benstore / Snowstore)

Benstore installs and refreshes apps by talking to the iPhone's own pairing service (lockdown on iOS 16 and older,
RemotePairing on iOS 17+). An app can't connect to that service on 127.0.0.1, so until now Benstore needed
**LocalDevVPN**, which catches packets sent to `10.7.0.1` and hands them straight back to the phone.
LocalDevVPN was pulled from the App Store in December 2026 (StosVPN went the same way before it).

**No-VPN mode** moves that loop off the phone. A small relay on your Wi-Fi network (bsrelay on your Mac, or
[sidestore-vpn](https://github.com/xddxdd/sidestore-vpn) on Linux or your router) receives the packets for `10.7.0.1`,
swaps source and destination, and sends them back. The iPhone sees a connection arriving over Wi-Fi from
`10.7.0.1`, which is the same thing LocalDevVPN produced, so nothing changes in pairing, signing or installing.
SideStore users have run the same relay this way (see the sidestore-vpn README).

## What you need

- The iPhone on your home Wi-Fi (No-VPN mode does not work on cellular or other networks).
- A computer on that Wi-Fi that stays on while you install or refresh: your Mac, a Raspberry Pi, a NAS or the router.
- The pairing file from Benstore Installer, as before (iOS 17+: the RemotePairing file).

## Download (no building needed)

Snowstore **2.23** has No-VPN mode built in. Update from inside the app as usual. The bsrelay binaries are on the
[v2.23 release](https://github.com/benjaminsoble91-eng/benstore/releases/tag/v2.23):

- Mac (Apple silicon and Intel): `bsrelay-macos-universal`
- Linux / Raspberry Pi: `bsrelay-linux-x86_64`, `bsrelay-linux-arm64`

On a Mac, after downloading: `chmod +x bsrelay-macos-universal && xattr -d com.apple.quarantine bsrelay-macos-universal; sudo ./bsrelay-macos-universal`

In Snowstore 2.23 the switch is in **Settings → Loopback VPN → No-VPN mode (Wi-Fi relay)**, along with
**Relay Address** and **Relay Setup**. (The section is named "Connection" only in the full-source patch below.)

## How 2.23 ships it

- `app/BSNoVPN.m` + `app/build_novpn.sh`: builds `BSNoVPN.dylib`. 2.23 is the 2.22 build with one extra weak load command
  (`@executable_path/BSNoVPN.dylib`, added with `addon/tools/inject.py`). The Benstore binary's code and BSStrip.dylib are
  byte-for-byte the 2.22 ones, so BSStrip's fixed-offset hooks still match. BSNoVPN hooks `-[BSStore waitForVPN]`
  (probe the relay over Wi-Fi, no LocalDevVPN sheet), `cellularInstalls` (off in this mode), `connect:` / `onPhone:` /
  `+friendly:` (relay wording instead of LocalDevVPN), and adds the Settings rows.
- `Benstore-2.22-no-vpn.patch`: the same feature as a change to the base-1.46 app source, for a full rebuild later.

## 1. Start the relay

**Mac (bsrelay, in this folder)**

    cc -O2 -o bsrelay bsrelay.c
    sudo ./bsrelay              # creates a utun, routes 10.7.0.1 to it, turns on IP forwarding

**Linux / Raspberry Pi / router**: the same file builds on Linux (`sudo ./bsrelay`), or run sidestore-vpn:

    docker run --rm --cap-add=NET_ADMIN --network=host --device /dev/net/tun:/dev/net/tun ghcr.io/xddxdd/sidestore-vpn

## 2. Send 10.7.0.1 to that computer

Unless the relay runs on the router itself, add a static route in your router:

- Destination `10.7.0.1/32` (netmask `255.255.255.255`), gateway = the relay computer's LAN IP.
- Give that computer a fixed (DHCP-reserved) IP so the route keeps working.
- If the router only takes /24 routes, `10.7.0.0/24` is fine as long as you don't use that range.

**No router access (Mac, advanced, untested):** use a free address on your own subnet instead of 10.7.0.1 and have
the Mac answer for it, e.g. for `192.168.1.250`:

    sudo ./bsrelay 192.168.1.250
    sudo arp -s 192.168.1.250 <your Mac's Wi-Fi MAC address> pub

then set Snowstore → Settings → Loopback VPN → Relay Address to `192.168.1.250`.

## 3. Turn it on in Benstore

Settings → **Loopback VPN** → **No-VPN mode (Wi-Fi relay)**. Then This iPhone → **Test Connection** should say
"The network relay (No-VPN mode) and the pairing are working." Turn the switch off to go back to LocalDevVPN; both
paths share the same pairing file and Relay Address (default `10.7.0.1`).

## Limits

- Home Wi-Fi only. A relay across stateful NAT (another network, cellular) can't send packets back to the phone.
- The relay computer has to be on during installs and the automatic refresh.
- Client isolation / "AP isolation" on the Wi-Fi blocks it (guest networks usually have it on).
- iOS 26.4+ refuses the old lockdown pairing; Benstore already uses RemotePairing there, and that works through the
  relay the same way as through the VPN.

## Sources

- sidestore-vpn, the network-wide relay this mode follows: https://github.com/xddxdd/sidestore-vpn
- StosVPN packet loop it is based on: https://github.com/SideStore/StosVPN/blob/main/TunnelProv/PacketTunnelProvider.swift
- SideStore docs, VPN and pairing options: https://docs.sidestore.io/docs/advanced/alternative
- iOS 26.4+ needs RemotePairing files: https://github.com/SideStore/SideStore/issues/1698

## Tests

    gcc -Wall -fsanitize=address,undefined -o t tests/test_bsrelay.c && ./t
