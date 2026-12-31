# v2rayHG

### An Android GUI client. Support [Xray](https://github.com/XTLS/Xray-core) and [sing-box](https://github.com/SagerNet/sing-box) and others

[![Release](https://img.shields.io/github/v/release/IntellsGamer/v2rayHG?logo=github&label=Release)](https://github.com/IntellsGamer/v2rayHG/releases)
[![Downloads](https://img.shields.io/github/downloads/IntellsGamer/v2rayHG/latest/total?logo=github&label=Downloads)](https://github.com/IntellsGamer/v2rayHG/releases)

[![Android](https://img.shields.io/badge/Android-7.0%2B-3DDC84?logo=android&logoColor=fff)](https://github.com/IntellsGamer/v2rayHG/releases)
[![API](https://img.shields.io/badge/API-24%2B-yellow.svg?style=flat)](https://developer.android.com/about/versions/lollipop)

---

## About this fork

This fork keeps everything v2rayNG is known for, the profile manager,
routing rules, DNS control, subscriptions, per-app proxy and speed
tests, and wires in the
[Hiddify sing-box core](https://github.com/hiddify/hiddify-sing-box)
so the protocols Hiddify supports but stock v2rayNG does not work as
first-class profiles here too. It is the Android counterpart of the
[desktop v2rayN fork](https://github.com/IntellsGamer/v2rayN), and
profiles move between the two by share link: the link formats below
mirror the desktop client's, so a profile exported on one imports on
the other.

The interface is the classic Views/XML UI of upstream v2rayNG 2.2.6,
kept as-is on purpose; the extra protocols and the second core are
grafted underneath it. MASQUE and custom-outbound profiles are also
supported on the Xray core.

**It installs alongside stock v2rayNG.** The application ID is
`dev.idebugger.v2rayNG`, so this fork and the upstream app coexist on
one device with separate profiles and settings; nothing is overwritten.

### Added protocols

| Protocol | Share link | Notes |
| --- | --- | --- |
| TUIC | `tuic://` | UUID/password, SNI, ALPN, congestion control |
| Snell | `snell://` | Version 4 (obfs http/tls) and version 6 (mode, userkey, reuse) |
| Mieru | `mierus://` / `mieru://` | TCP/UDP, port ranges, multiplexing, handshake mode |
| Sudoku | `sudoku://` | AEAD method, table type, padding range |
| TrustTunnel | `trusttunnel://` | QUIC mode and congestion control |
| SSH | `ssh://` | Password or private-key auth, host key pinning |
| ShadowQUIC | `sq://` / `shadowquic://` | SNI server name, congestion control |
| Juicity | `juicity://` | Congestion control, pinned certificate chain hash |
| GooseRelay | `gooserelay://` | Google Apps Script relay, script keys, SNI list, optional Google front address |
| ShadowTLS | `shadowtls://` | Version 1-3, handshake SNI/fingerprint, inner Shadowsocks method and password |
| DNSTT | `dnstt://` / `dnst://` | DNS tunnel, server public key, resolver list, record type, uTLS fingerprint |
| MasterDNS | `masterdns://` / `dnst://` | DNS tunnel, encryption method and key, resolver balancing, socks5/tcp mode |
| Soar | `soar://` | DNS tunnel, server public key, resolver discovery, DNS-over-TCP mode |
| Psiphon | `psiphon://` | Serverless, egress region, protocol mode (auto/direct/cdn/inproxy) |
| Tor | `tor://` | Serverless, embedded Tor, bridges and transport plugin, exit nodes |
| WARP | `warp://` | Serverless Cloudflare WARP, auto/wg/awg/masque modes, license key, noise and endpoint scanner |
| AmneziaWG | `awg://` / `amneziawg://` | WireGuard with junk packets (Jc/Jmin/Jmax), padding (S1-S4), header ranges (H1-H4) and I1 |
| OpenVPN | `ovpn://` | Username/password and/or CA/client certificate/key, tls-auth/tls-crypt, multiple remotes |
| OpenConnect | `openconnect://` | AnyConnect/GlobalProtect/Fortinet/F5/Pulse/NC flavors, auth group, cookie, client certificate, TOTP |
| IKEv2 | `ikev2://` | Username/password (EAP), pre-shared key, or client certificate; UDP, NAT-T encapsulation or TCP |
| SSTP | `sstp://` | Username/password or client certificate, auth methods, MPPE |
| Tailscale | `tailscale://` | Serverless, auth key or existing login state, control URL (Headscale), exit node |
| Bond | `bond://` | Splits each connection over several leg profiles by download/upload ratios; legs are share links or existing profile names |
| Call | `call://` | Call tunnel over VK Calls, Yandex Telemost, Dion, WB Stream, Bitrix24 or Blink; platform and join link |
| AnyTLS | `anytls://` | Password, SNI, insecure toggle |
| Naive | `naive://` / `naive+https://` / `naive+quic://` | Username/password, QUIC mode with congestion control, UDP-over-TCP |

ShadowTLS carries another protocol inside its TLS handshake, so a
ShadowTLS profile holds both layers: the ShadowTLS password, version
and handshake SNI, plus the inner Shadowsocks method and password.
There is no standard ShadowTLS share link, so this client reads and
writes the same form as the desktop fork,
`shadowtls://<shadowtls-password>@host:port?version=3&sni=example.com&inner-method=2022-blake3-aes-128-gcm&inner-password=<inner-password>#name`.

DNSTT, MasterDNS and Soar are DNS tunnels: the profile address is the
tunnel domain, and a comma-separated resolver list (or `auto` for
resolver discovery) says which DNS servers carry the tunnel queries.
Psiphon, Tor, WARP and Tailscale are serverless: there is no server
address to fill in, the core joins the network itself (WARP registers
a free account automatically; a WARP+ license key is optional), and
their state lives in per-profile folders in the app's private storage.
AmneziaWG, OpenVPN, OpenConnect, IKEv2, SSTP and Tailscale run as
sing-box endpoints; pasted AmneziaWG `.conf` text and `.ovpn` profiles
import directly, and `ovpn://` links carry a whole `.ovpn` profile
base64url-encoded. Bond splits every connection over several leg
profiles at once, and Call carries traffic inside a video call on a
conferencing service; the Call join link is the tunnel key, so treat
a Call profile as a secret. Full link-format details are documented
in the [desktop fork's README](https://github.com/IntellsGamer/v2rayN#added-protocols),
and the formats are identical here.

Every added protocol works everywhere the built-in ones do:

- **Manual add**: an entry for every protocol above in the add menu,
  with full editor fields for its protocol-specific options
- **Import**: clipboard import, QR scan and subscription updates
  (plain or base64) all recognize the new share links instead of
  dropping them
- **Export**: share-link and QR generation for every added protocol
- **Real-delay ping**: a short-lived sing-box instance is started per
  test and the delay URL is fetched through it, so UDP-only,
  serverless and DNS-tunnel types measure correctly
- **Routing and DNS**: profiles run through the same routing rules,
  DNS settings, per-app proxy and groups/chains as any other profile

### Bundled cores

This is a dual-core client. Xray profiles keep running on the
in-process Xray core exactly as upstream. A sing-box profile instead
starts the bundled Hiddify sing-box core (built from source in CI,
shipped per ABI as a native library) as a child process of the app,
configured with a mixed SOCKS/HTTP inbound on the same local port the
Xray path uses. VPN mode feeds that inbound through the existing hev
tun2socks tunnel (forced on for sing-box profiles, since this core
gets no TUN interface), proxy-only mode uses the inbound alone, and
root mode's hev instance forwards to the same port, so all three run
modes work with every protocol. Switching profiles stops the other
core, the speed notification reads the sing-box core's clash API
totals, and activation waits for the inbound to accept connections
and surfaces the core log in the app if it does not.

The sing-box core runs as a child process rather than an embedded
library on purpose. The available gomobile wrappers, including
NekoBox's libcore (evaluated for this), pin an older core and a
forked gomobile toolchain, their protocol registries omit most of the
protocols above, and a gomobile AAR would collide with the Xray
core's own Go runtime in the same process (duplicate `libgojni.so` /
`go.Seq`). A child process keeps the full core, at its current
version, with no such collision.

### Known limits

- Interactive sign-in flows cannot run inside a profile: OpenConnect
  SSO/browser authentication, IKEv2 certificate enrollment and
  Tailscale browser login must happen elsewhere first; the profile
  then carries the resulting cookie, certificate/key, or auth key.
- Tor bridges that need a transport plugin (for example obfs4)
  require the plugin to be provided; the embedded Tor alone covers
  direct and built-in bridge modes.
- MASQUE profiles run on the Xray core and are less exercised than
  the other types.
- The Call tunnel is experimental in the core and much slower than a
  normal proxy; choose a normal profile whenever one works.

---

## Download / 下载

Download the latest release here:

在这里下载最新版本：

[https://github.com/IntellsGamer/v2rayHG/releases](https://github.com/IntellsGamer/v2rayHG/releases)

Pick the APK for your device's CPU architecture. Most phones are
**arm64-v8a**; if unsure, that is the one to try first.

| APK | For |
| --- | --- |
| `v2rayHG_<version>_arm64-v8a.apk` | Most modern phones (64-bit ARM) |
| `v2rayHG_<version>_armeabi-v7a.apk` | Older 32-bit ARM devices |
| `v2rayHG_<version>_x86_64.apk` | 64-bit x86 emulators and Chromebooks |
| `v2rayHG_<version>_x86.apk` | 32-bit x86 emulators |
| `v2rayHG_<version>_universal.apk` | All architectures in one file, much larger |

Each release is signed with the same key, so a new version installs
over the previous one in place, keeping profiles and settings. The
`-fdroid` APKs are the same code in the F-Droid flavor: application ID
suffix `.fdroid` (installs as a separate app again), matching label
and shortcuts, and its own version-code range. Pick one flavor and
stay on it; the two do not update over each other.

> [!TIP]
> v2rayHG is the mobile version. For the desktop version, please visit the v2rayN fork \
> v2rayHG 是手机版，电脑版请访问 v2rayN 分支
>
> https://github.com/IntellsGamer/v2rayN

---

## Documentation / 使用文档

General usage is unchanged from upstream v2rayNG; see the
[upstream wiki](https://github.com/2dust/v2rayNG/wiki) for usage guides
and configuration details. Fork-specific changes are described above,
and issues with this fork belong in
[this repository's issue tracker](https://github.com/IntellsGamer/v2rayHG/issues).

### Geoip and Geosite

- geoip.dat and geosite.dat files are in `Android/data/dev.idebugger.v2rayNG/files/assets` (path may differ on some Android device)
- download feature will get enhanced version in this [repo](https://github.com/Loyalsoldier/v2ray-rules-dat) (note: it needs a working proxy)
- latest official [domain list](https://github.com/Loyalsoldier/v2ray-rules-dat) and [ip list](https://github.com/Loyalsoldier/geoip) can be imported manually
- possible to use a third-party dat file in the same folder, like [h2y](https://guide.v2fly.org/routing/sitedata.html#%E5%A4%96%E7%BD%AE%E7%9A%84%E5%9F%9F%E5%90%8D%E6%96%87%E4%BB%B6)

---

## Supported Platforms / 支持平台

| Platform / 平台 | arm64-v8a | armeabi-v7a | x86_64 | x86 |
| --- | --- | --- | --- | --- |
| Android 7.0+ (API 24+) | ✅ | ✅ | ✅ | ✅ |

Every APK bundles both cores for its architecture: the Xray core and
the Hiddify sing-box core. The universal APK bundles all four
architectures.

---

## Build from source

Releases are built by the `build-hiddify.yml` GitHub Actions workflow:
it compiles the Hiddify sing-box core from source for every ABI,
verifies generated configs for the added protocols against that exact
core (including starting it), runs the unit tests, builds and signs
the APKs, and publishes the release. The Android project under the
`V2rayNG` folder also compiles directly in Android Studio or with the
Gradle wrapper; the sing-box core binary for each ABI must be placed
under the app's `jniLibs` first, as the workflow does. The Xray core
AAR comes from
[AndroidLibXrayLite](https://github.com/2dust/AndroidLibXrayLite).

---

## Credits

Fork of [v2rayNG](https://github.com/2dust/v2rayNG) by 2dust, with the
[Hiddify sing-box core](https://github.com/hiddify/hiddify-sing-box)
bundled. [sing-box](https://github.com/SagerNet/sing-box) by SagerNet
and [Xray-core](https://github.com/XTLS/Xray-core) are the two cores.
Licensed under GPL-3.0, same as upstream. See [LICENSE](LICENSE).
