# v2rayHG

### An Android GUI client. Support [Xray](https://github.com/XTLS/Xray-core) and [sing-box](https://github.com/SagerNet/sing-box) and others

[![Release](https://img.shields.io/github/v/release/IntellsGamer/v2rayNG?logo=github&label=Release)](https://github.com/IntellsGamer/v2rayNG/releases)
[![Downloads](https://img.shields.io/github/downloads/IntellsGamer/v2rayNG/latest/total?logo=github&label=Downloads)](https://github.com/IntellsGamer/v2rayNG/releases)
[![API](https://img.shields.io/badge/API-24%2B-yellow.svg?style=flat)](https://developer.android.com/about/versions/lollipop)
[![Kotlin Version](https://img.shields.io/badge/Kotlin-2.4.0-blue.svg)](https://kotlinlang.org)

---

## About this fork

This fork keeps everything v2rayNG is known for, the profile manager,
routing rules, DNS control, subscriptions and speed tests, and wires in
the [Hiddify sing-box core](https://github.com/hiddify/hiddify-sing-box)
so the protocols Hiddify supports but stock v2rayNG does not work as
first-class profiles here too. It is the Android counterpart of the
[desktop v2rayN fork](https://github.com/IntellsGamer/v2rayN), and
profiles move between the two by share link.

The interface is the classic Views/XML UI of upstream v2rayNG 2.2.6,
kept as-is; the extra protocols and the second core are grafted
underneath it. MASQUE and custom-outbound profiles are also supported
on the Xray core.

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

All 26 types import from share links and subscriptions, export back to
share links, and can be added and edited manually in the app, including
the protocol-specific fields. Real-delay tests cover them too: a
short-lived sing-box instance is started per test and the delay URL is
fetched through it, with DNS resolved through the profile itself and no
TCP pre-check, so UDP-only, serverless and DNS-tunnel types measure
correctly.

### How the sing-box core runs

Xray profiles keep running on the in-process Xray core exactly as
upstream. A sing-box profile instead starts the bundled sing-box core
as a child process of the app's daemon, configured with a mixed
SOCKS/HTTP inbound on the same local SOCKS port the Xray path uses.
VPN mode feeds that inbound through the existing hev tun2socks tunnel
(forced on for sing-box profiles, since this core gets no TUN
interface), proxy-only mode uses the inbound alone, and root mode's
hev instance forwards to the same port, so all three run modes work
with every protocol. Stopping, restarting and switching profiles stop
and start the process with the session, the speed notification reads
the core's clash API totals, and the current-server delay test fetches
through the running inbound.

The core runs as a child process rather than an embedded library on
purpose. The available gomobile wrappers pin an older core and a forked
gomobile toolchain, their APIs have since moved, their protocol
registries omit most of the protocols above, and a gomobile AAR would
collide with the Xray core's own Go runtime in the same process
(duplicate `libgojni.so` / `go.Seq`). A child process keeps the full
upstream core, at its current version, with no such collision.

---

## Download / 下载

Download the latest release of this fork here:

在这里下载本分支的最新版本：

[https://github.com/IntellsGamer/v2rayNG/releases](https://github.com/IntellsGamer/v2rayNG/releases)

> [!TIP]
> v2rayNG is the mobile version. For the desktop version, please visit the v2rayN fork \
> v2rayNG 是手机版，电脑版请访问 v2rayN 分支
>
> https://github.com/IntellsGamer/v2rayN

---

### Geoip and Geosite

- geoip.dat and geosite.dat files are in `Android/data/dev.idebugger.v2rayNG/files/assets` (path may differ on some Android device)
- download feature will get enhanced version in this [repo](https://github.com/Loyalsoldier/v2ray-rules-dat) (note: it needs a working proxy)
- latest official [domain list](https://github.com/Loyalsoldier/v2ray-rules-dat) and [ip list](https://github.com/Loyalsoldier/geoip) can be imported manually
- possible to use a third-party dat file in the same folder, like [h2y](https://guide.v2fly.org/routing/sitedata.html#%E5%A4%96%E7%BD%AE%E7%9A%84%E5%9F%9F%E5%90%8D%E6%96%87%E4%BB%B6)

More in the upstream [wiki](https://github.com/2dust/v2rayNG/wiki)

### Geoip 与 Geosite

- geoip.dat 和 geosite.dat 文件位于 `Android/data/dev.idebugger.v2rayNG/files/assets`（部分设备路径可能不同）
- 下载功能将获取该 [仓库](https://github.com/Loyalsoldier/v2ray-rules-dat) 中的增强版本（注意：此功能需要一个可用的代理）
- 最新官方 [域名列表](https://github.com/Loyalsoldier/v2ray-rules-dat) 和 [IP 列表](https://github.com/Loyalsoldier/geoip) 可手动导入
- 也可在同一文件夹中使用第三方 dat 文件，例如 [h2y](https://guide.v2fly.org/routing/sitedata.html#%E5%A4%96%E7%BD%AE%E7%9A%84%E5%9F%9F%E5%90%8D%E6%96%87%E4%BB%B6)

更多内容请见上游 [wiki](https://github.com/2dust/v2rayNG/wiki)

---

## Development guide / 开发指南

### Note

- Android project under the V2rayNG folder can be compiled directly in Android Studio, or using the Gradle wrapper. But the v2ray core inside the aar is (probably) outdated.
- The aar can be compiled from the Golang project [AndroidLibV2rayLite](https://github.com/2dust/AndroidLibV2rayLite) or [AndroidLibXrayLite](https://github.com/2dust/AndroidLibXrayLite). For a quick start, read the guides for [Go Mobile](https://github.com/golang/go/wiki/Mobile) and [Makefiles for Go Developers](https://tutorialedge.net/golang/makefiles-for-go-developers/).
- v2rayNG can run on Android Emulators. For WSA, VPN permission needs to be granted via `appops set [package name] ACTIVATE_VPN allow`.

### 提示

- V2rayNG 文件夹下的 Android 项目可直接在 Android Studio 中编译，或使用 Gradle wrapper 编译。但 aar 内置的 v2ray core（可能）已过时。
- aar 可由 Golang 项目 [AndroidLibV2rayLite](https://github.com/2dust/AndroidLibV2rayLite) 或 [AndroidLibXrayLite](https://github.com/2dust/AndroidLibXrayLite) 编译而成。快速入门可参考 [Go Mobile](https://github.com/golang/go/wiki/Mobile) 指南和 [Makefiles for Go Developers](https://tutorialedge.net/golang/makefiles-for-go-developers/)。
- v2rayNG 可在 Android 模拟器上运行。对于 WSA，需要通过 `appops set [package name] ACTIVATE_VPN allow` 授予 VPN 权限。

---


## GPG Verification / GPG 签名校验

Fork release files are signed with GPG to verify authenticity and integrity, helping prevent mirror, ISP, or CDN hijacking. Each release carries a detached `.sig` per APK and the public key as `v2rayN-public-key.asc`.

本分支的发布文件已使用 GPG 签名，可用于校验文件真实性与完整性，预防镜像站、运营商或 CDN 劫持。每个发布都附带每个 APK 的分离签名 `.sig` 和公钥文件 `v2rayN-public-key.asc`。

---

## Credits

- Upstream [v2rayNG](https://github.com/2dust/v2rayNG) by 2dust: the app this fork is built on.
- [Hiddify](https://github.com/hiddify/hiddify-sing-box): the sing-box core fork bundled for the added protocols, and the protocol coverage this fork mirrors.
- [sing-box](https://github.com/SagerNet/sing-box) by SagerNet and [Xray-core](https://github.com/XTLS/Xray-core): the two cores.

## License

GPL-3.0, same as upstream v2rayNG. See [LICENSE](LICENSE).

---

## Community / 社区 (upstream)

Telegram Group / Telegram 群组：

[https://t.me/v2rayN](https://t.me/v2rayN)

Telegram Channel / Telegram 频道：

[https://t.me/github_2dust](https://t.me/github_2dust)
