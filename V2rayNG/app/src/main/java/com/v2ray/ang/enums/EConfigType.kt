package com.v2ray.ang.enums

import com.v2ray.ang.AppConfig

enum class EConfigType(val value: Int, val protocolScheme: String) {
    VMESS(1, AppConfig.VMESS),
    CUSTOM(2, AppConfig.CUSTOM),
    SHADOWSOCKS(3, AppConfig.SHADOWSOCKS),
    SOCKS(4, AppConfig.SOCKS),
    VLESS(5, AppConfig.VLESS),
    TROJAN(6, AppConfig.TROJAN),
    WIREGUARD(7, AppConfig.WIREGUARD),

    TUIC(8, AppConfig.TUIC),
    HYSTERIA2(9, AppConfig.HYSTERIA2),
    HYSTERIA(900, AppConfig.HYSTERIA),
    HTTP(10, AppConfig.HTTP),
    MASQUE(11, AppConfig.MASQUE),

    // Values 15..38 mirror the desktop fork; 24 stays reserved there.
    SNELL(15, AppConfig.SNELL),
    MIERU(16, AppConfig.MIERU),
    SUDOKU(17, AppConfig.SUDOKU),
    TRUSTTUNNEL(18, AppConfig.TRUSTTUNNEL),
    SSH(19, AppConfig.SSH),
    SHADOWQUIC(20, AppConfig.SHADOWQUIC),
    JUICITY(21, AppConfig.JUICITY),
    GOOSERELAY(22, AppConfig.GOOSERELAY),
    SHADOWTLS(23, AppConfig.SHADOWTLS),
    DNSTT(25, AppConfig.DNSTT),
    MASTERDNS(26, AppConfig.MASTERDNS),
    SOAR(27, AppConfig.SOAR),
    PSIPHON(28, AppConfig.PSIPHON),
    TOR(29, AppConfig.TOR),
    WARP(30, AppConfig.WARP),
    AMNEZIAWG(31, AppConfig.AMNEZIAWG),
    OPENVPN(32, AppConfig.OPENVPN),
    OPENCONNECT(33, AppConfig.OPENCONNECT),
    IKEV2(34, AppConfig.IKEV2),
    SSTP(35, AppConfig.SSTP),
    TAILSCALE(36, AppConfig.TAILSCALE),
    BOND(37, AppConfig.BOND),
    CALL(38, AppConfig.CALL),

    // Desktop values 11/12 are Anytls/Naive; 11 is MASQUE here, so these
    // take the next free values after the desktop range.
    ANYTLS(39, AppConfig.ANYTLS),
    NAIVE(40, AppConfig.NAIVE),

    POLICYGROUP(101, AppConfig.CUSTOM),
    PROXYCHAIN(102, AppConfig.CUSTOM),
    CUSTOM_OUTBOUND(103, AppConfig.CUSTOM);

    /** True for profile types served by the sing-box core instead of Xray. */
    fun isSingBoxType(): Boolean = this in SING_BOX_TYPES

    companion object {
        private val SING_BOX_TYPES = setOf(
            TUIC, SNELL, MIERU, SUDOKU, TRUSTTUNNEL, SSH, SHADOWQUIC, JUICITY,
            GOOSERELAY, SHADOWTLS, DNSTT, MASTERDNS, SOAR, PSIPHON, TOR,
            WARP, AMNEZIAWG, OPENVPN, OPENCONNECT, IKEV2, SSTP, TAILSCALE,
            BOND, CALL, ANYTLS, NAIVE,
        )

        fun fromInt(value: Int) = entries.firstOrNull { it.value == value }
    }
}
