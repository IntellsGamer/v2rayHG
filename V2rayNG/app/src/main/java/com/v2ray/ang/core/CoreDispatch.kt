package com.v2ray.ang.core

import com.v2ray.ang.enums.EConfigType

/** Which native core serves a profile. */
enum class CoreKind {
    XRAY,
    SING_BOX,
}

/**
 * Pure start/ping routing decisions shared by the daemon service layer and
 * the real-ping worker, kept free of Android types so they stay JVM-testable.
 */
object CoreDispatch {

    /** The core that must run [configType] profiles. */
    fun coreKindFor(configType: EConfigType): CoreKind =
        if (configType.isSingBoxType()) CoreKind.SING_BOX else CoreKind.XRAY

    /**
     * Types with no TCP listener at the profile address: serverless types
     * join a network themselves, DNS tunnels speak DNS to resolvers rather
     * than TCP to the tunnel domain, endpoint types are UDP or carry their
     * own handshake, and the QUIC-based types listen on UDP only. A TCP
     * connect pre-check against them would fail healthy profiles.
     */
    private val NO_TCP_PRE_CHECK_TYPES = setOf(
        // Serverless / composite
        EConfigType.PSIPHON, EConfigType.TOR, EConfigType.WARP,
        EConfigType.TAILSCALE, EConfigType.BOND, EConfigType.CALL,
        // DNS tunnels
        EConfigType.DNSTT, EConfigType.MASTERDNS, EConfigType.SOAR,
        // Endpoints (UDP or self-handshaking)
        EConfigType.AMNEZIAWG, EConfigType.OPENVPN, EConfigType.IKEV2,
        // UDP/QUIC transports
        EConfigType.TUIC, EConfigType.SHADOWQUIC, EConfigType.JUICITY,
        EConfigType.TRUSTTUNNEL,
    )

    /**
     * Whether a TCP connect pre-check to the profile address is meaningful
     * before a sing-box real-delay test. Skipped when the profile has no
     * server address, no usable port, port 53 (DNS), or a type from
     * [NO_TCP_PRE_CHECK_TYPES].
     */
    fun shouldTcpPreCheck(configType: EConfigType, server: String?, serverPort: String?): Boolean {
        if (configType in NO_TCP_PRE_CHECK_TYPES) return false
        if (server.isNullOrBlank()) return false
        val port = serverPort?.toIntOrNull() ?: return false
        if (port <= 0 || port == 53) return false
        return true
    }
}
