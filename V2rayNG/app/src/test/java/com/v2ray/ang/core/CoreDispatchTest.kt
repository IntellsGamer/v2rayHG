package com.v2ray.ang.core

import com.v2ray.ang.enums.EConfigType
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class CoreDispatchTest {

    @Test
    fun singBoxTypesRouteToSingBoxCore() {
        val singBoxTypes = EConfigType.entries.filter { it.isSingBoxType() }
        assertEquals(26, singBoxTypes.size)
        singBoxTypes.forEach { type ->
            assertEquals(CoreKind.SING_BOX, CoreDispatch.coreKindFor(type), "$type")
        }
    }

    @Test
    fun xrayTypesStayOnXrayCore() {
        listOf(
            EConfigType.VMESS, EConfigType.VLESS, EConfigType.TROJAN,
            EConfigType.SHADOWSOCKS, EConfigType.SOCKS, EConfigType.HTTP,
            EConfigType.WIREGUARD, EConfigType.HYSTERIA2, EConfigType.CUSTOM,
            EConfigType.POLICYGROUP, EConfigType.PROXYCHAIN,
        ).forEach { type ->
            assertEquals(CoreKind.XRAY, CoreDispatch.coreKindFor(type), "$type")
        }
    }

    @Test
    fun tcpPreCheckRunsForAddressedTcpTypes() {
        assertTrue(CoreDispatch.shouldTcpPreCheck(EConfigType.SNELL, "example.com", "443"))
        assertTrue(CoreDispatch.shouldTcpPreCheck(EConfigType.SSH, "192.0.2.1", "22"))
        assertTrue(CoreDispatch.shouldTcpPreCheck(EConfigType.ANYTLS, "example.com", "8443"))
        assertTrue(CoreDispatch.shouldTcpPreCheck(EConfigType.OPENCONNECT, "example.com", "443"))
        assertTrue(CoreDispatch.shouldTcpPreCheck(EConfigType.SSTP, "example.com", "443"))
    }

    @Test
    fun tcpPreCheckSkipsServerlessDnsEndpointAndUdpTypes() {
        listOf(
            EConfigType.PSIPHON, EConfigType.TOR, EConfigType.WARP,
            EConfigType.TAILSCALE, EConfigType.BOND, EConfigType.CALL,
            EConfigType.DNSTT, EConfigType.MASTERDNS, EConfigType.SOAR,
            EConfigType.AMNEZIAWG, EConfigType.OPENVPN, EConfigType.IKEV2,
            EConfigType.TUIC, EConfigType.SHADOWQUIC, EConfigType.JUICITY,
            EConfigType.TRUSTTUNNEL,
        ).forEach { type ->
            assertFalse(
                CoreDispatch.shouldTcpPreCheck(type, "example.com", "443"),
                "$type must skip the TCP pre-check",
            )
        }
    }

    @Test
    fun tcpPreCheckSkipsMissingAddressAndDnsPort() {
        assertFalse(CoreDispatch.shouldTcpPreCheck(EConfigType.SNELL, null, "443"))
        assertFalse(CoreDispatch.shouldTcpPreCheck(EConfigType.SNELL, "", "443"))
        assertFalse(CoreDispatch.shouldTcpPreCheck(EConfigType.SNELL, "  ", "443"))
        assertFalse(CoreDispatch.shouldTcpPreCheck(EConfigType.SNELL, "example.com", null))
        assertFalse(CoreDispatch.shouldTcpPreCheck(EConfigType.SNELL, "example.com", "0"))
        assertFalse(CoreDispatch.shouldTcpPreCheck(EConfigType.SNELL, "example.com", "53"))
        assertFalse(CoreDispatch.shouldTcpPreCheck(EConfigType.SNELL, "example.com", "not-a-port"))
    }
}
