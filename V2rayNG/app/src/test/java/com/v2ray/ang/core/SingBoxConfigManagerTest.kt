package com.v2ray.ang.core

import com.google.gson.JsonObject
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.util.JsonUtil
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class SingBoxConfigManagerTest {

    private fun snellProfile(extra: String? = null) =
        ProfileItem.create(EConfigType.SNELL).apply {
            remarks = "snell"
            server = "example.com"
            serverPort = "443"
            password = "test-psk"
            sni = "sni.example.com"
            singBoxExtra = extra
        }

    private fun buildConfig(
        profile: ProfileItem,
        proxySharing: Boolean = false,
        udpEnabled: Boolean = true,
        bypassLan: Boolean = true,
        remoteDns: String = "https://cloudflare-dns.com/dns-query",
    ): JsonObject = SingBoxConfigManager.buildConfig(
        profile = profile,
        socksPort = 10808,
        proxySharing = proxySharing,
        socksUsername = null,
        socksPassword = null,
        udpEnabled = udpEnabled,
        bypassLan = bypassLan,
        logLevel = "warning",
        remoteDns = remoteDns,
        domesticDns = "223.5.5.5",
        ipv6Enabled = false,
    )

    private fun proxyOutbound(config: JsonObject): JsonObject =
        config.getAsJsonArray("outbounds")
            .map { it.asJsonObject }
            .first { it["tag"].asString == "proxy" }

    @Test
    fun snellDefaultsToVersion4WithObfsFromExtra() {
        val config = buildConfig(
            snellProfile(
                """{"SnellObfsMode":"http","SnellUserKey":"user-key","SnellReuse":true}"""
            )
        )

        val outbound = proxyOutbound(config)
        assertEquals("snell", outbound["type"].asString)
        assertEquals("example.com", outbound["server"].asString)
        assertEquals(443, outbound["server_port"].asInt)
        assertEquals(4, outbound["version"].asInt)
        assertEquals("test-psk", outbound["psk"].asString)
        assertEquals("http", outbound["obfs_mode"].asString)
        // No explicit obfs host: falls back to the profile SNI.
        assertEquals("sni.example.com", outbound["obfs_host"].asString)
        assertEquals("user-key", outbound["userkey"].asString)
        assertTrue(outbound["reuse"].asBoolean)
        assertFalse(outbound.has("mode"))
    }

    @Test
    fun snellVersion6UsesModeAndSnakeCaseKeys() {
        val config = buildConfig(
            snellProfile("""{"version":6,"mode":"default","obfs_mode":"http"}""")
        )

        val outbound = proxyOutbound(config)
        assertEquals(6, outbound["version"].asInt)
        assertEquals("default", outbound["mode"].asString)
        assertFalse(outbound.has("obfs_mode"))
        assertFalse(outbound.has("obfs_host"))
    }

    @Test
    fun snellWithoutPasswordIsRejected() {
        val profile = snellProfile().apply { password = null }
        assertNull(SingBoxOutboundBuilder.build(profile))
        assertThrows(IllegalArgumentException::class.java) { buildConfig(profile) }
    }

    @Test
    fun unimplementedTypeIsRejectedWithClearError() {
        val profile = ProfileItem.create(EConfigType.CUSTOM).apply {
            server = "example.com"
            serverPort = "443"
            password = "test"
        }
        val error = assertThrows(IllegalArgumentException::class.java) { buildConfig(profile) }
        assertTrue(error.message!!.contains("CUSTOM"))
        assertFalse(error.message!!.contains("test"))
    }

    @Test
    fun configSkeletonShape() {
        val config = buildConfig(snellProfile())

        assertEquals("warn", config.getAsJsonObject("log")["level"].asString)

        val inbound = config.getAsJsonArray("inbounds")[0].asJsonObject
        assertEquals("mixed", inbound["type"].asString)
        assertEquals("127.0.0.1", inbound["listen"].asString)
        assertEquals(10808, inbound["listen_port"].asInt)

        val dns = config.getAsJsonObject("dns")
        assertEquals("dns-remote", dns["final"].asString)
        val remote = dns.getAsJsonArray("servers")[0].asJsonObject
        assertEquals("https", remote["type"].asString)
        assertEquals("cloudflare-dns.com", remote["server"].asString)
        assertEquals("/dns-query", remote["path"].asString)
        assertEquals("proxy", remote["detour"].asString)

        val tags = config.getAsJsonArray("outbounds").map { it.asJsonObject["tag"].asString }
        assertEquals(listOf("proxy", "direct", "block"), tags)
        assertFalse(config.has("endpoints"))

        val route = config.getAsJsonObject("route")
        assertEquals("proxy", route["final"].asString)
        val rules = route.getAsJsonArray("rules").map { it.asJsonObject }
        assertTrue(rules.any { it["ip_is_private"]?.asBoolean == true && it["outbound"].asString == "direct" })
        assertFalse(rules.any { it["network"]?.asString == "udp" })

        val clashApi = config.getAsJsonObject("experimental").getAsJsonObject("clash_api")
        assertEquals("127.0.0.1:9090", clashApi["external_controller"].asString)
    }

    @Test
    fun proxySharingListensOnAllInterfacesAndUdpOffBlocksUdp() {
        val config = buildConfig(snellProfile(), proxySharing = true, udpEnabled = false, bypassLan = false)

        val inbound = config.getAsJsonArray("inbounds")[0].asJsonObject
        assertEquals("0.0.0.0", inbound["listen"].asString)

        val rules = config.getAsJsonObject("route").getAsJsonArray("rules").map { it.asJsonObject }
        assertTrue(rules.any { it["network"]?.asString == "udp" && it["outbound"].asString == "block" })
        assertFalse(rules.any { it.has("ip_is_private") })
    }

    @Test
    fun tcpOnlyOutboundGetsTcpRemoteDns() {
        // GooseRelay carries TCP only; a UDP remote DNS server detoured
        // through it can never exchange, so plain resolvers become TCP.
        val goose = ProfileItem.create(EConfigType.GOOSERELAY).apply {
            remarks = "goose"
            server = "216.239.38.120"
            serverPort = "443"
            password = "a".repeat(64)
            singBoxExtra = """{"GooseScriptKeys":"deployment-id"}"""
        }
        val config = buildConfig(goose, remoteDns = "1.1.1.1")
        val remote = config.getAsJsonObject("dns").getAsJsonArray("servers")[0].asJsonObject
        assertEquals("tcp", remote["type"].asString)
        assertEquals("1.1.1.1", remote["server"].asString)
        assertEquals("proxy", remote["detour"].asString)
        assertEquals("30s", proxyOutbound(config)["handshake_timeout"].asString)

        // UDP-capable types keep UDP remote DNS.
        val snellConfig = buildConfig(snellProfile(), remoteDns = "1.1.1.1")
        val snellRemote =
            snellConfig.getAsJsonObject("dns").getAsJsonArray("servers")[0].asJsonObject
        assertEquals("udp", snellRemote["type"].asString)
    }

    @Test
    fun singBoxTypesMirrorDesktopValues() {
        assertEquals(15, EConfigType.SNELL.value)
        assertEquals("snell://", EConfigType.SNELL.protocolScheme)
        assertEquals(16, EConfigType.MIERU.value)
        assertEquals("mierus://", EConfigType.MIERU.protocolScheme)
        assertEquals(23, EConfigType.SHADOWTLS.value)
        assertEquals(25, EConfigType.DNSTT.value)
        assertEquals(38, EConfigType.CALL.value)
        assertNull(EConfigType.fromInt(24))
        assertTrue(EConfigType.SNELL.isSingBoxType())
        assertTrue(EConfigType.CALL.isSingBoxType())
        assertFalse(EConfigType.VMESS.isSingBoxType())
        assertFalse(EConfigType.CUSTOM.isSingBoxType())
    }

    @Test
    fun profileWithoutSingBoxExtraFieldStillDeserializes() {
        val legacy = """{"configType":"VMESS","remarks":"old","server":"example.com"}"""
        val profile = JsonUtil.fromJson(legacy, ProfileItem::class.java)
        assertEquals("old", profile?.remarks)
        assertNull(profile?.singBoxExtra)
    }

    @Test
    fun versionOutputParsing() {
        assertEquals(
            "1.15.0",
            SingBoxManager.parseVersion("sing-box version 1.15.0\n\nEnvironment: go1.27.0 android/arm64")
        )
        assertNull(SingBoxManager.parseVersion("no version here"))
        assertNull(SingBoxManager.parseVersion(""))
    }
}
