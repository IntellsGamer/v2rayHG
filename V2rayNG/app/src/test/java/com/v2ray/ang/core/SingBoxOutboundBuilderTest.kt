package com.v2ray.ang.core

import com.google.gson.JsonObject
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.fmt.SnellFmt
import com.v2ray.ang.fmt.VlessFmt
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.Base64

/**
 * Outbound/endpoint JSON per protocol, mirroring the desktop fork's
 * CoreConfigSingboxHiddifyOutboundTests cases.
 */
class SingBoxOutboundBuilderTest {

    private fun node(
        configType: EConfigType,
        extra: String? = null,
        block: ProfileItem.() -> Unit = {},
    ): ProfileItem = ProfileItem.create(configType).apply {
        remarks = configType.name
        server = "example.com"
        serverPort = "8443"
        username = "user"
        password = "pass"
        singBoxExtra = extra
        block()
    }

    private fun outbound(
        profile: ProfileItem,
        options: SingBoxOutboundBuilder.Options = SingBoxOutboundBuilder.Options(),
    ): JsonObject {
        val result = SingBoxOutboundBuilder.build(profile, options)
        assertNotNull(result, "build ${profile.configType}")
        assertNotNull(result!!.outbound, "outbound ${profile.configType}")
        return result.outbound!!
    }

    private fun endpoint(profile: ProfileItem): JsonObject {
        val result = SingBoxOutboundBuilder.build(profile)
        assertNotNull(result, "build ${profile.configType}")
        assertNotNull(result!!.endpoint, "endpoint ${profile.configType}")
        assertNull(result.outbound)
        return result.endpoint!!
    }

    private fun JsonObject.strings(key: String): List<String> =
        getAsJsonArray(key).map { it.asString }

    @Test
    fun mieruPortRangeHasNoServerPort() {
        val outbound = outbound(node(
            EConfigType.MIERU,
            """{"MieruProtocol":"TCP","MieruPortRange":"8964-8970",""" +
                """"MieruMultiplexing":"MULTIPLEXING_LOW",""" +
                """"MieruHandshakeMode":"HANDSHAKE_STANDARD"}""",
        ))
        assertEquals("mieru", outbound["type"].asString)
        assertEquals("user", outbound["username"].asString)
        assertEquals(listOf("tcp"), outbound.strings("network"))
        val binding = outbound.getAsJsonArray("portBindings")[0].asJsonObject
        assertEquals("TCP", binding["protocol"].asString)
        assertEquals("8964-8970", binding["portRange"].asString)
        assertFalse(binding.has("port"))
        // With a port range the core rejects a separate server_port.
        assertFalse(outbound.has("server_port"))
        assertEquals("MULTIPLEXING_LOW", outbound["multiplexing"].asString)
        assertEquals("HANDSHAKE_STANDARD", outbound["handshake_mode"].asString)
        assertFalse(outbound.has("tls"))
    }

    @Test
    fun mieruSinglePortBindingEqualsServerPort() {
        val outbound = outbound(node(EConfigType.MIERU, """{"MieruProtocol":"UDP"}"""))
        assertEquals(8443, outbound["server_port"].asInt)
        val binding = outbound.getAsJsonArray("portBindings")[0].asJsonObject
        assertEquals("UDP", binding["protocol"].asString)
        assertEquals(8443, binding["port"].asInt)
        assertFalse(binding.has("portRange"))
        assertEquals(listOf("udp"), outbound.strings("network"))
    }

    @Test
    fun sudokuKeyAndPadding() {
        val outbound = outbound(node(
            EConfigType.SUDOKU,
            """{"SudokuAeadMethod":"aes-128-gcm","SudokuTableType":"prefer_ascii",""" +
                """"SudokuPaddingMin":10,"SudokuPaddingMax":100}""",
        ) { security = "tls" })
        assertEquals("sudoku", outbound["type"].asString)
        assertEquals("pass", outbound["key"].asString)
        assertEquals("aes-128-gcm", outbound["aead_method"].asString)
        assertEquals("prefer_ascii", outbound["table_type"].asString)
        assertEquals(10, outbound["padding_min"].asInt)
        assertEquals(100, outbound["padding_max"].asInt)
        assertFalse(outbound.has("tls"))
    }

    @Test
    fun trustTunnelQuicAndTls() {
        val outbound = outbound(node(
            EConfigType.TRUSTTUNNEL,
            """{"TrustTunnelQuic":true,"CongestionControl":"bbr"}""",
        ) {
            security = "tls"
            sni = "sni.example"
        })
        assertEquals("trusttunnel", outbound["type"].asString)
        assertTrue(outbound["quic"].asBoolean)
        assertEquals("bbr", outbound["quic_congestion_control"].asString)
        val tls = outbound.getAsJsonObject("tls")
        assertTrue(tls["enabled"].asBoolean)
        assertEquals("sni.example", tls["server_name"].asString)
    }

    @Test
    fun sshPrivateKeySplitIntoLines() {
        val outbound = outbound(node(
            EConfigType.SSH,
            """{"SshPrivateKey":"-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n""" +
                """-----END OPENSSH PRIVATE KEY-----\n","SshHostKey":"ssh-ed25519 AAAA"}""",
        ) {
            password = ""
            security = "tls"
        })
        assertEquals("ssh", outbound["type"].asString)
        assertEquals("user", outbound["user"].asString)
        assertFalse(outbound.has("password"))
        val privateKey = outbound.strings("private_key")
        assertEquals(3, privateKey.size)
        assertEquals("-----BEGIN OPENSSH PRIVATE KEY-----", privateKey[0])
        assertEquals(1, outbound.getAsJsonArray("host_key").size())
        assertFalse(outbound.has("tls"))
    }

    @Test
    fun shadowQuicServerNameAndNoTls() {
        val outbound = outbound(node(
            EConfigType.SHADOWQUIC,
            """{"CongestionControl":"cubic"}""",
        ) {
            sni = "sni.example"
            security = "tls"
        })
        assertEquals("shadowquic", outbound["type"].asString)
        assertEquals("sni.example", outbound["server_name"].asString)
        assertEquals("cubic", outbound["congestion_control"].asString)
        assertFalse(outbound.has("tls"))
    }

    @Test
    fun juicityPinnedCertAndTlsAlpnH3() {
        val outbound = outbound(node(
            EConfigType.JUICITY,
            """{"CongestionControl":"bbr","JuicityPinnedCertSha":"abcd"}""",
        ) {
            username = "01234567-89ab-cdef-0123-456789abcdef"
            security = "tls"
            sni = "sni.example"
            alpn = "h3"
        })
        assertEquals("juicity", outbound["type"].asString)
        assertEquals("01234567-89ab-cdef-0123-456789abcdef", outbound["uuid"].asString)
        assertEquals("abcd", outbound["pinned_certchain_sha256"].asString)
        val tls = outbound.getAsJsonObject("tls")
        assertTrue(tls["enabled"].asBoolean)
        assertEquals(listOf("h3"), tls.strings("alpn"))
    }

    @Test
    fun gooseRelayScriptKeysAndNoServerFields() {
        val outbound = outbound(node(
            EConfigType.GOOSERELAY,
            """{"GooseScriptKeys":"id1\nid2; https://script.google.com/macros/s/id3/exec","GooseSni":"www.google.com\nmail.google.com"}""",
        ) {
            server = "216.239.38.120"
            serverPort = "443"
            password = "tunnelkey"
            security = "tls"
        })
        assertEquals("gooserelay", outbound["type"].asString)
        assertEquals("tunnelkey", outbound["tunnel_key"].asString)
        assertEquals("216.239.38.120:443", outbound["google_host"].asString)
        assertEquals(listOf("id1", "id2", "id3"), outbound.strings("script_keys"))
        assertEquals(listOf("www.google.com", "mail.google.com"), outbound.strings("sni"))
        assertFalse(outbound.has("server"))
        assertFalse(outbound.has("server_port"))
        assertFalse(outbound.has("tls"))
    }

    @Test
    fun gooseRelayEmptyAddressOmitsGoogleHost() {
        val outbound = outbound(node(
            EConfigType.GOOSERELAY,
            """{"GooseScriptKeys":"id1"}""",
        ) {
            server = ""
            serverPort = "443"
            password = "tunnelkey"
        })
        assertFalse(outbound.has("google_host"))
        assertFalse(outbound.has("sni"))
        assertFalse(outbound.has("server"))
        assertFalse(outbound.has("server_port"))
    }

    @Test
    fun shadowTlsInnerShadowsocksDetoursThroughCompanion() {
        val profile = node(
            EConfigType.SHADOWTLS,
            """{"ShadowTlsVersion":3,"ShadowTlsInnerMethod":"2022-blake3-aes-128-gcm",""" +
                """"ShadowTlsInnerPassword":"inner-pass"}""",
        ) {
            password = "outer-pass"
            security = "tls"
            sni = "cdn.example"
            fingerPrint = "chrome"
            insecure = true
        }
        val result = SingBoxOutboundBuilder.build(profile)!!
        val inner = result.outbound!!
        val companion = result.extraOutbounds.single()

        assertEquals("shadowsocks", inner["type"].asString)
        assertEquals("proxy", inner["tag"].asString)
        assertEquals("2022-blake3-aes-128-gcm", inner["method"].asString)
        assertEquals("inner-pass", inner["password"].asString)
        assertEquals(companion["tag"].asString, inner["detour"].asString)
        assertFalse(inner.has("tls"))

        assertEquals("shadowtls", companion["type"].asString)
        assertEquals("example.com", companion["server"].asString)
        assertEquals(8443, companion["server_port"].asInt)
        assertEquals(3, companion["version"].asInt)
        assertEquals("outer-pass", companion["password"].asString)
        val tls = companion.getAsJsonObject("tls")
        assertTrue(tls["enabled"].asBoolean)
        assertEquals("cdn.example", tls["server_name"].asString)
        assertTrue(tls["insecure"].asBoolean)
        assertEquals(
            "chrome",
            tls.getAsJsonObject("utls")["fingerprint"].asString,
        )
    }

    @Test
    fun dnsttSocksOutboundDetoursThroughTunnel() {
        val profile = node(
            EConfigType.DNSTT,
            """{"DnsResolvers":"8.8.8.8,1.1.1.1","DnsSocksPassword":"socks-pass",""" +
                """"DnsttRecordType":"txt","DnsttUtls":"Chrome","DnsttMtu":512,""" +
                """"DnsttRps":50,"DnsttCompat":true}""",
        ) {
            server = "t.example.com"
            serverPort = "53"
            username = "socks-user"
            password = "0123456789abcdef0123456789abcdef" +
                "0123456789abcdef0123456789abcdef"
            security = "tls"
        }
        val result = SingBoxOutboundBuilder.build(profile)!!
        val main = result.outbound!!
        val tunnel = result.extraOutbounds.single()

        assertEquals("socks", main["type"].asString)
        assertEquals("127.0.0.1", main["server"].asString)
        assertEquals(1080, main["server_port"].asInt)
        assertEquals("5", main["version"].asString)
        assertEquals("socks-user", main["username"].asString)
        assertEquals("socks-pass", main["password"].asString)
        assertEquals(tunnel["tag"].asString, main["detour"].asString)
        assertFalse(main.has("tls"))

        assertEquals("dnstt", tunnel["type"].asString)
        assertEquals("t.example.com", tunnel["domain"].asString)
        assertEquals(profile.password, tunnel["pubkey"].asString)
        assertEquals(listOf("8.8.8.8", "1.1.1.1"), tunnel.strings("resolvers"))
        assertEquals("txt", tunnel["record-type"].asString)
        assertEquals("Chrome", tunnel["utls"].asString)
        assertEquals(512, tunnel["mtu"].asInt)
        assertEquals(50.0, tunnel["rps"].asDouble)
        assertTrue(tunnel["dnstt-compat"].asBoolean)
        assertFalse(tunnel.has("server"))
        assertFalse(tunnel.has("server_port"))
        assertFalse(tunnel.has("smart_pool"))
        assertFalse(tunnel.has("tls"))
    }

    @Test
    fun masterDnsSocks5SingleTunnelOutbound() {
        val outbound = outbound(node(
            EConfigType.MASTERDNS,
            """{"DnsResolvers":"8.8.8.8,1.1.1.1","MasterDnsEncryption":"chacha20",""" +
                """"MasterDnsMode":"socks5","MasterDnsBalancing":"least-loss",""" +
                """"MasterDnsPacketDuplication":2}""",
        ) {
            server = "v.example.com,w.example.com"
            serverPort = "53"
            password = "test-key"
            security = "tls"
        })
        assertEquals("masterdns", outbound["type"].asString)
        assertEquals(
            listOf("v.example.com", "w.example.com"),
            outbound.strings("domains"),
        )
        assertEquals(2, outbound.getAsJsonArray("resolvers").size())
        assertEquals("chacha20", outbound["encryption"].asString)
        assertEquals("test-key", outbound["key"].asString)
        assertEquals("socks5", outbound["mode"].asString)
        assertEquals("least-loss", outbound["balancing"].asString)
        assertEquals(2, outbound["packet_duplication"].asInt)
        assertFalse(outbound.has("server"))
        assertFalse(outbound.has("server_port"))
        assertFalse(outbound.has("detour"))
        assertFalse(outbound.has("tls"))
    }

    @Test
    fun masterDnsTcpSocksOutboundDetoursThroughTunnel() {
        val profile = node(
            EConfigType.MASTERDNS,
            """{"DnsResolvers":"8.8.8.8","DnsSocksPassword":"socks-pass",""" +
                """"MasterDnsEncryption":"xor","MasterDnsMode":"tcp"}""",
        ) {
            server = "v.example.com"
            serverPort = "53"
            username = "socks-user"
            password = "test-key"
        }
        val result = SingBoxOutboundBuilder.build(profile)!!
        val main = result.outbound!!
        val tunnel = result.extraOutbounds.single()
        assertEquals("socks", main["type"].asString)
        assertEquals("socks-user", main["username"].asString)
        assertEquals("socks-pass", main["password"].asString)
        assertEquals(tunnel["tag"].asString, main["detour"].asString)
        assertEquals("masterdns", tunnel["type"].asString)
        assertEquals("tcp", tunnel["mode"].asString)
        assertEquals("test-key", tunnel["key"].asString)
    }

    @Test
    fun masterDnsEncryptionNoneSmartPoolOff() {
        val outbound = outbound(node(
            EConfigType.MASTERDNS,
            """{"DnsResolvers":"auto","DnsSmartPool":false,""" +
                """"MasterDnsEncryption":"none","MasterDnsMode":"socks5"}""",
        ) {
            server = "v.example.com"
            serverPort = "53"
            password = ""
        })
        assertEquals("none", outbound["encryption"].asString)
        assertFalse(outbound.has("key"))
        assertFalse(outbound["smart_pool"].asBoolean)
        val resolvers = outbound.strings("resolvers")
        assertEquals(3, resolvers.size)
        assertEquals("8.8.8.8", resolvers[0])
    }

    @Test
    fun soarSingleTunnelOutbound() {
        val outbound = outbound(node(
            EConfigType.SOAR,
            """{"DnsResolvers":"8.8.8.8,1.1.1.1","SoarTcp":"only"}""",
        ) {
            server = "t.example.com"
            serverPort = "53"
            password = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
            security = "tls"
        })
        assertEquals("soar", outbound["type"].asString)
        assertEquals("t.example.com", outbound["domain"].asString)
        assertEquals(
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
            outbound["public_key"].asString,
        )
        assertEquals(2, outbound.getAsJsonArray("resolvers").size())
        assertEquals("only", outbound["tcp"].asString)
        assertFalse(outbound.has("server"))
        assertFalse(outbound.has("server_port"))
        assertFalse(outbound.has("smart_pool"))
        assertFalse(outbound.has("tls"))
    }

    @Test
    fun psiphonServerlessOutbound() {
        val options = SingBoxOutboundBuilder.Options(
            dataDirectoryBase = "/data/singbox",
            profileKey = "guid-1",
        )
        val outbound = outbound(node(
            EConfigType.PSIPHON,
            """{"PsiphonEgressRegion":"DE","PsiphonProtocolMode":"cdn",""" +
                """"PsiphonSponsorId":"0123456789ABCDEF",""" +
                """"PsiphonPropagationChannelId":"FEDCBA9876543210"}""",
        ) {
            server = ""
            serverPort = "0"
            security = "tls"
        }, options)
        assertEquals("psiphon", outbound["type"].asString)
        assertEquals("DE", outbound["egress_region"].asString)
        assertEquals("cdn", outbound["protocol_mode"].asString)
        assertEquals("0123456789ABCDEF", outbound["sponsor_id"].asString)
        assertEquals(
            "FEDCBA9876543210",
            outbound["propagation_channel_id"].asString,
        )
        assertEquals("/data/singbox/psiphon-guid-1", outbound["data_directory"].asString)
        assertFalse(outbound.has("server"))
        assertFalse(outbound.has("server_port"))
        assertFalse(outbound.has("tls"))
    }

    @Test
    fun torBridgesAsExtraArgsAndTorrc() {
        val options = SingBoxOutboundBuilder.Options(
            dataDirectoryBase = "/data/singbox",
            profileKey = "guid-2",
        )
        val outbound = outbound(node(
            EConfigType.TOR,
            """{"TorBridges":"obfs4 192.0.2.1:443 AAAA cert=abc iat-mode=0\n""" +
                """192.0.2.2:9001 BBBB",""" +
                """"TorTransportPlugin":"obfs4 exec /usr/bin/obfs4proxy",""" +
                """"TorExitNodes":"{us},{de}"}""",
        ) {
            server = ""
            serverPort = "0"
            security = "tls"
        }, options)
        assertEquals("tor", outbound["type"].asString)
        assertEquals(
            listOf(
                "--UseBridges", "1",
                "--Bridge", "obfs4 192.0.2.1:443 AAAA cert=abc iat-mode=0",
                "--Bridge", "192.0.2.2:9001 BBBB",
            ),
            outbound.strings("extra_args"),
        )
        val torrc = outbound.getAsJsonObject("torrc")
        assertEquals(
            "obfs4 exec /usr/bin/obfs4proxy",
            torrc["ClientTransportPlugin"].asString,
        )
        assertEquals("{us},{de}", torrc["ExitNodes"].asString)
        assertEquals("/data/singbox/tor-guid-2", outbound["data_directory"].asString)
        assertFalse(outbound.has("server"))
        assertFalse(outbound.has("server_port"))
        assertFalse(outbound.has("tls"))
        assertFalse(outbound.has("executable_path"))
    }

    private val bondOptions = SingBoxOutboundBuilder.Options(
        resolveRemarkLeg = { remarks ->
            if (remarks == "leg profile") {
                node(EConfigType.VLESS) {
                    this.remarks = "leg profile"
                    server = "a.example.com"
                    serverPort = "443"
                    password = "11111111-2222-3333-4444-555555555555"
                    security = "tls"
                }
            } else {
                null
            }
        },
        parseShareLink = { link ->
            when {
                link.startsWith("vless://") -> VlessFmt.parse(link)
                link.startsWith("snell://") -> SnellFmt.parse(link)
                else -> null
            }
        },
    )

    @Test
    fun bondInlineLegsWithRatios() {
        val legs = "vless://11111111-2222-3333-4444-555555555555@a.example.com:443" +
            "?security=tls#leg-a\n" +
            "vless://11111111-2222-3333-4444-555555555555@b.example.com:8443" +
            "?security=tls#leg-b"
        val outbound = outbound(node(
            EConfigType.BOND,
            """{"BondLegs":${com.google.gson.JsonPrimitive(legs)},""" +
                """"BondDownloadRatios":"30,70","BondUploadRatios":"60,40",""" +
                """"BondCounts":"1,1"}""",
        ) {
            server = ""
            serverPort = "0"
            security = "tls"
        }, bondOptions)
        assertEquals("bond", outbound["type"].asString)
        assertFalse(outbound.has("server"))
        assertFalse(outbound.has("server_port"))
        assertFalse(outbound.has("tls"))
        val legObjects = outbound.getAsJsonArray("outbounds")
            .map { it.asJsonObject }
        assertEquals(2, legObjects.size)
        assertEquals(30, legObjects[0]["download_ratio"].asInt)
        assertEquals(60, legObjects[0]["upload_ratio"].asInt)
        assertEquals(70, legObjects[1]["download_ratio"].asInt)
        assertEquals(40, legObjects[1]["upload_ratio"].asInt)
        assertEquals(1, legObjects[0]["count"].asInt)
        val legA = legObjects[0].getAsJsonObject("outbound")
        assertEquals("vless", legA["type"].asString)
        assertEquals("a.example.com", legA["server"].asString)
        assertEquals(443, legA["server_port"].asInt)
        val legB = legObjects[1].getAsJsonObject("outbound")
        assertEquals("b.example.com", legB["server"].asString)
        assertEquals(8443, legB["server_port"].asInt)
    }

    @Test
    fun bondRemarkLegsSplitEvenly() {
        val legs = "leg profile\n" +
            "vless://11111111-2222-3333-4444-555555555555@b.example.com:8443" +
            "?security=tls#leg-b"
        val outbound = outbound(node(
            EConfigType.BOND,
            """{"BondLegs":${com.google.gson.JsonPrimitive(legs)}}""",
        ) {
            server = ""
            serverPort = "0"
        }, bondOptions)
        val legObjects = outbound.getAsJsonArray("outbounds")
            .map { it.asJsonObject }
        assertEquals(2, legObjects.size)
        assertEquals(50, legObjects[0]["download_ratio"].asInt)
        assertEquals(50, legObjects[1]["upload_ratio"].asInt)
        assertEquals(
            "a.example.com",
            legObjects[0].getAsJsonObject("outbound")["server"].asString,
        )
    }

    @Test
    fun bondDropsUnusableLegsAndResplits() {
        val legs = "missing profile\n" +
            "vless://11111111-2222-3333-4444-555555555555@b.example.com:8443" +
            "?security=tls#leg-b"
        val outbound = outbound(node(
            EConfigType.BOND,
            """{"BondLegs":${com.google.gson.JsonPrimitive(legs)},""" +
                """"BondDownloadRatios":"30,70","BondUploadRatios":"60,40"}""",
        ) {
            server = ""
            serverPort = "0"
        }, bondOptions)
        val legObjects = outbound.getAsJsonArray("outbounds")
            .map { it.asJsonObject }
        assertEquals(1, legObjects.size)
        assertEquals(100, legObjects[0]["download_ratio"].asInt)
        assertEquals(100, legObjects[0]["upload_ratio"].asInt)
    }

    @Test
    fun bondWithNoUsableLegsIsRejected() {
        val profile = node(
            EConfigType.BOND,
            """{"BondLegs":"missing profile"}""",
        ) {
            server = ""
            serverPort = "0"
        }
        assertNull(SingBoxOutboundBuilder.build(profile, bondOptions))
    }

    @Test
    fun callPlatformJoinLinkAndCookies() {
        val outbound = outbound(node(
            EConfigType.CALL,
            """{"CallPlatform":"wbstream",""" +
                """"CallJoinLink":"https://stream.wb.ru/room/abc123",""" +
                """"CallMode":"dc","CallCookies":"a=1; b=2",""" +
                """"CallReadBuffer":65536,"CallMaxBufferedAmount":1048576,""" +
                """"CallMemoryLimit":268435456,"CallCredentialsPath":"call.json"}""",
        ) {
            server = ""
            serverPort = "0"
            security = "tls"
        })
        assertEquals("call", outbound["type"].asString)
        assertEquals("wbstream", outbound["platform"].asString)
        assertEquals(
            "https://stream.wb.ru/room/abc123",
            outbound["join_link"].asString,
        )
        assertEquals("dc", outbound["mode"].asString)
        val cookies = outbound.getAsJsonArray("cookies").map { it.asJsonObject }
        assertEquals(2, cookies.size)
        assertEquals("a", cookies[0]["name"].asString)
        assertEquals("1", cookies[0]["value"].asString)
        assertEquals("b", cookies[1]["name"].asString)
        assertEquals(65536, outbound["read_buffer"].asInt)
        assertEquals(1048576, outbound["max_buffered_amount"].asInt)
        assertEquals(268435456L, outbound["memory_limit"].asLong)
        assertEquals("call.json", outbound["credentials_path"].asString)
        assertFalse(outbound.has("server"))
        assertFalse(outbound.has("server_port"))
        assertFalse(outbound.has("tls"))
    }

    @Test
    fun warpEndpointWithNoiseScannerAndLicense() {
        val options = SingBoxOutboundBuilder.Options(profileKey = "n-WARP")
        val result = SingBoxOutboundBuilder.build(node(
            EConfigType.WARP,
            """{"WarpMode":"auto","WarpLicense":"test-license-key","WarpMtu":1280,""" +
                """"WarpNoiseCount":"40-80","WarpNoiseSize":"40-100",""" +
                """"WarpNoiseDelay":"4-8","WarpNoiseMode":"dns","WarpScanner":true}""",
        ) {
            server = ""
            serverPort = "0"
            security = "tls"
        }, options)!!
        val endpoint = result.endpoint!!
        assertEquals("warp", endpoint["type"].asString)
        assertEquals("auto", endpoint["mode"].asString)
        assertEquals(1280, endpoint["mtu"].asInt)
        assertEquals("v2rayng-n-WARP", endpoint["unique_identifier"].asString)
        assertEquals(
            "test-license-key",
            endpoint.getAsJsonObject("profile")["license"].asString,
        )
        val fakePacket = endpoint.getAsJsonObject("noise")
            .getAsJsonObject("fake_packet")
        assertTrue(fakePacket["enabled"].asBoolean)
        assertEquals("40-80", fakePacket["count"].asString)
        assertEquals("40-100", fakePacket["size"].asString)
        assertEquals("4-8", fakePacket["delay"].asString)
        assertFalse(fakePacket.has("mode"))
        val scanner = endpoint.getAsJsonObject("scanner")
        assertTrue(scanner["enabled"].asBoolean)
        assertTrue(scanner["search_noise"].asBoolean)
        assertEquals(listOf("dns-google"), scanner.strings("noise_presets"))
        assertFalse(endpoint.has("server"))
        assertFalse(endpoint.has("server_port"))
        assertFalse(endpoint.has("masque"))
        assertFalse(endpoint.has("tls"))
    }

    @Test
    fun warpMasqueCustomEndpoint() {
        val endpoint = endpoint(node(
            EConfigType.WARP,
            """{"WarpMode":"masque","WarpVhttp":"h3"}""",
        ) {
            server = "162.159.192.1"
            serverPort = "2408"
        })
        assertEquals("warp", endpoint["type"].asString)
        assertEquals("162.159.192.1", endpoint["server"].asString)
        assertEquals(2408, endpoint["server_port"].asInt)
        assertEquals("masque", endpoint["mode"].asString)
        assertEquals(
            "h3",
            endpoint.getAsJsonObject("masque")["vhttp"].asString,
        )
        assertFalse(endpoint.has("noise"))
        assertFalse(endpoint.has("scanner"))
        assertFalse(endpoint.has("profile"))
    }

    @Test
    fun amneziaWgAwgEndpointWithJunkParams() {
        fun key(byte: Int): String =
            Base64.getEncoder().encodeToString(ByteArray(32) { byte.toByte() })
        val endpoint = endpoint(node(
            EConfigType.AMNEZIAWG,
            """{"WgPublicKey":"${key(2)}","WgPresharedKey":"${key(3)}",""" +
                """"WgInterfaceAddress":"10.8.0.2/32","AwgAllowedIps":"0.0.0.0/0,::/0",""" +
                """"WgMtu":1280,"AwgKeepalive":25,"AwgJc":4,"AwgJmin":40,""" +
                """"AwgJmax":70,"AwgS1":15,"AwgS2":18,"AwgH1":"100-200",""" +
                """"AwgH2":"300","AwgH3":"400","AwgH4":"500"}""",
        ) {
            server = "awg.example.com"
            serverPort = "51820"
            password = key(1)
            security = "tls"
        })
        assertEquals("awg", endpoint["type"].asString)
        assertEquals(key(1), endpoint["private_key"].asString)
        assertEquals(listOf("10.8.0.2/32"), endpoint.strings("address"))
        assertEquals(1280, endpoint["mtu"].asInt)
        val awg = endpoint.getAsJsonObject("awg")
        assertEquals(4, awg["jc"].asInt)
        assertEquals(40, awg["jmin"].asInt)
        assertEquals(70, awg["jmax"].asInt)
        assertEquals(15, awg["s1"].asInt)
        assertEquals(18, awg["s2"].asInt)
        assertEquals("100-200", awg["h1"].asString)
        val peer = endpoint.getAsJsonArray("peers")[0].asJsonObject
        assertEquals("awg.example.com", peer["address"].asString)
        assertEquals(51820, peer["port"].asInt)
        assertEquals(key(2), peer["public_key"].asString)
        assertEquals(key(3), peer["preshared_key"].asString)
        assertFalse(peer.has("pre_shared_key"))
        assertEquals(25, peer["persistent_keepalive_interval"].asInt)
        assertFalse(endpoint.has("server"))
        assertFalse(endpoint.has("server_port"))
        assertFalse(endpoint.has("tls"))
    }

    @Test
    fun openVpnClientEndpointWithTlsBlock() {
        val endpoint = endpoint(node(
            EConfigType.OPENVPN,
            """{"OvpnNetwork":"udp","OvpnServers":"backup.example.com:1195:tcp",""" +
                """"OvpnCa":"-----BEGIN CERTIFICATE-----\nMIIBtestCA==\n""" +
                """-----END CERTIFICATE-----","OvpnCipher":"AES-256-GCM",""" +
                """"OvpnDataCiphers":"AES-256-GCM:AES-128-GCM","OvpnAuth":"SHA256",""" +
                """"OvpnTlsAuthKey":"-----BEGIN OpenVPN Static key V1-----\n""" +
                """0123456789abcdef\n-----END OpenVPN Static key V1-----",""" +
                """"OvpnKeyDirection":"client"}""",
        ) {
            server = "vpn.example.com"
            serverPort = "1194"
            sni = "vpn.example.com"
            security = "tls"
        })
        assertEquals("openvpn-client", endpoint["type"].asString)
        assertEquals("udp", endpoint["network"].asString)
        assertEquals("user", endpoint["username"].asString)
        assertEquals("AES-256-GCM", endpoint["data_ciphers_fallback"].asString)
        assertFalse(endpoint.has("cipher"))
        assertEquals("SHA256", endpoint["auth"].asString)
        assertEquals(
            listOf("AES-256-GCM", "AES-128-GCM"),
            endpoint.strings("data_ciphers"),
        )
        val servers = endpoint.getAsJsonArray("servers").map { it.asJsonObject }
        assertEquals(2, servers.size)
        assertEquals("vpn.example.com", servers[0]["server"].asString)
        assertEquals("backup.example.com", servers[1]["server"].asString)
        assertEquals(1195, servers[1]["server_port"].asInt)
        assertEquals("tcp", servers[1]["network"].asString)
        assertFalse(endpoint.has("server"))
        assertFalse(endpoint.has("server_port"))
        val tls = endpoint.getAsJsonObject("tls")
        assertFalse(tls.has("enabled"))
        assertEquals("vpn.example.com", tls["server_name"].asString)
        assertTrue(tls.getAsJsonArray("certificate").size() > 0)
        val wrap = tls.getAsJsonObject("control_wrap")
        assertEquals("tls_auth", wrap["type"].asString)
        assertEquals("client", wrap["direction"].asString)
    }

    @Test
    fun openConnectAuthorityServerWithoutPort() {
        val endpoint = endpoint(node(
            EConfigType.OPENCONNECT,
            """{"OcFlavor":"gp","OcAuthGroup":"staff","OcPath":"/ssl-vpn",""" +
                """"OcNoUdp":true,"OcBaseMtu":1300,"OcTotpSecret":"JBSWY3DPEHPK3PXP"}""",
        ) {
            server = "oc.example.com"
            serverPort = "8443"
            sni = "oc.example.com"
            insecure = true
        })
        assertEquals("openconnect", endpoint["type"].asString)
        assertEquals("oc.example.com:8443/ssl-vpn", endpoint["server"].asString)
        assertFalse(endpoint.has("server_port"))
        assertEquals("gp", endpoint["flavor"].asString)
        assertEquals("staff", endpoint["auth_group"].asString)
        assertTrue(endpoint["no_udp"].asBoolean)
        assertEquals(1300, endpoint["base_mtu"].asInt)
        assertEquals(
            "totp",
            endpoint.getAsJsonObject("token")["mode"].asString,
        )
        val tls = endpoint.getAsJsonObject("tls")
        assertFalse(tls.has("enabled"))
        assertTrue(tls["insecure"].asBoolean)
        assertEquals("oc.example.com", tls["server_name"].asString)
    }

    @Test
    fun ikev2ClientEndpoint() {
        val endpoint = endpoint(node(
            EConfigType.IKEV2,
            """{"IkePsk":"ike-psk","IkeLocalId":"client.example.com",""" +
                """"IkeRemoteId":"ike.example.com","IkeTransport":"udp_encapsulation",""" +
                """"IkeCa":"-----BEGIN CERTIFICATE-----\nMIIBtestCA==\n""" +
                """-----END CERTIFICATE-----"}""",
        ) {
            server = "ike.example.com"
            serverPort = "500"
        })
        assertEquals("ikev2-client", endpoint["type"].asString)
        assertEquals("ike.example.com", endpoint["server"].asString)
        assertEquals(500, endpoint["server_port"].asInt)
        assertEquals("udp_encapsulation", endpoint["transport"].asString)
        assertEquals("ike-psk", endpoint["pre_shared_key"].asString)
        assertEquals("client.example.com", endpoint["local_id"].asString)
        assertEquals("ike.example.com", endpoint["remote_id"].asString)
        assertTrue(endpoint.getAsJsonArray("certificate").size() > 0)
        assertFalse(endpoint.has("tls"))
    }

    @Test
    fun sstpClientEndpointWithTls() {
        val endpoint = endpoint(node(
            EConfigType.SSTP,
            """{"SstpAuthMethods":"mschapv2,mschap","SstpMppe":true,""" +
                """"SstpHost":"sstp.example.com","SstpIdentity":"sstp-user"}""",
        ) {
            server = "sstp.example.com"
            serverPort = "443"
            sni = "sstp.example.com"
            insecure = true
        })
        assertEquals("sstp-client", endpoint["type"].asString)
        assertEquals("sstp.example.com", endpoint["server"].asString)
        assertEquals(443, endpoint["server_port"].asInt)
        assertEquals(
            listOf("mschapv2", "mschap"),
            endpoint.strings("auth_methods"),
        )
        assertTrue(endpoint["mppe"].asBoolean)
        assertEquals("sstp.example.com", endpoint["host"].asString)
        val tls = endpoint.getAsJsonObject("tls")
        assertTrue(tls["enabled"].asBoolean)
        assertTrue(tls["insecure"].asBoolean)
        assertEquals("sstp.example.com", tls["server_name"].asString)
    }

    @Test
    fun tailscaleServerlessEndpointWithStateDirectory() {
        val options = SingBoxOutboundBuilder.Options(
            dataDirectoryBase = "/data/singbox",
            profileKey = "guid-3",
        )
        val result = SingBoxOutboundBuilder.build(node(
            EConfigType.TAILSCALE,
            """{"TsAuthKey":"tskey-auth-test",""" +
                """"TsControlUrl":"https://headscale.example.com",""" +
                """"TsHostname":"v2rayn-node","TsExitNode":"exit-node-1",""" +
                """"TsExitNodeAllowLan":true,"TsAcceptRoutes":true,""" +
                """"TsEphemeral":true}""",
        ) {
            server = ""
            serverPort = "0"
            security = "tls"
        }, options)!!
        val endpoint = result.endpoint!!
        assertEquals("tailscale", endpoint["type"].asString)
        assertEquals("tskey-auth-test", endpoint["auth_key"].asString)
        assertEquals(
            "https://headscale.example.com",
            endpoint["control_url"].asString,
        )
        assertEquals("v2rayn-node", endpoint["hostname"].asString)
        assertEquals("exit-node-1", endpoint["exit_node"].asString)
        assertTrue(endpoint["exit_node_allow_lan_access"].asBoolean)
        assertTrue(endpoint["accept_routes"].asBoolean)
        assertTrue(endpoint["ephemeral"].asBoolean)
        assertEquals(
            "/data/singbox/tailscale-guid-3",
            endpoint["state_directory"].asString,
        )
        assertFalse(endpoint.has("server"))
        assertFalse(endpoint.has("server_port"))
        assertFalse(endpoint.has("tls"))
    }

    @Test
    fun tuicAnyTlsNaiveOutbounds() {
        val tuic = outbound(node(
            EConfigType.TUIC,
            """{"CongestionControl":"bbr"}""",
        ) {
            username = "11111111-2222-3333-4444-555555555555"
            security = "tls"
            sni = "sni.example"
            alpn = "h3"
        })
        assertEquals("tuic", tuic["type"].asString)
        assertEquals("11111111-2222-3333-4444-555555555555", tuic["uuid"].asString)
        assertEquals("bbr", tuic["congestion_control"].asString)
        assertEquals(
            "sni.example",
            tuic.getAsJsonObject("tls")["server_name"].asString,
        )

        val anyTls = outbound(node(EConfigType.ANYTLS) {
            security = "tls"
            sni = "sni.example"
        })
        assertEquals("anytls", anyTls["type"].asString)
        assertEquals("pass", anyTls["password"].asString)
        assertTrue(anyTls.has("tls"))

        val naive = outbound(node(
            EConfigType.NAIVE,
            """{"NaiveQuic":true,"CongestionControl":"bbr",""" +
                """"InsecureConcurrency":4,"Uot":true}""",
        ) {
            security = "tls"
            sni = "sni.example"
        })
        assertEquals("naive", naive["type"].asString)
        assertEquals("user", naive["username"].asString)
        assertTrue(naive["quic"].asBoolean)
        assertEquals("bbr", naive["quic_congestion_control"].asString)
        assertEquals(4, naive["insecure_concurrency"].asInt)
        assertTrue(naive["udp_over_tcp"].asBoolean)
        assertTrue(naive.has("tls"))
    }

    @Test
    fun fragmentSkipsNaiveTrustTunnelJuicity() {
        val options = SingBoxOutboundBuilder.Options(fragmentEnabled = true)
        for (type in listOf(
            EConfigType.NAIVE, EConfigType.TRUSTTUNNEL, EConfigType.JUICITY,
        )) {
            val outbound = outbound(node(type) {
                security = "tls"
                sni = "sni.example"
            }, options)
            assertFalse(
                outbound.getAsJsonObject("tls").has("fragment"),
                "fragment $type",
            )
        }
        val tuic = outbound(node(EConfigType.TUIC) {
            security = "tls"
            sni = "sni.example"
        }, options)
        val fragment = tuic.getAsJsonObject("tls").getAsJsonObject("fragment")
        assertTrue(fragment["segment"].asBoolean)
        assertTrue(fragment["record"].asBoolean)
    }

    @Test
    fun missingRequiredFieldsAreRejected() {
        assertNull(SingBoxOutboundBuilder.build(
            node(EConfigType.MIERU) { password = "" }
        ))
        assertNull(SingBoxOutboundBuilder.build(
            node(EConfigType.TUIC) { username = "" }
        ))
        assertNull(SingBoxOutboundBuilder.build(
            node(EConfigType.SHADOWTLS) { password = "outer" }
        ))
        assertNull(SingBoxOutboundBuilder.build(
            node(EConfigType.CALL, """{"CallPlatform":"vk"}""") {
                server = ""
                serverPort = "0"
            }
        ))
        assertNull(SingBoxOutboundBuilder.build(
            node(EConfigType.AMNEZIAWG) { server = "" }
        ))
        assertNull(SingBoxOutboundBuilder.build(
            node(EConfigType.CUSTOM)
        ))
    }

    @Test
    fun speedtestConfigShapePerType() {
        val types = listOf(
            EConfigType.SNELL, EConfigType.MIERU, EConfigType.GOOSERELAY,
            EConfigType.SHADOWTLS, EConfigType.DNSTT, EConfigType.MASTERDNS,
            EConfigType.SOAR, EConfigType.PSIPHON, EConfigType.TOR,
            EConfigType.WARP, EConfigType.AMNEZIAWG, EConfigType.OPENVPN,
            EConfigType.OPENCONNECT, EConfigType.IKEV2, EConfigType.SSTP,
            EConfigType.TAILSCALE, EConfigType.BOND, EConfigType.CALL,
            EConfigType.TUIC, EConfigType.ANYTLS, EConfigType.NAIVE,
            EConfigType.SUDOKU, EConfigType.TRUSTTUNNEL, EConfigType.SSH,
            EConfigType.SHADOWQUIC, EConfigType.JUICITY,
        )
        val extra = """{"SnellVersion":6,"SnellMode":"default","MieruProtocol":"TCP",""" +
            """"GooseScriptKeys":"id1","ShadowTlsVersion":3,""" +
            """"ShadowTlsInnerMethod":"2022-blake3-aes-128-gcm",""" +
            """"ShadowTlsInnerPassword":"inner-pass","DnsResolvers":"8.8.8.8",""" +
            """"MasterDnsEncryption":"xor","MasterDnsMode":"socks5",""" +
            """"WgPublicKey":"${Base64.getEncoder()
                .encodeToString(ByteArray(32) { 2 })}",""" +
            """"WgInterfaceAddress":"10.8.0.2/32","AwgJc":4,"AwgJmin":40,""" +
            """"AwgJmax":70,"OcFlavor":"anyconnect","IkeTransport":"udp",""" +
            """"SstpAuthMethods":"mschapv2","TsAuthKey":"tskey-auth-test",""" +
            """"BondLegs":"vless://11111111-2222-3333-4444-555555555555""" +
            """@a.example.com:443?security=tls#leg-a\n""" +
            """vless://11111111-2222-3333-4444-555555555555""" +
            """@b.example.com:8443?security=tls#leg-b",""" +
            """"CallPlatform":"vk","CallJoinLink":"https://vk.ru/call/join/abc123"}"""
        for (type in types) {
            val profile = node(type, extra)
            val config = SingBoxConfigManager.buildConfigForSpeedtest(
                profile, 18080, bondOptions,
            )
            assertFalse(config.has("experimental"), "clash api $type")
            val inbound = config.getAsJsonArray("inbounds")[0].asJsonObject
            assertEquals("mixed", inbound["type"].asString, "$type")
            assertEquals("127.0.0.1", inbound["listen"].asString, "$type")
            assertEquals(18080, inbound["listen_port"].asInt, "$type")
            assertEquals(
                "proxy",
                config.getAsJsonObject("route")["final"].asString,
                "$type",
            )
            // Child-process core: no platform interface monitor to detect.
            assertFalse(
                config.getAsJsonObject("route").has("auto_detect_interface"),
                "auto_detect_interface $type",
            )
            // Test DNS final is the domestic resolver dialed direct, so
            // the measurement never depends on DNS inside the tunnel
            // being tested; never a hardcoded foreign UDP resolver.
            val dns = config.getAsJsonObject("dns")
            assertEquals("dns-direct", dns["final"].asString, "$type")
            val dnsServers = dns.getAsJsonArray("servers")
                .map { it.asJsonObject }
            assertEquals(
                "proxy",
                dnsServers.first { it["tag"].asString == "dns-remote" }["detour"].asString,
                "$type",
            )
            // The core FATALs at start on a DNS detour to an empty
            // direct outbound; direct resolvers carry no detour at all.
            assertFalse(
                dnsServers.any { it["detour"]?.asString == "direct" },
                "dns detour direct $type",
            )
            for (tag in listOf("dns-direct", "dns-local")) {
                assertFalse(
                    dnsServers.first { it["tag"].asString == tag }.has("detour"),
                    "$tag detour $type",
                )
            }
            assertFalse(
                dnsServers.any { it["server"]?.asString == "8.8.8.8" },
                "hardcoded resolver $type",
            )
            val tags = config.getAsJsonArray("outbounds")
                .map { it.asJsonObject["tag"].asString } +
                (config.getAsJsonArray("endpoints")
                    ?.map { it.asJsonObject["tag"].asString } ?: emptyList())
            assertTrue("proxy" in tags, "proxy tag $type: $tags")
        }
    }

    @Test
    fun mainConfigDnsHasNoDirectDetour() {
        // Same start-time rejection as the speedtest shape: the main
        // config must not detour any DNS server to the direct outbound.
        val config = SingBoxConfigManager.buildConfig(
            profile = node(EConfigType.SNELL),
            socksPort = 10808,
            proxySharing = false,
            socksUsername = null,
            socksPassword = null,
            udpEnabled = true,
            bypassLan = true,
            logLevel = null,
            remoteDns = null,
            domesticDns = null,
            ipv6Enabled = false,
        )
        val dnsServers = config.getAsJsonObject("dns")
            .getAsJsonArray("servers").map { it.asJsonObject }
        assertFalse(dnsServers.any { it["detour"]?.asString == "direct" })
        assertEquals(
            "proxy",
            dnsServers.first { it["tag"].asString == "dns-remote" }["detour"].asString,
        )
    }

    @Test
    fun speedtestRejectsBadPortAndUnknownType() {
        assertThrows(IllegalArgumentException::class.java) {
            SingBoxConfigManager.buildConfigForSpeedtest(
                node(EConfigType.SNELL), 0,
            )
        }
        val error = assertThrows(IllegalArgumentException::class.java) {
            SingBoxConfigManager.buildConfigForSpeedtest(
                node(EConfigType.CUSTOM), 18080,
            )
        }
        assertTrue(error.message!!.contains("CUSTOM"))
        assertFalse(error.message!!.contains("pass"))
    }
}
