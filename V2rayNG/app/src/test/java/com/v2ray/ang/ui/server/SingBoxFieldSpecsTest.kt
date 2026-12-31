package com.v2ray.ang.ui.server

import com.google.gson.JsonParser
import com.v2ray.ang.R
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.ui.mobile.server.SingBoxFieldSpecs
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class SingBoxFieldSpecsTest {

    @Test
    fun everySingBoxTypeHasSpecs() {
        val singBoxTypes = EConfigType.entries.filter { it.isSingBoxType() }
        assertEquals(26, singBoxTypes.size)
        for (type in singBoxTypes) {
            assertTrue(SingBoxFieldSpecs.specsFor(type).isNotEmpty(), type.name)
            val keys = SingBoxFieldSpecs.specsFor(type).map { it.key }
            assertEquals(keys.size, keys.toSet().size, "duplicate keys for $type")
        }
    }

    @Test
    fun loadSaveRoundTripPreservesUnknownExtraKeys() {
        val profile = ProfileItem.create(EConfigType.SNELL).apply {
            remarks = "snell"
            server = "example.com"
            serverPort = "443"
            password = "psk"
            singBoxExtra = """{"SnellVersion":6,"SnellMode":"unshaped","FutureKey":{"a":1}}"""
        }
        val values = SingBoxFieldSpecs.loadValues(profile)
        assertEquals("6", values["SnellVersion"])
        assertEquals("unshaped", values["SnellMode"])
        assertEquals("psk", values["password"])

        val saved = SingBoxFieldSpecs.applyValues(
            profile, values + ("SnellMode" to "unsafe-raw")
        )
        val extra = JsonParser.parseString(saved.singBoxExtra).asJsonObject
        assertEquals(6, extra.get("SnellVersion").asInt)
        assertEquals("unsafe-raw", extra.get("SnellMode").asString)
        assertTrue(extra.has("FutureKey"))
        assertEquals("psk", saved.password)
    }

    @Test
    fun blankFieldRemovesExtraKey() {
        val profile = ProfileItem.create(EConfigType.TUIC).apply {
            username = "uuid"
            password = "pw"
            singBoxExtra = """{"CongestionControl":"bbr","Keep":true}"""
        }
        val values = SingBoxFieldSpecs.loadValues(profile) +
            ("CongestionControl" to "")
        val saved = SingBoxFieldSpecs.applyValues(profile, values)
        val extra = JsonParser.parseString(saved.singBoxExtra).asJsonObject
        assertFalse(extra.has("CongestionControl"))
        assertTrue(extra.get("Keep").asBoolean)
    }

    @Test
    fun typeConversionsIntDoubleBoolLongAndList() {
        val dnstt = ProfileItem.create(EConfigType.DNSTT).apply {
            server = "t.example.com"
            password = "key"
            singBoxExtra = """{"DnsttMtu":1200,"DnsttRps":2.5,"DnsttCompat":true,"DnsResolvers":["8.8.8.8","1.1.1.1"]}"""
        }
        val values = SingBoxFieldSpecs.loadValues(dnstt)
        assertEquals("1200", values["DnsttMtu"])
        assertEquals("2.5", values["DnsttRps"])
        assertEquals("true", values["DnsttCompat"])
        assertEquals("8.8.8.8\n1.1.1.1", values["DnsResolvers"])
        // Smart pool defaults on when absent.
        assertEquals("true", values["DnsSmartPool"])

        val saved = SingBoxFieldSpecs.applyValues(
            dnstt, values + mapOf("DnsttMtu" to "900", "DnsSmartPool" to "false")
        )
        val extra = JsonParser.parseString(saved.singBoxExtra).asJsonObject
        assertEquals(900, extra.get("DnsttMtu").asInt)
        assertEquals(2.5, extra.get("DnsttRps").asDouble, 0.0)
        assertFalse(extra.get("DnsSmartPool").asBoolean)
        assertEquals("53", saved.serverPort)

        val call = ProfileItem.create(EConfigType.CALL).apply {
            singBoxExtra = """{"CallPlatform":"vk","CallJoinLink":"https://example.com/j","CallMemoryLimit":123456789012}"""
        }
        val callSaved = SingBoxFieldSpecs.applyValues(
            call, SingBoxFieldSpecs.loadValues(call)
        )
        val callExtra = JsonParser.parseString(callSaved.singBoxExtra).asJsonObject
        assertEquals(123456789012L, callExtra.get("CallMemoryLimit").asLong)
        // Serverless types store no address or port.
        assertEquals("", callSaved.server)
        assertEquals("0", callSaved.serverPort)
    }

    @Test
    fun defaultsFillAbsentFields() {
        val snell = ProfileItem.create(EConfigType.SNELL)
        assertEquals("4", SingBoxFieldSpecs.loadValues(snell)["SnellVersion"])
        val tuic = ProfileItem.create(EConfigType.TUIC)
        assertEquals("tls", SingBoxFieldSpecs.loadValues(tuic)["security"])
        assertEquals(22, SingBoxFieldSpecs.defaultPort(EConfigType.SSH))
        assertEquals(51820, SingBoxFieldSpecs.defaultPort(EConfigType.AMNEZIAWG))
        assertEquals(53, SingBoxFieldSpecs.defaultPort(EConfigType.MASTERDNS))
        assertEquals(0, SingBoxFieldSpecs.defaultPort(EConfigType.TOR))
    }

    @Test
    fun validationMirrorsDesktopRules() {
        val goose = ProfileItem.create(EConfigType.GOOSERELAY).apply {
            password = "tunnel-key"
        }
        assertEquals(
            R.string.sb_goose_script_keys, SingBoxFieldSpecs.validate(goose)
        )
        goose.singBoxExtra = """{"GooseScriptKeys":"key1"}"""
        assertNull(SingBoxFieldSpecs.validate(goose))

        val snell = ProfileItem.create(EConfigType.SNELL).apply {
            password = "psk"
            singBoxExtra = """{"SnellVersion":5}"""
        }
        assertEquals(R.string.sb_snell_version, SingBoxFieldSpecs.validate(snell))

        val ssh = ProfileItem.create(EConfigType.SSH).apply { username = "root" }
        assertEquals(R.string.sb_password, SingBoxFieldSpecs.validate(ssh))
        ssh.singBoxExtra = """{"SshPrivateKey":"-----BEGIN OPENSSH PRIVATE KEY-----"}"""
        assertNull(SingBoxFieldSpecs.validate(ssh))

        val masterDns = ProfileItem.create(EConfigType.MASTERDNS).apply {
            singBoxExtra = """{"MasterDnsEncryption":"none"}"""
        }
        assertNull(SingBoxFieldSpecs.validate(masterDns))

        val bond = ProfileItem.create(EConfigType.BOND)
        assertEquals(R.string.sb_bond_legs, SingBoxFieldSpecs.validate(bond))

        val call = ProfileItem.create(EConfigType.CALL).apply {
            singBoxExtra = """{"CallPlatform":"vk"}"""
        }
        assertEquals(R.string.sb_call_join_link, SingBoxFieldSpecs.validate(call))
    }

    @Test
    fun extraJsonTextRoundTripForTv() {
        val profile = ProfileItem.create(EConfigType.WARP).apply {
            singBoxExtra = """{"WarpMode":"masque"}"""
        }
        assertEquals(
            """{"WarpMode":"masque"}""",
            SingBoxFieldSpecs.extraJsonText(profile)
        )
        val updated = SingBoxFieldSpecs.withExtraJsonText(
            profile, """{"WarpMode":"wg","WarpMtu":1280}"""
        )
        assertEquals(
            """{"WarpMode":"wg","WarpMtu":1280}""", updated?.singBoxExtra
        )
        assertNull(SingBoxFieldSpecs.withExtraJsonText(profile, "not json"))
        assertNull(
            SingBoxFieldSpecs.withExtraJsonText(profile, "")?.singBoxExtra
        )
    }
}
