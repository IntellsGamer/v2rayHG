package com.v2ray.ang.fmt

import com.google.gson.JsonParser
import com.v2ray.ang.AppConfig
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.extension.isComplexType
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.Base64

class SingBoxFmtTest {

    private fun assertSameProfile(expected: ProfileItem, actual: ProfileItem?) {
        assertNotNull(actual)
        actual!!
        assertEquals(expected.configType, actual.configType, "configType")
        assertEquals(expected.remarks, actual.remarks, "remarks")
        assertEquals(expected.server, actual.server, "server")
        assertEquals(expected.serverPort, actual.serverPort, "serverPort")
        assertEquals(expected.username, actual.username, "username")
        assertEquals(expected.password, actual.password, "password")
        assertEquals(expected.sni, actual.sni, "sni")
        assertEquals(expected.alpn, actual.alpn, "alpn")
        assertEquals(expected.security, actual.security, "security")
        assertEquals(expected.insecure, actual.insecure, "insecure")
        assertEquals(expected.fingerPrint, actual.fingerPrint, "fingerPrint")
        assertEquals(
            expected.singBoxExtra?.let { JsonParser.parseString(it) },
            actual.singBoxExtra?.let { JsonParser.parseString(it) },
            "singBoxExtra",
        )
    }

    /** Parse, export with [scheme], re-parse, and compare the profiles. */
    private fun roundTrip(
        link: String,
        scheme: String,
        parse: (String) -> ProfileItem?,
        toUri: (ProfileItem) -> String,
    ): ProfileItem {
        val profile = parse(link)
        assertNotNull(profile, "parse $link")
        val exported = scheme + toUri(profile!!)
        assertSameProfile(profile, parse(exported))
        return profile
    }

    private fun base64Url(text: String): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(text.toByteArray())

    @Test
    fun enumValuesAndShareability() {
        assertEquals(8, EConfigType.TUIC.value)
        assertEquals(39, EConfigType.ANYTLS.value)
        assertEquals(40, EConfigType.NAIVE.value)
        for (type in listOf(
            EConfigType.TUIC, EConfigType.ANYTLS, EConfigType.NAIVE, EConfigType.SNELL,
            EConfigType.BOND, EConfigType.CALL, EConfigType.TAILSCALE,
        )) {
            assertTrue(type.isSingBoxType(), "$type sing-box")
            assertFalse(type.isComplexType(), "$type shareable")
        }
    }

    @Test
    fun snellRoundTripAndDefaults() {
        val v4 = roundTrip(
            "snell://psk@snell.example:8443?version=4&obfs=http&obfs-host=cdn.example&reuse=1#demo",
            AppConfig.SNELL, SnellFmt::parse, SnellFmt::toUri,
        )
        assertTrue(v4.singBoxExtra!!.contains("\"SnellVersion\":4"))
        roundTrip(
            "snell://psk@snell.example:8443?version=6&mode=unshaped&userkey=uk&sni=sni.example#demo",
            AppConfig.SNELL, SnellFmt::parse, SnellFmt::toUri,
        )
        val noVersion = SnellFmt.parse("snell://psk@snell.example:8443#demo")!!
        assertTrue(noVersion.singBoxExtra!!.contains("\"SnellVersion\":4"))
        val alias = SnellFmt.parse(
            "snell://psk@snell.example:8443?obfs_mode=tls&obfs_host=cdn.example&reuse=true",
        )!!
        assertTrue(alias.singBoxExtra!!.contains("\"SnellObfsMode\":\"tls\""))
        assertTrue(alias.singBoxExtra!!.contains("\"SnellReuse\":true"))
    }

    @Test
    fun mieruRoundTripAliasesAndQueryPort() {
        val profile = roundTrip(
            "mieru://user:pass@mieru.example:8964?protocol=TCP&multiplexing=MULTIPLEXING_LOW" +
                "&handshake-mode=HANDSHAKE_STANDARD&port-range=8964-8970#demo",
            AppConfig.MIERU, MieruFmt::parse, MieruFmt::toUri,
        )
        assertEquals("8964", profile.serverPort)
        val queryPort = MieruFmt.parse("mierus://user:pass@mieru.example?port=8964#demo")!!
        assertEquals("8964", queryPort.serverPort)
    }

    @Test
    fun sudokuRoundTrip() {
        roundTrip(
            "sudoku://key@sudoku.example:8443?aead-method=chacha20-poly1305" +
                "&table-type=prefer_ascii&padding-min=5&padding-max=15#demo",
            AppConfig.SUDOKU, SudokuFmt::parse, SudokuFmt::toUri,
        )
    }

    @Test
    fun trustTunnelRoundTripEncodedPassword() {
        val profile = roundTrip(
            "trusttunnel://user:p%3Aa%40ss@tt.example:443?sni=sni.example&quic=1" +
                "&congestion-control=cubic&insecure=1#demo",
            AppConfig.TRUSTTUNNEL, TrustTunnelFmt::parse, TrustTunnelFmt::toUri,
        )
        assertEquals("p:a@ss", profile.password)
        assertEquals(AppConfig.TLS, profile.security)
        assertEquals(true, profile.insecure)
    }

    @Test
    fun sshDefaultPortAndKeyOnly() {
        val profile = roundTrip(
            "ssh://user@ssh.example#demo",
            AppConfig.SSH, SshFmt::parse, SshFmt::toUri,
        )
        assertEquals("22", profile.serverPort)
        assertEquals("", profile.password)
        roundTrip(
            "ssh://user:pass@ssh.example:2222#demo",
            AppConfig.SSH, SshFmt::parse, SshFmt::toUri,
        )
    }

    @Test
    fun shadowQuicAliasRoundTrip() {
        roundTrip(
            "shadowquic://user:pass@sq.example:443?sni=sni.example&congestion-control=bbr#demo",
            AppConfig.SHADOWQUIC, ShadowQuicFmt::parse, ShadowQuicFmt::toUri,
        )
    }

    @Test
    fun juicityDefaultsAlpnH3() {
        val profile = roundTrip(
            "juicity://01234567-89ab-cdef-0123-456789abcdef:pass@juicity.example:443" +
                "?sni=sni.example&allow-insecure=1&pinned-certchain-sha256=abcd#demo",
            AppConfig.JUICITY, JuicityFmt::parse, JuicityFmt::toUri,
        )
        assertEquals("h3", profile.alpn)
        assertTrue(profile.singBoxExtra!!.contains("JuicityPinnedCertSha"))
    }

    @Test
    fun gooseRelayWithAndWithoutHost() {
        roundTrip(
            "gooserelay://tunnelkey@216.239.38.120:443?script=id1,id2" +
                "&sni=www.google.com,mail.google.com#demo",
            AppConfig.GOOSERELAY, GooseRelayFmt::parse, GooseRelayFmt::toUri,
        )
        val empty = roundTrip(
            "gooserelay://tunnelkey@?script=id1#demo",
            AppConfig.GOOSERELAY, GooseRelayFmt::parse, GooseRelayFmt::toUri,
        )
        assertEquals("", empty.server)
        assertEquals("443", empty.serverPort)
        val scriptUrl = GooseRelayFmt.parse(
            "gooserelay://tunnelkey@?script=https%3A%2F%2Fscript.google.com" +
                "%2Fmacros%2Fs%2FAKfycXYZ%2Fexec,id2",
        )!!
        assertTrue(scriptUrl.singBoxExtra!!.contains("\"GooseScriptKeys\":\"AKfycXYZ,id2\""))
        val aliases = GooseRelayFmt.parse(
            "gooserelay://@?script_keys=id1&key=tunnelkey&google_host=216.239.38.120:8443",
        )!!
        assertEquals("tunnelkey", aliases.password)
        assertEquals("216.239.38.120", aliases.server)
        assertEquals("8443", aliases.serverPort)
    }

    @Test
    fun shadowTlsRoundTripAndInnerAliases() {
        roundTrip(
            "shadowtls://outer-pass@st.example:8443?version=3&sni=cdn.example&fp=chrome" +
                "&allow-insecure=1&inner-method=2022-blake3-aes-256-gcm" +
                "&inner-password=inner-pass#demo",
            AppConfig.SHADOWTLS, ShadowTlsFmt::parse, ShadowTlsFmt::toUri,
        )
        val defaults = ShadowTlsFmt.parse(
            "shadowtls://outer-pass@st.example?inner-password=inner-pass",
        )!!
        assertEquals("443", defaults.serverPort)
        assertTrue(defaults.singBoxExtra!!.contains("\"ShadowTlsVersion\":3"))
        assertTrue(
            defaults.singBoxExtra!!.contains(ShadowTlsFmt.DEFAULT_INNER_METHOD),
        )
        val innerLink = ShadowTlsFmt.parse(
            "shadowtls://outer-pass@st.example:8443?version=3&inner=" +
                "ss%3A%2F%2FYWVzLTEyOC1nY206aW5uZXItcGFzcw%40inner.example%3A8388",
        )!!
        assertTrue(innerLink.singBoxExtra!!.contains("\"ShadowTlsInnerMethod\":\"aes-128-gcm\""))
        assertTrue(innerLink.singBoxExtra!!.contains("\"ShadowTlsInnerPassword\":\"inner-pass\""))
    }

    @Test
    fun dnsttRoundTripAndAutoResolvers() {
        val key = "0123456789abcdef".repeat(4)
        roundTrip(
            "dnstt://t.example.com?pubkey=$key&resolver=8.8.8.8,1.1.1.1&record-type=txt" +
                "&utls=Chrome&mtu=512&rps=50&dnstt-compat=1&socks-user=socks-user" +
                "&socks-password=socks-pass#dnstt demo",
            AppConfig.DNSTT, DnsttFmt::parse, DnsttFmt::toUri,
        )
        roundTrip(
            "dnstt://$key@t.example.com?resolvers=8.8.8.8&smart_pool=0#demo",
            AppConfig.DNSTT, DnsttFmt::parse, DnsttFmt::toUri,
        )
        val auto = DnsttFmt.parse("dnstt://t.example.com?pubkey=$key")!!
        assertTrue(auto.singBoxExtra!!.contains("\"DnsResolvers\":\"auto\""))
        assertEquals("53", auto.serverPort)
    }

    @Test
    fun masterDnsRoundTripForms() {
        roundTrip(
            "masterdns://v.example.com?key=test-key&resolvers=8.8.8.8,1.1.1.1" +
                "&encryption=chacha20&mode=socks5&balancing=least-loss" +
                "&packet_duplication=2#masterdns demo",
            AppConfig.MASTERDNS, MasterDnsFmt::parse, MasterDnsFmt::toUri,
        )
        val numeric = roundTrip(
            "masterdns://test-key@v.example.com?resolvers=8.8.8.8&encryption=2&balancing=3#demo",
            AppConfig.MASTERDNS, MasterDnsFmt::parse, MasterDnsFmt::toUri,
        )
        assertTrue(numeric.singBoxExtra!!.contains("\"MasterDnsEncryption\":\"chacha20\""))
        assertTrue(numeric.singBoxExtra!!.contains("\"MasterDnsBalancing\":\"least-loss\""))
        val multi = roundTrip(
            "masterdns://v.example.com?domains=v.example.com,w.example.com" +
                "&key=test-key&resolvers=8.8.8.8",
            AppConfig.MASTERDNS, MasterDnsFmt::parse, MasterDnsFmt::toUri,
        )
        assertEquals("v.example.com,w.example.com", multi.server)
        val json = MasterDnsFmt.parse(
            "masterdns://eyJET01BSU5TIjogWyJ2LmV4YW1wbGUuY29tIiwgIncuZXhhbXBsZS5jb20iXSwg" +
                "IkVOQ1JZUFRJT05fS0VZIjogInRlc3Qta2V5IiwgIkRBVEFfRU5DUllQVElPTl9NRVRIT0QiOiA1LCAi" +
                "UFJPVE9DT0xfVFlQRSI6IDEsICJSRVNPTFZFUl9CQUxBTkNJTkdfU1RSQVRFR1kiOiAzLCAi" +
                "UEFDS0VUX0RVUExJQ0FUSU9OIjogMiwgIlJFU09MVkVSUyI6IFsiOC44LjguOCIsICIxLjEuMS4xIl19" +
                "#masterdns demo",
        )!!
        assertEquals("v.example.com,w.example.com", json.server)
        assertEquals("test-key", json.password)
        assertTrue(json.singBoxExtra!!.contains("\"MasterDnsEncryption\":\"aes-256-gcm\""))
        assertNull(
            MasterDnsFmt.parse("masterdns://v.example.com?resolvers=8.8.8.8&encryption=none")!!
                .singBoxExtra?.let { JsonParser.parseString(it).asJsonObject.get("MasterDnsMode") },
        )
    }

    @Test
    fun soarRoundTripAndDiscovery() {
        val key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
        roundTrip(
            "soar://t.example.com?pk=$key&resolvers=8.8.8.8,1.1.1.1&tcp=auto#soar demo",
            AppConfig.SOAR, SoarFmt::parse, SoarFmt::toUri,
        )
        roundTrip(
            "soar://$key@t.example.com?resolvers=8.8.8.8&tcp=only&smart_pool=0#demo",
            AppConfig.SOAR, SoarFmt::parse, SoarFmt::toUri,
        )
        val discovery = SoarFmt.parse("soar://t.example.com?pk=$key&resolvers=8.8.8.8&country=ir")!!
        assertTrue(discovery.singBoxExtra!!.contains("\"DnsResolvers\":\"8.8.8.8,auto\""))
        val whiteDns = SoarFmt.parse(
            "soar://eyJzY2hlbWEiOiAid2hpdGVkbnMucHJvZmlsZSIsICJuYW1lIjogInNvYXIgZGVtbyIsICJk" +
                "b21haW4iOiAidC5leGFtcGxlLmNvbSIsICJwdWJsaWNfa2V5IjogIkFBRUNBd1FGQmdjSUNRb0xEQTBPR" +
                "HhBUkVoTVVGUllYR0JrYUd4d2RIaDgiLCAicmVzb2x2ZXJzIjogWyI4LjguOC44Il0sICJzb2FyU2V0dG" +
                "luZ3MiOiB7InRjcCI6ICJvbmx5In19",
        )!!
        assertEquals("t.example.com", whiteDns.server)
        assertEquals("soar demo", whiteDns.remarks)
        assertTrue(whiteDns.singBoxExtra!!.contains("\"SoarTcp\":\"only\""))
    }

    @Test
    fun dnstSpecForms() {
        val key = "0123456789abcdef".repeat(4)
        val dnstt = DnstFmt.parse(
            "dnst://t.example.com/dnstt/socks?pubkey=$key&user=socks-user" +
                "&password=socks-pass#dnst demo",
        )!!
        assertEquals(EConfigType.DNSTT, dnstt.configType)
        assertEquals("socks-user", dnstt.username)
        assertTrue(dnstt.singBoxExtra!!.contains("\"DnsSocksPassword\":\"socks-pass\""))
        // Export is the native form and re-imports the same profile.
        assertSameProfile(dnstt, DnsttFmt.parse(AppConfig.DNSTT + DnsttFmt.toUri(dnstt)))

        val master = DnstFmt.parse(
            "dnst://v.example.com/masterdns/custom?mkey=test-key&encryption=5" +
                "&user=socks-user&password=socks-pass#dnst demo",
        )!!
        assertEquals(EConfigType.MASTERDNS, master.configType)
        assertTrue(master.singBoxExtra!!.contains("\"MasterDnsMode\":\"tcp\""))
        assertTrue(master.singBoxExtra!!.contains("\"MasterDnsEncryption\":\"aes-256-gcm\""))

        assertNull(DnstFmt.parse("dnst://t.example.com/dnstt/ssh?pubkey=abcd&user=root"))
        assertNull(DnstFmt.parse("dnst://t.example.com/slipstream/socks?pubkey=abcd"))

        val json = DnstFmt.parse(
            "dnst://eyJ0YWciOiAiZG5zdCBkZW1vIiwgInRyYW5zcG9ydCI6IHsidHlwZSI6ICJkbnN0dCIsICJk" +
                "b21haW4iOiAidC5leGFtcGxlLmNvbSIsICJwdWJrZXkiOiAiMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3" +
                "ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZiIsICJyZXNvbHZlcnMiOiBbIjgu" +
                "OC44LjgiXX0sICJiYWNrZW5kIjogeyJ0eXBlIjogInNvY2tzIiwgInVzZXJuYW1lIjogInNvY2tzLXVz" +
                "ZXIiLCAicGFzc3dvcmQiOiAic29ja3MtcGFzcyJ9fQ==",
        )!!
        assertEquals(EConfigType.DNSTT, json.configType)
        assertEquals("dnst demo", json.remarks)
        assertEquals("socks-user", json.username)
    }

    @Test
    fun psiphonServerless() {
        val auto = roundTrip(
            "psiphon://auto#Psiphon",
            AppConfig.PSIPHON, PsiphonFmt::parse, PsiphonFmt::toUri,
        )
        assertEquals("", auto.server)
        assertEquals("0", auto.serverPort)
        assertNull(auto.singBoxExtra)
        val de = roundTrip(
            "psiphon://DE?protocol_mode=cdn&sponsor_id=sp&propagation_channel_id=pc#demo",
            AppConfig.PSIPHON, PsiphonFmt::parse, PsiphonFmt::toUri,
        )
        assertTrue(de.singBoxExtra!!.contains("\"PsiphonEgressRegion\":\"DE\""))
        val invalid = PsiphonFmt.parse("psiphon://DEU?protocol_mode=bogus#demo")!!
        assertNull(invalid.singBoxExtra)
        val emptyHost = PsiphonFmt.parse("psiphon://?region=fr#demo")!!
        assertTrue(emptyHost.singBoxExtra!!.contains("\"PsiphonEgressRegion\":\"FR\""))
    }

    @Test
    fun torServerlessBridges() {
        val bare = roundTrip(
            "tor://#Tor",
            AppConfig.TOR, TorFmt::parse, TorFmt::toUri,
        )
        assertEquals("", bare.server)
        assertEquals("0", bare.serverPort)
        val bridges = roundTrip(
            "tor://?bridges=obfs4%20192.0.2.1%3A443%20AAAA%20cert%3Dabc," +
                "192.0.2.2%3A9001%20BBBB&transport_plugin=obfs4%20exec%20%2Fusr%2Fbin%2Fobfs4proxy" +
                "&exit_nodes=%7Bus%7D#demo",
            AppConfig.TOR, TorFmt::parse, TorFmt::toUri,
        )
        assertTrue(
            bridges.singBoxExtra!!.contains("obfs4 192.0.2.1:443 AAAA cert=abc\\n192.0.2.2:9001 BBBB"),
        )
    }

    @Test
    fun warpServerlessAndNoise() {
        val auto = roundTrip(
            "warp://auto#WARP",
            AppConfig.WARP, WarpFmt::parse, WarpFmt::toUri,
        )
        assertEquals("", auto.server)
        assertEquals("0", auto.serverPort)
        roundTrip(
            "warp://test-license@162.159.192.1:2408?ifp=40-80&ifps=40-100&ifpd=4-8" +
                "&ifpm=m4&mode=wg&mtu=1280&scanner=1&vhttp=h3#demo",
            AppConfig.WARP, WarpFmt::parse, WarpFmt::toUri,
        )
        val auto4 = roundTrip(
            "warp://auto4?ifpm=quic#demo",
            AppConfig.WARP, WarpFmt::parse, WarpFmt::toUri,
        )
        assertEquals("auto4", auto4.server)
        val legacyNoise = WarpFmt.parse("warp://auto6?ifpm=m3#demo")!!
        assertTrue(legacyNoise.singBoxExtra!!.contains("\"WarpNoiseMode\":\"m4\""))
        val ipv6 = WarpFmt.parse("warp://[2606:4700:d0::a29f:c001]:2408#demo")!!
        assertEquals("2606:4700:d0::a29f:c001", ipv6.server)
        assertEquals("2408", ipv6.serverPort)
        val detour = WarpFmt.parse("warp://auto?ifp=40-80#outer&&detour=warp://auto#inner")!!
        assertEquals("outer", detour.remarks)
        val invalid = WarpFmt.parse("warp://auto?ifpm=bogus&ifp=abc&mode=bogus#demo")!!
        assertNull(invalid.singBoxExtra)
        val endpoint = WarpFmt.parse("warp://auto?endpoint=162.159.192.1:2408#demo")!!
        assertEquals("162.159.192.1", endpoint.server)
        assertEquals("2408", endpoint.serverPort)
    }

    @Test
    fun amneziaWgLinkAndConf() {
        roundTrip(
            "awg://private-key@awg.example.com:51820?publickey=public-key" +
                "&presharedkey=preshared-key&address=10.8.0.2/32&allowedips=0.0.0.0/0,::/0" +
                "&mtu=1280&dns=1.1.1.1&keepalive=25&jc=4&jmin=40&jmax=70&s1=15&s2=18" +
                "&h1=100-200&h2=300&h3=400&h4=500&i1=signature#demo",
            AppConfig.AMNEZIAWG, AmneziaWgFmt::parse, AmneziaWgFmt::toUri,
        )
        val snake = AmneziaWgFmt.parse(
            "awg://awg.example.com?private_key=pk&public_key=pub&local_address=10.8.0.2/32",
        )!!
        assertEquals("pk", snake.password)
        assertEquals("51820", snake.serverPort)
        assertTrue(snake.singBoxExtra!!.contains("\"WgPublicKey\":\"pub\""))

        fun key(value: Int) = Base64.getEncoder()
            .encodeToString(ByteArray(32) { value.toByte() })
        val conf = """
            [Interface]
            PrivateKey = ${key(1)}
            Address = 10.8.0.2/32
            DNS = 1.1.1.1
            MTU = 1280
            Jc = 4
            Jmin = 40
            Jmax = 70
            S1 = 15
            S2 = 18
            H1 = 100-200
            H2 = 300
            H3 = 400
            H4 = 500

            [Peer]
            PublicKey = ${key(2)}
            PresharedKey = ${key(3)}
            Endpoint = awg.example.com:51820
            AllowedIPs = 0.0.0.0/0, ::/0
            PersistentKeepalive = 25
        """.trimIndent()
        assertTrue(AmneziaWgFmt.hasAmneziaValues(conf))
        val fromLink = AmneziaWgFmt.parse("amneziawg://${base64Url(conf)}#awg%20demo")!!
        assertEquals("awg.example.com", fromLink.server)
        assertEquals("awg demo", fromLink.remarks)
        assertEquals(key(1), fromLink.password)
        assertTrue(fromLink.singBoxExtra!!.contains("\"AwgJc\":4"))
        assertTrue(fromLink.singBoxExtra!!.contains("\"AwgH1\":\"100-200\""))
        assertTrue(fromLink.singBoxExtra!!.contains("\"AwgKeepalive\":25"))
        // The exported awg:// link re-imports the same profile.
        assertSameProfile(
            fromLink,
            AmneziaWgFmt.parse(AppConfig.AMNEZIAWG + AmneziaWgFmt.toUri(fromLink)),
        )
        val fromText = AmneziaWgFmt.parseConfig(conf)!!
        assertEquals(1, fromText.size)
        assertEquals(EConfigType.AMNEZIAWG, fromText[0].configType)
    }

    @Test
    fun openVpnBase64ProfileAndAuthorityForm() {
        val profileText = """
            client
            dev tun
            proto udp
            remote vpn.example.com 1194
            remote backup.example.com 1195 tcp
            cipher AES-256-GCM
            data-ciphers AES-256-GCM:AES-128-GCM
            auth SHA256
            key-direction 1
            remote-cert-tls server
            tun-mtu 1400
            <auth-user-pass>
            ovpn-user
            ovpn-pass
            </auth-user-pass>
            <ca>
            -----BEGIN CERTIFICATE-----
            MIIBtestCA==
            -----END CERTIFICATE-----
            </ca>
            <tls-auth>
            -----BEGIN OpenVPN Static key V1-----
            0123456789abcdef
            -----END OpenVPN Static key V1-----
            </tls-auth>
        """.trimIndent()
        val profile = roundTrip(
            "ovpn://${base64Url(profileText)}#openvpn%20demo",
            AppConfig.OPENVPN, OpenVpnFmt::parse, OpenVpnFmt::toUri,
        )
        assertEquals("vpn.example.com", profile.server)
        assertEquals("ovpn-user", profile.username)
        assertTrue(profile.singBoxExtra!!.contains("backup.example.com:1195:tcp"))
        assertTrue(profile.singBoxExtra!!.contains("\"OvpnKeyDirection\":\"client\""))
        assertTrue(profile.singBoxExtra!!.contains("MIIBtestCA=="))

        val ca = base64Url("-----BEGIN CERTIFICATE-----\nMIIBtestCA==\n-----END CERTIFICATE-----")
        val tlsAuth = base64Url("-----BEGIN OpenVPN Static key V1-----\n0123\n-----END OpenVPN Static key V1-----")
        val authority = OpenVpnFmt.parse(
            "ovpn://user:pass@vpn.example.com:1194?proto=tcp&ca=$ca&tls_auth=$tlsAuth" +
                "&key_direction=client&cipher=AES-256-GCM&servers=backup.example.com:1195:udp" +
                "&sni=vpn.example.com#demo",
        )!!
        assertEquals("user", authority.username)
        assertTrue(authority.singBoxExtra!!.contains("\"OvpnNetwork\":\"tcp\""))
        // Export is the base64 .ovpn form and re-imports the same profile.
        assertSameProfile(
            authority,
            OpenVpnFmt.parse(AppConfig.OPENVPN + OpenVpnFmt.toUri(authority)),
        )
        val pasted = OpenVpnFmt.parseProfile(profileText)!!
        assertEquals("vpn.example.com", pasted.remarks)
    }

    @Test
    fun vpnEndpointRoundTrips() {
        val ca = base64Url("-----BEGIN CERTIFICATE-----\nMIIBtestCA==\n-----END CERTIFICATE-----")
        roundTrip(
            "openconnect://user:pass@oc.example.com:8443/ssl-vpn?flavor=anyconnect" +
                "&group=staff&sni=oc.example.com&insecure=1&pin=pin-sha256:abc&no_udp=1" +
                "&secret=camouflage&bmtu=1300&cookie=session&ca=$ca&totp=totp-secret#oc demo",
            AppConfig.OPENCONNECT, OpenConnectFmt::parse, OpenConnectFmt::toUri,
        )
        val ocserv = OpenConnectFmt.parse("openconnect://user:pass@oc.example.com?flavor=ocserv")!!
        assertEquals("443", ocserv.serverPort)
        assertTrue(ocserv.singBoxExtra!!.contains("\"OcFlavor\":\"anyconnect\""))

        roundTrip(
            "ikev2://user:pass@ike.example.com:500?psk=secret&local_id=client.example.com" +
                "&remote_id=ike.example.com&transport=udp&ca=$ca#ike demo",
            AppConfig.IKEV2, Ikev2Fmt::parse, Ikev2Fmt::toUri,
        )
        val ikeDefault = Ikev2Fmt.parse("ikev2://user:pass@ike.example.com?transport=bogus")!!
        assertEquals("500", ikeDefault.serverPort)
        assertNull(ikeDefault.singBoxExtra)

        roundTrip(
            "sstp://user:pass@sstp.example.com:443/vpn?sni=sstp.example.com&insecure=1" +
                "&auth=mschapv2,mschap&mppe=1&host=sstp.example.com&identity=node&ca=$ca#sstp demo",
            AppConfig.SSTP, SstpFmt::parse, SstpFmt::toUri,
        )

        val tailscale = roundTrip(
            "tailscale://tskey-auth-test@?control_url=https%3A%2F%2Fheadscale.example.com" +
                "&hostname=node-1&exit_node=exit-1&exit_node_allow_lan=1&accept_routes=1" +
                "&ephemeral=1&advertise_routes=10.0.0.0/8&advertise_tags=tag:exit" +
                "&advertise_exit_node=1#ts demo",
            AppConfig.TAILSCALE, TailscaleFmt::parse, TailscaleFmt::toUri,
        )
        assertEquals("", tailscale.server)
        assertEquals("0", tailscale.serverPort)
        val hostnameHost = TailscaleFmt.parse("tailscale://tskey-auth-test@node-1#demo")!!
        assertTrue(hostnameHost.singBoxExtra!!.contains("\"TsHostname\":\"node-1\""))
    }

    @Test
    fun bondRoundTrip() {
        val legA = "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls#leg-a"
        val legB = "trojan://pass@example.org:443#leg-b"
        val legs = listOf(legA, legB).joinToString(";") {
            com.v2ray.ang.util.Utils.encodeURIComponent(it)
        }
        val profile = roundTrip(
            "bond://?legs=$legs&download=30,70&upload=60,40&count=1,1#bond demo",
            AppConfig.BOND, BondFmt::parse, BondFmt::toUri,
        )
        assertEquals("", profile.server)
        assertTrue(profile.singBoxExtra!!.contains("leg-a"))
        assertNull(BondFmt.parse("bond://?download=30,70#empty"))
        val named = BondFmt.parse("bond://?legs=Profile%20A;Profile%20B#demo")!!
        assertTrue(named.singBoxExtra!!.contains("Profile A\\nProfile B"))
    }

    @Test
    fun callRoundTripAndValidation() {
        val profile = roundTrip(
            "call://wbstream?join_link=https%3A%2F%2Fexample.com%2Fcall%2Fabc&mode=dc" +
                "&cookies=name%3Dvalue&read_buffer=1024&max_buffered_amount=2048" +
                "&memory_limit=1048576&credentials_path=box.json#call demo",
            AppConfig.CALL, CallFmt::parse, CallFmt::toUri,
        )
        assertEquals("", profile.server)
        assertTrue(profile.singBoxExtra!!.contains("\"CallPlatform\":\"wbstream\""))
        assertNull(CallFmt.parse("call://unknown?join_link=https%3A%2F%2Fexample.com%2Fcall#x"))
        assertNull(CallFmt.parse("call://vk#no-join-link"))
    }

    @Test
    fun tuicRoundTrip() {
        val profile = roundTrip(
            "tuic://01234567-89ab-cdef-0123-456789abcdef:pass@tuic.example:443" +
                "?sni=sni.example&alpn=h3&allow_insecure=1&congestion_control=bbr#demo",
            AppConfig.TUIC, TuicFmt::parse, TuicFmt::toUri,
        )
        assertEquals(true, profile.insecure)
        assertTrue(profile.singBoxExtra!!.contains("\"CongestionControl\":\"bbr\""))
    }

    @Test
    fun anytlsRoundTripAndDefaultPort() {
        roundTrip(
            "anytls://letmein@example.com:8443/?security=tls&type=tcp&headerType=none" +
                "&sni=real.example.com&alpn=h2&insecure=1#demo",
            AppConfig.ANYTLS, AnytlsFmt::parse, AnytlsFmt::toUri,
        )
        assertEquals("443", AnytlsFmt.parse("anytls://letmein@example.com")!!.serverPort)
        assertEquals("443", AnytlsFmt.parse("anytls://letmein@example.com:/")!!.serverPort)
        assertEquals("0", AnytlsFmt.parse("anytls://letmein@example.com:0/")!!.serverPort)
        val ipv6 = AnytlsFmt.parse(
            "anytls://0fdf77d7-d4ba-455e-9ed9-a98dd6d5489a@[2409:8a71:6a00:1953::615]:8964/?insecure=1",
        )!!
        assertEquals("2409:8a71:6a00:1953::615", ipv6.server)
        assertEquals("8964", ipv6.serverPort)
    }

    @Test
    fun naiveRoundTripSchemes() {
        val https = NaiveFmt.parse(
            "naive+https://what:happened@test.example?security=tls&type=tcp&headerType=none" +
                "&sni=sni.example&insecure-concurrency=4#Naive!",
        )!!
        assertEquals("443", https.serverPort)
        assertEquals(AppConfig.NAIVE_HTTPS, NaiveFmt.scheme(https))
        assertSameProfile(
            https,
            NaiveFmt.parse(NaiveFmt.scheme(https) + NaiveFmt.toUri(https)),
        )
        val quic = NaiveFmt.parse(
            "naive+quic://manhole:114514@quic.example?security=none&type=tcp&headerType=none",
        )!!
        assertEquals(AppConfig.NAIVE_QUIC, NaiveFmt.scheme(quic))
        assertTrue(quic.singBoxExtra!!.contains("\"NaiveQuic\":true"))
        assertSameProfile(quic, NaiveFmt.parse(NaiveFmt.scheme(quic) + NaiveFmt.toUri(quic)))
        val plain = NaiveFmt.parse("naive://secret@test.example:8443")!!
        assertEquals("", plain.username)
        assertEquals("secret", plain.password)
        assertEquals("0", NaiveFmt.parse("naive+https://what:happened@test.example:0")!!.serverPort)
        val encoded = NaiveFmt.parse("naive+https://wh%40t:hap%3Apened@test.example:443")!!
        assertEquals("wh@t", encoded.username)
        assertEquals("hap:pened", encoded.password)
    }

    @Test
    fun v2rayNInnerShareMapping() {
        fun inner(json: String) = "v2rayn://profile/" + base64Url(json)
        val snell = V2rayNFmt.parse(
            listOf(
                inner(
                    """{"ConfigType":15,"Remarks":"snell demo","Address":"snell.example",""" +
                        """"Port":8443,"Password":"psk","ProtoExtraObj":{"SnellVersion":6,""" +
                        """"SnellMode":"unshaped"}}""",
                ),
            ),
            "sub",
        )
        assertEquals(1, snell.size)
        assertEquals(EConfigType.SNELL, snell[0].configType)
        assertTrue(snell[0].singBoxExtra!!.contains("\"SnellVersion\":6"))

        val anytls = V2rayNFmt.parse(
            listOf(inner("""{"ConfigType":11,"Remarks":"a","Address":"a.example","Port":443,"Password":"pw"}""")),
            "sub",
        )
        assertEquals(EConfigType.ANYTLS, anytls[0].configType)

        val masque = V2rayNFmt.parse(
            listOf(inner("""{"ConfigType":14,"Remarks":"m","Address":"m.example","Port":443}""")),
            "sub",
        )
        assertEquals(EConfigType.MASQUE, masque[0].configType)

        val tuic = V2rayNFmt.parse(
            listOf(
                inner(
                    """{"ConfigType":8,"Remarks":"t","Address":"t.example","Port":443,""" +
                        """"Username":"uuid","Password":"pw",""" +
                        """"ProtoExtraObj":{"CongestionControl":"bbr"}}""",
                ),
            ),
            "sub",
        )
        assertEquals(EConfigType.TUIC, tuic[0].configType)
        assertTrue(tuic[0].singBoxExtra!!.contains("CongestionControl"))
    }
}
