package com.v2ray.ang.core

import com.google.gson.JsonArray
import com.google.gson.JsonObject
import com.v2ray.ang.AppConfig
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.fmt.BondFmt
import com.v2ray.ang.fmt.CallFmt
import com.v2ray.ang.fmt.Ikev2Fmt
import com.v2ray.ang.fmt.OpenConnectFmt
import com.v2ray.ang.fmt.OpenVpnFmt
import com.v2ray.ang.fmt.PsiphonFmt
import com.v2ray.ang.fmt.SingBoxFmt
import com.v2ray.ang.fmt.SstpFmt
import com.v2ray.ang.fmt.TorFmt
import com.v2ray.ang.fmt.WarpFmt
import java.security.MessageDigest
import java.util.Base64

/**
 * Result of building one sing-box profile.
 *
 * Most types produce a single [outbound] tagged `proxy`. Endpoint-based
 * types (WARP, AmneziaWG, OpenVPN, OpenConnect, IKEv2, SSTP, Tailscale)
 * instead produce an [endpoint] tagged `proxy` and no outbound; detour
 * companion outbounds (the ShadowTLS handshake outbound, a DNSTT or
 * MasterDNS-tcp tunnel) ride along in [extraOutbounds].
 */
data class SingBoxOutboundResult(
    val outbound: JsonObject? = null,
    val endpoint: JsonObject? = null,
    val extraOutbounds: List<JsonObject> = emptyList(),
)

/**
 * Builds sing-box outbounds/endpoints from [ProfileItem]s, mirroring the
 * desktop fork's SingboxOutboundService JSON field for field.
 *
 * Common fields reuse the flat profile fields (server, serverPort,
 * password, username, sni, alpn, security, insecure, fingerPrint);
 * protocol-specific options come from the JSON object in
 * [ProfileItem.singBoxExtra], whose keys are the desktop ProtocolExtra
 * field names. Snake-case aliases of those keys are accepted as well.
 *
 * Returns null for a profile type the sing-box core does not serve here
 * or whose required fields are missing or invalid; callers turn that
 * into a clear start failure naming the type only, never profile
 * secrets, instead of handing the core a broken configuration.
 */
object SingBoxOutboundBuilder {

    /**
     * Caller-supplied generation context.
     *
     * [dataDirectoryBase] is the parent of the per-profile state
     * directories serverless types need (Psiphon, Tor, Tailscale);
     * on Android it is `filesDir/singbox` and each directory is
     * `<base>/<type>-<profileKey>`. [profileKey] is the profile GUID
     * when the caller knows it; otherwise a stable hash of the profile
     * stands in. [fragmentEnabled] is the global TLS fragment setting.
     * [resolveRemarkLeg] resolves a Bond leg written as profile
     * remarks and [parseShareLink] parses a Bond leg written as a
     * share link; both are supplied by the config manager so this
     * builder stays free of storage and parser registries.
     */
    data class Options(
        val dataDirectoryBase: String? = null,
        val profileKey: String? = null,
        val fragmentEnabled: Boolean = false,
        val resolveRemarkLeg: ((String) -> ProfileItem?)? = null,
        val parseShareLink: ((String) -> ProfileItem?)? = null,
    )

    private const val MAX_BOND_DEPTH = 8

    /** Types whose outbound never carries a TLS object. */
    private val NO_TLS_TYPES = setOf(
        EConfigType.SHADOWSOCKS, EConfigType.SOCKS, EConfigType.SNELL,
        EConfigType.MIERU, EConfigType.SUDOKU, EConfigType.SSH,
        EConfigType.SHADOWQUIC, EConfigType.GOOSERELAY,
        EConfigType.SHADOWTLS, EConfigType.DNSTT, EConfigType.MASTERDNS,
        EConfigType.SOAR, EConfigType.PSIPHON, EConfigType.TOR,
        EConfigType.BOND, EConfigType.CALL,
    )

    /** Types whose TLS ClientHello is never fragmented. */
    private val NO_FRAGMENT_TYPES = setOf(
        EConfigType.NAIVE, EConfigType.TRUSTTUNNEL, EConfigType.JUICITY,
        EConfigType.SHADOWTLS,
    )

    private val SS_METHODS = setOf(
        "aes-256-gcm", "aes-192-gcm", "aes-128-gcm",
        "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305", "none",
        "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
        "2022-blake3-chacha20-poly1305", "aes-128-ctr", "aes-192-ctr",
        "aes-256-ctr", "aes-128-cfb", "aes-192-cfb", "aes-256-cfb",
        "rc4-md5", "chacha20-ietf", "xchacha20",
    )

    private const val SHADOWTLS_DEFAULT_INNER_METHOD = "2022-blake3-aes-128-gcm"

    fun build(
        profile: ProfileItem,
        options: Options = Options(),
    ): SingBoxOutboundResult? =
        buildInternal(profile, options, AppConfig.TAG_PROXY, depth = 0, seen = emptySet())

    private fun buildInternal(
        profile: ProfileItem,
        options: Options,
        tag: String,
        depth: Int,
        seen: Set<String>,
    ): SingBoxOutboundResult? {
        val extra = SingBoxFmt.extraObject(profile)
        return when (profile.configType) {
            // Endpoint types.
            EConfigType.WARP -> buildWarp(profile, extra, options, tag)
                ?.let { SingBoxOutboundResult(endpoint = it) }
            EConfigType.AMNEZIAWG -> buildAmneziaWg(profile, extra, tag)
                ?.let { SingBoxOutboundResult(endpoint = it) }
            EConfigType.OPENVPN -> buildOpenVpn(profile, extra, tag)
                ?.let { SingBoxOutboundResult(endpoint = it) }
            EConfigType.OPENCONNECT -> buildOpenConnect(profile, extra, tag)
                ?.let { SingBoxOutboundResult(endpoint = it) }
            EConfigType.IKEV2 -> buildIkeV2(profile, extra, tag)
                ?.let { SingBoxOutboundResult(endpoint = it) }
            EConfigType.SSTP -> buildSstp(profile, extra, options, tag)
                ?.let { SingBoxOutboundResult(endpoint = it) }
            EConfigType.TAILSCALE -> buildTailscale(profile, extra, options, tag)
                .let { SingBoxOutboundResult(endpoint = it) }

            // Companion-detour types.
            EConfigType.SHADOWTLS -> buildShadowTls(profile, extra, options, tag)
            EConfigType.DNSTT -> buildDnsTunnelSocks(profile, extra, tag)
            EConfigType.MASTERDNS ->
                if (str(extra, "MasterDnsMode") == "tcp") {
                    buildDnsTunnelSocks(profile, extra, tag)
                } else {
                    buildDnsTunnel(profile, extra, tag)
                        ?.let { SingBoxOutboundResult(outbound = it) }
                }

            EConfigType.BOND -> buildBond(profile, extra, options, tag, depth, seen)
                ?.let { SingBoxOutboundResult(outbound = it) }

            // Plain single outbounds, sing-box-only and classic types
            // (the classic ones are Bond legs and speedtest profiles).
            EConfigType.SNELL, EConfigType.MIERU, EConfigType.SUDOKU,
            EConfigType.TRUSTTUNNEL, EConfigType.SSH, EConfigType.SHADOWQUIC,
            EConfigType.JUICITY, EConfigType.GOOSERELAY, EConfigType.SOAR,
            EConfigType.PSIPHON, EConfigType.TOR, EConfigType.CALL,
            EConfigType.TUIC, EConfigType.ANYTLS, EConfigType.NAIVE,
            EConfigType.VMESS, EConfigType.VLESS, EConfigType.TROJAN,
            EConfigType.SHADOWSOCKS, EConfigType.SOCKS, EConfigType.HTTP,
            EConfigType.HYSTERIA2 ->
                buildOutbound(profile, extra, options, tag)
                    ?.let { SingBoxOutboundResult(outbound = it) }

            else -> null
        }
    }

    // ---- single outbounds ----

    private fun buildOutbound(
        profile: ProfileItem,
        extra: JsonObject,
        options: Options,
        tag: String,
    ): JsonObject? {
        val outbound = JsonObject()
        outbound.addProperty("type", protocolType(profile.configType))
        outbound.addProperty("tag", tag)

        when (profile.configType) {
            EConfigType.GOOSERELAY -> if (!fillGooseRelay(profile, extra, outbound)) return null
            EConfigType.PSIPHON -> fillPsiphon(profile, extra, options, outbound)
            EConfigType.TOR -> fillTor(profile, extra, options, outbound)
            EConfigType.CALL -> if (!fillCall(extra, outbound)) return null
            EConfigType.SOAR -> if (!fillDnsTunnel(profile, extra, outbound)) return null
            else -> {
                // Addressed types: server always, server_port unless a
                // Mieru port range replaces it.
                val server = profile.server?.trim().takeUnless { it.isNullOrEmpty() }
                    ?: return null
                outbound.addProperty("server", server)
                val mieruRange = if (profile.configType == EConfigType.MIERU) {
                    str(extra, "MieruPortRange", "port_range")?.trim()
                        .takeUnless { it.isNullOrEmpty() }
                } else {
                    null
                }
                val port = portOf(profile)
                if (mieruRange == null) {
                    if (port == null) return null
                    outbound.addProperty("server_port", port)
                }
                val filled = when (profile.configType) {
                    EConfigType.SNELL -> fillSnell(profile, extra, outbound)
                    EConfigType.MIERU -> fillMieru(profile, extra, outbound, mieruRange, port)
                    EConfigType.SUDOKU -> fillSudoku(profile, extra, outbound)
                    EConfigType.TRUSTTUNNEL -> fillTrustTunnel(profile, extra, outbound)
                    EConfigType.SSH -> fillSsh(profile, extra, outbound)
                    EConfigType.SHADOWQUIC -> fillShadowQuic(profile, extra, outbound)
                    EConfigType.JUICITY -> fillJuicity(profile, extra, outbound)
                    EConfigType.TUIC -> fillTuic(profile, extra, outbound)
                    EConfigType.ANYTLS -> fillAnyTls(profile, outbound)
                    EConfigType.NAIVE -> fillNaive(profile, extra, outbound)
                    EConfigType.VMESS -> fillVmess(profile, extra, outbound)
                    EConfigType.VLESS -> fillVless(profile, outbound)
                    EConfigType.TROJAN -> fillPassword(profile, outbound)
                    EConfigType.SHADOWSOCKS -> fillShadowsocks(profile, extra, outbound)
                    EConfigType.SOCKS -> fillSocks(profile, outbound)
                    EConfigType.HTTP -> fillHttp(profile, outbound)
                    EConfigType.HYSTERIA2 -> fillHysteria2(profile, extra, outbound)
                    else -> false
                }
                if (!filled) return null
            }
        }

        tlsObject(profile, extra, options)?.let { outbound.add("tls", it) }
        return outbound
    }

    private fun fillSnell(profile: ProfileItem, extra: JsonObject, outbound: JsonObject): Boolean {
        val psk = profile.password?.takeUnless { it.isEmpty() } ?: return false
        val version = int(extra, "SnellVersion", "version") ?: 4
        outbound.addProperty("version", version)
        outbound.addProperty("psk", psk)
        str(extra, "SnellUserKey", "userkey", "user_key")
            ?.let { outbound.addProperty("userkey", it) }
        bool(extra, "SnellReuse", "reuse")
            ?.let { outbound.addProperty("reuse", it) }
        when (version) {
            4 -> {
                val obfsMode = str(extra, "SnellObfsMode", "obfs_mode", "obfs")
                if (obfsMode != null && !obfsMode.equals("none", ignoreCase = true)) {
                    outbound.addProperty("obfs_mode", obfsMode)
                    val obfsHost = str(extra, "SnellObfsHost", "obfs_host", "obfs-host")
                        ?: profile.sni?.trim().takeUnless { it.isNullOrEmpty() }
                    obfsHost?.let { outbound.addProperty("obfs_host", it) }
                }
            }
            6 -> str(extra, "SnellMode", "mode")
                ?.let { outbound.addProperty("mode", it) }
        }
        return true
    }

    private fun fillMieru(
        profile: ProfileItem,
        extra: JsonObject,
        outbound: JsonObject,
        portRange: String?,
        port: Int?,
    ): Boolean {
        val username = profile.username?.takeUnless { it.isEmpty() } ?: return false
        val password = profile.password?.takeUnless { it.isEmpty() } ?: return false
        outbound.addProperty("username", username)
        outbound.addProperty("password", password)
        val protocol = str(extra, "MieruProtocol", "protocol")
        if (protocol != null) {
            outbound.add("network", JsonArray().apply {
                add(protocol.lowercase())
            })
        }
        // The core requires exactly one port binding: with a port range
        // it must be the only port definition (no server_port, handled
        // by the caller), otherwise the binding port equals server_port.
        val binding = JsonObject()
        binding.addProperty("protocol", protocol ?: "TCP")
        if (portRange != null) {
            binding.addProperty("portRange", portRange)
        } else {
            binding.addProperty("port", port ?: return false)
        }
        outbound.add("portBindings", JsonArray().apply { add(binding) })
        str(extra, "MieruMultiplexing", "multiplexing")
            ?.let { outbound.addProperty("multiplexing", it) }
        str(extra, "MieruHandshakeMode", "handshake_mode")
            ?.let { outbound.addProperty("handshake_mode", it) }
        return true
    }

    private fun fillSudoku(profile: ProfileItem, extra: JsonObject, outbound: JsonObject): Boolean {
        val key = profile.password?.takeUnless { it.isEmpty() } ?: return false
        outbound.addProperty("key", key)
        str(extra, "SudokuAeadMethod", "aead_method")
            ?.let { outbound.addProperty("aead_method", it) }
        str(extra, "SudokuTableType", "table_type")
            ?.let { outbound.addProperty("table_type", it) }
        int(extra, "SudokuPaddingMin", "padding_min")
            ?.let { outbound.addProperty("padding_min", it) }
        int(extra, "SudokuPaddingMax", "padding_max")
            ?.let { outbound.addProperty("padding_max", it) }
        return true
    }

    private fun fillTrustTunnel(
        profile: ProfileItem,
        extra: JsonObject,
        outbound: JsonObject,
    ): Boolean {
        val username = profile.username?.takeUnless { it.isEmpty() } ?: return false
        val password = profile.password?.takeUnless { it.isEmpty() } ?: return false
        outbound.addProperty("username", username)
        outbound.addProperty("password", password)
        bool(extra, "TrustTunnelQuic", "quic")
            ?.let { outbound.addProperty("quic", it) }
        str(extra, "CongestionControl", "congestion_control")
            ?.let { outbound.addProperty("quic_congestion_control", it) }
        return true
    }

    private fun fillSsh(profile: ProfileItem, extra: JsonObject, outbound: JsonObject): Boolean {
        val user = profile.username?.takeUnless { it.isEmpty() } ?: return false
        val privateKey = str(extra, "SshPrivateKey", "private_key")
        val password = profile.password?.takeUnless { it.isEmpty() }
        if (password == null && privateKey == null) return false
        outbound.addProperty("user", user)
        password?.let { outbound.addProperty("password", it) }
        if (privateKey != null) {
            val lines = privateKey.replace("\r\n", "\n").split('\n')
                .map { it.trimEnd('\r') }
                .dropWhile { it.isEmpty() }
                .dropLastWhile { it.isEmpty() }
            outbound.add("private_key", stringArray(lines))
        }
        str(extra, "SshHostKey", "host_key")?.trim()?.takeUnless { it.isEmpty() }
            ?.let { outbound.add("host_key", stringArray(listOf(it))) }
        return true
    }

    private fun fillShadowQuic(
        profile: ProfileItem,
        extra: JsonObject,
        outbound: JsonObject,
    ): Boolean {
        val username = profile.username?.takeUnless { it.isEmpty() } ?: return false
        val password = profile.password?.takeUnless { it.isEmpty() } ?: return false
        outbound.addProperty("username", username)
        outbound.addProperty("password", password)
        // No TLS object: the server name and ALPN ride on the outbound.
        profile.sni?.trim()?.takeUnless { it.isEmpty() }
            ?.let { outbound.addProperty("server_name", it) }
        alpnList(profile)?.let { outbound.add("alpn", stringArray(it)) }
        str(extra, "CongestionControl", "congestion_control")
            ?.let { outbound.addProperty("congestion_control", it) }
        return true
    }

    private fun fillJuicity(profile: ProfileItem, extra: JsonObject, outbound: JsonObject): Boolean {
        val uuid = profile.username?.takeUnless { it.isEmpty() } ?: return false
        val password = profile.password?.takeUnless { it.isEmpty() } ?: return false
        outbound.addProperty("uuid", uuid)
        outbound.addProperty("password", password)
        str(extra, "CongestionControl", "congestion_control")
            ?.let { outbound.addProperty("congestion_control", it) }
        str(extra, "JuicityPinnedCertSha", "pinned_certchain_sha256")
            ?.let { outbound.addProperty("pinned_certchain_sha256", it) }
        return true
    }

    private fun fillGooseRelay(
        profile: ProfileItem,
        extra: JsonObject,
        outbound: JsonObject,
    ): Boolean {
        // No server/server_port: the optional Google front address is
        // the google_host host:port dial address.
        val tunnelKey = profile.password?.takeUnless { it.isEmpty() } ?: return false
        gooseList(str(extra, "GooseScriptKeys", "script_keys"))
            .takeUnless { it.isEmpty() }
            ?.let { outbound.add("script_keys", stringArray(it)) }
        outbound.addProperty("tunnel_key", tunnelKey)
        val address = profile.server?.trim().takeUnless { it.isNullOrEmpty() }
        if (address != null) {
            val host = if (isIpv6(address) && !address.startsWith("[")) {
                "[$address]"
            } else {
                address
            }
            outbound.addProperty("google_host", "$host:${portOf(profile) ?: 443}")
        }
        gooseList(str(extra, "GooseSni", "sni"))
            .takeUnless { it.isEmpty() }
            ?.let { outbound.add("sni", stringArray(it)) }
        // The startup probe is a full Apps Script round trip and can
        // exceed the core default budget on a slow or filtered network;
        // a probe that times out marks the outbound failed for the
        // whole session instead of merely starting late.
        outbound.addProperty("handshake_timeout", "30s")
        return true
    }

    private fun fillPsiphon(
        profile: ProfileItem,
        extra: JsonObject,
        options: Options,
        outbound: JsonObject,
    ) {
        // Serverless: the core reaches the Psiphon network itself.
        PsiphonFmt.normalizeRegion(str(extra, "PsiphonEgressRegion", "egress_region"))
            ?.let { outbound.addProperty("egress_region", it) }
        val protocolMode = PsiphonFmt.normalizeProtocolMode(
            str(extra, "PsiphonProtocolMode", "protocol_mode")
        )
        if (protocolMode != null && protocolMode != "auto") {
            outbound.addProperty("protocol_mode", protocolMode)
        }
        str(extra, "PsiphonSponsorId", "sponsor_id")
            ?.let { outbound.addProperty("sponsor_id", it) }
        str(extra, "PsiphonPropagationChannelId", "propagation_channel_id")
            ?.let { outbound.addProperty("propagation_channel_id", it) }
        str(extra, "PsiphonConfig", "config")
            ?.let { outbound.addProperty("config", it) }
        outbound.addProperty(
            "data_directory",
            dataDirectory(profile, options, "psiphon"),
        )
    }

    private fun fillTor(
        profile: ProfileItem,
        extra: JsonObject,
        options: Options,
        outbound: JsonObject,
    ) {
        // Serverless: the embedded Tor client connects itself. Bridges
        // ride in extra_args because the torrc map holds one value per key.
        outbound.addProperty("data_directory", dataDirectory(profile, options, "tor"))
        str(extra, "TorExecutablePath", "executable_path")
            ?.let { outbound.addProperty("executable_path", it) }
        val bridges = TorFmt.normalizeBridges(str(extra, "TorBridges", "bridges"))
        if (!bridges.isNullOrEmpty()) {
            val args = mutableListOf("--UseBridges", "1")
            for (bridge in bridges.split('\n')) {
                args.add("--Bridge")
                args.add(bridge)
            }
            outbound.add("extra_args", stringArray(args))
        }
        val torrc = JsonObject()
        str(extra, "TorTransportPlugin", "transport_plugin")?.trim()
            ?.takeUnless { it.isEmpty() }
            ?.let { torrc.addProperty("ClientTransportPlugin", it) }
        str(extra, "TorExitNodes", "exit_nodes")?.trim()
            ?.takeUnless { it.isEmpty() }
            ?.let { torrc.addProperty("ExitNodes", it) }
        if (torrc.size() > 0) {
            outbound.add("torrc", torrc)
        }
    }

    private fun fillCall(extra: JsonObject, outbound: JsonObject): Boolean {
        // Serverless: the platform and join link address the call.
        val platform = CallFmt.normalizePlatform(str(extra, "CallPlatform", "platform"))
            ?: return false
        val joinLink = str(extra, "CallJoinLink", "join_link")?.trim()
            .takeUnless { it.isNullOrEmpty() } ?: return false
        outbound.addProperty("platform", platform)
        outbound.addProperty("join_link", joinLink)
        CallFmt.normalizeMode(str(extra, "CallMode", "mode"))
            ?.let { outbound.addProperty("mode", it) }
        val cookies = parseCookies(str(extra, "CallCookies", "cookies"))
        if (cookies.isNotEmpty()) {
            outbound.add("cookies", JsonArray().apply {
                for ((name, value) in cookies) {
                    add(JsonObject().apply {
                        addProperty("name", name)
                        addProperty("value", value)
                    })
                }
            })
        }
        int(extra, "CallReadBuffer", "read_buffer")
            ?.let { outbound.addProperty("read_buffer", it) }
        int(extra, "CallMaxBufferedAmount", "max_buffered_amount")
            ?.let { outbound.addProperty("max_buffered_amount", it) }
        long(extra, "CallMemoryLimit", "memory_limit")
            ?.let { outbound.addProperty("memory_limit", it) }
        str(extra, "CallCredentialsPath", "credentials_path")?.trim()
            ?.takeUnless { it.isEmpty() }
            ?.let { outbound.addProperty("credentials_path", it) }
        return true
    }

    /**
     * Cookies as stored in a profile: the browser-exported JSON list
     * ([{"name":…,"value":…}]) or a "name=value; name=value" header.
     * Entries without a name are dropped.
     */
    private fun parseCookies(value: String?): List<Pair<String, String>> {
        if (value.isNullOrEmpty()) return emptyList()
        val text = value.trim()
        if (text.startsWith("[")) {
            try {
                val array = com.google.gson.JsonParser.parseString(text)
                if (array.isJsonArray) {
                    return array.asJsonArray.mapNotNull { entry ->
                        if (!entry.isJsonObject) return@mapNotNull null
                        val obj = entry.asJsonObject
                        val name = obj.get("name")
                            ?.takeIf { it.isJsonPrimitive }?.asString?.trim()
                            .takeUnless { it.isNullOrEmpty() }
                            ?: return@mapNotNull null
                        val cookieValue = obj.get("value")
                            ?.takeIf { it.isJsonPrimitive }?.asString ?: ""
                        name to cookieValue
                    }
                }
            } catch (e: Exception) {
                // Fall through to the header form.
            }
        }
        return text.split(';').mapNotNull { part ->
            val pair = part.split('=', limit = 2)
            val name = pair[0].trim()
            if (name.isEmpty()) {
                null
            } else {
                name to if (pair.size > 1) pair[1].trim() else ""
            }
        }
    }

    private fun fillTuic(profile: ProfileItem, extra: JsonObject, outbound: JsonObject): Boolean {
        val uuid = profile.username?.takeUnless { it.isEmpty() } ?: return false
        val password = profile.password?.takeUnless { it.isEmpty() } ?: return false
        outbound.addProperty("uuid", uuid)
        outbound.addProperty("password", password)
        str(extra, "CongestionControl", "congestion_control")
            ?.let { outbound.addProperty("congestion_control", it) }
        return true
    }

    private fun fillAnyTls(profile: ProfileItem, outbound: JsonObject): Boolean {
        val password = profile.password?.takeUnless { it.isEmpty() } ?: return false
        outbound.addProperty("password", password)
        return true
    }

    private fun fillNaive(profile: ProfileItem, extra: JsonObject, outbound: JsonObject): Boolean {
        val password = profile.password?.takeUnless { it.isEmpty() } ?: return false
        outbound.addProperty("username", profile.username ?: "")
        outbound.addProperty("password", password)
        if (bool(extra, "NaiveQuic", "quic") == true) {
            outbound.addProperty("quic", true)
            str(extra, "CongestionControl", "congestion_control")
                ?.let { outbound.addProperty("quic_congestion_control", it) }
        }
        int(extra, "InsecureConcurrency", "insecure_concurrency")
            ?.takeIf { it > 0 }
            ?.let { outbound.addProperty("insecure_concurrency", it) }
        if (bool(extra, "Uot", "udp_over_tcp") == true) {
            outbound.addProperty("udp_over_tcp", true)
        }
        return true
    }

    // ---- classic types (Bond legs / speedtest) ----

    private fun fillVmess(profile: ProfileItem, extra: JsonObject, outbound: JsonObject): Boolean {
        val uuid = profile.password?.takeUnless { it.isEmpty() } ?: return false
        outbound.addProperty("uuid", uuid)
        outbound.addProperty("alter_id", int(extra, "AlterId", "alter_id") ?: 0)
        val security = profile.method?.trim().takeUnless { it.isNullOrEmpty() }
            ?: str(extra, "VmessSecurity", "security")
        outbound.addProperty(
            "security",
            if (security in VMESS_SECURITIES) security else "auto",
        )
        transportObject(profile)?.let { outbound.add("transport", it) }
        return true
    }

    private fun fillVless(profile: ProfileItem, outbound: JsonObject): Boolean {
        val uuid = profile.password?.takeUnless { it.isEmpty() } ?: return false
        outbound.addProperty("uuid", uuid)
        outbound.addProperty("packet_encoding", "xudp")
        val flow = profile.flow?.trim().takeUnless { it.isNullOrEmpty() }
        if (flow != null) {
            outbound.addProperty(
                "flow",
                if (flow == "xtls-rprx-vision-udp443") "xtls-rprx-vision" else flow,
            )
        }
        transportObject(profile)?.let { outbound.add("transport", it) }
        return true
    }

    private fun fillPassword(profile: ProfileItem, outbound: JsonObject): Boolean {
        val password = profile.password?.takeUnless { it.isEmpty() } ?: return false
        outbound.addProperty("password", password)
        transportObject(profile)?.let { outbound.add("transport", it) }
        return true
    }

    private fun fillShadowsocks(
        profile: ProfileItem,
        extra: JsonObject,
        outbound: JsonObject,
    ): Boolean {
        val password = profile.password?.takeUnless { it.isEmpty() } ?: return false
        val method = profile.method?.trim().takeUnless { it.isNullOrEmpty() }
            ?: str(extra, "SsMethod", "method")
        outbound.addProperty("method", if (method in SS_METHODS) method else "none")
        outbound.addProperty("password", password)
        if (bool(extra, "Uot", "udp_over_tcp") == true) {
            outbound.addProperty("udp_over_tcp", true)
        }
        val network = profile.network?.trim()?.lowercase()
        if ((network == "tcp" || network == "raw" || network.isNullOrEmpty())
            && profile.headerType.equals("http", ignoreCase = true)
        ) {
            outbound.addProperty("plugin", "obfs-local")
            outbound.addProperty("plugin_opts", "obfs=http;obfs-host=${profile.host ?: ""};")
        } else {
            var pluginArgs = ""
            if (network == "ws") {
                pluginArgs += "mode=websocket;"
                pluginArgs += "host=${profile.host ?: ""};"
                val path = (profile.path ?: "")
                    .replace("\\", "\\\\").replace("=", "\\=").replace(",", "\\,")
                pluginArgs += "path=$path;"
            }
            if (profile.security == AppConfig.TLS) {
                pluginArgs += "tls;"
            }
            if (pluginArgs.isNotEmpty()) {
                outbound.addProperty("plugin", "v2ray-plugin")
                pluginArgs += "mux=0;"
                outbound.addProperty("plugin_opts", pluginArgs.dropLast(1))
            }
        }
        return true
    }

    private fun fillSocks(profile: ProfileItem, outbound: JsonObject): Boolean {
        outbound.addProperty("version", "5")
        fillUserPassword(profile, outbound)
        return true
    }

    private fun fillHttp(profile: ProfileItem, outbound: JsonObject): Boolean {
        fillUserPassword(profile, outbound)
        return true
    }

    private fun fillUserPassword(profile: ProfileItem, outbound: JsonObject) {
        if (!profile.username.isNullOrEmpty() && !profile.password.isNullOrEmpty()) {
            outbound.addProperty("username", profile.username)
            outbound.addProperty("password", profile.password)
        }
    }

    private fun fillHysteria2(
        profile: ProfileItem,
        extra: JsonObject,
        outbound: JsonObject,
    ): Boolean {
        val password = profile.password?.takeUnless { it.isEmpty() } ?: return false
        outbound.addProperty("password", password)
        val obfsPassword = profile.obfsPassword?.trim().takeUnless { it.isNullOrEmpty() }
            ?: str(extra, "SalamanderPass", "obfs_password")
        if (obfsPassword != null) {
            val isGecko = profile.obfs.equals("gecko", ignoreCase = true)
                || !str(extra, "GeckoMinPacketSize").isNullOrEmpty()
                || !str(extra, "GeckoMaxPacketSize").isNullOrEmpty()
            val obfs = JsonObject()
            obfs.addProperty("type", if (isGecko) "gecko" else "salamander")
            obfs.addProperty("password", obfsPassword)
            if (isGecko) {
                (profile.minPacketSize?.toIntOrNull()
                    ?: str(extra, "GeckoMinPacketSize")?.toIntOrNull())
                    ?.let { obfs.addProperty("min_packet_size", it) }
                (profile.maxPacketSize?.toIntOrNull()
                    ?: str(extra, "GeckoMaxPacketSize")?.toIntOrNull())
                    ?.let { obfs.addProperty("max_packet_size", it) }
            }
            outbound.add("obfs", obfs)
        }
        (profile.bandwidthUp?.toIntOrNull() ?: int(extra, "UpMbps", "up_mbps"))
            ?.takeIf { it > 0 }
            ?.let { outbound.addProperty("up_mbps", it) }
        (profile.bandwidthDown?.toIntOrNull() ?: int(extra, "DownMbps", "down_mbps"))
            ?.takeIf { it > 0 }
            ?.let { outbound.addProperty("down_mbps", it) }
        val ports = profile.portHopping?.trim().takeUnless { it.isNullOrEmpty() }
            ?: str(extra, "Ports", "ports")
        if (ports != null && (ports.contains(':') || ports.contains('-')
                || ports.contains(','))
        ) {
            outbound.remove("server_port")
            outbound.add("server_ports", stringArray(
                ports.split(',').map { it.trim() }.filter { it.isNotEmpty() }.map {
                    val port = it.replace('-', ':')
                    if (port.contains(':')) port else "$port:$port"
                }
            ))
            var hopInterval = "30s"
            val interval = profile.portHoppingInterval?.trim()
                ?: str(extra, "HopInterval", "hop_interval")
            val single = interval?.toIntOrNull()
            if (single != null) {
                if (single >= 5) hopInterval = "${single}s"
            } else if (interval?.contains('-') == true) {
                val parts = interval.split('-')
                val low = parts.getOrNull(0)?.trim()?.toIntOrNull()
                val high = parts.getOrNull(1)?.trim()?.toIntOrNull()
                if (parts.size == 2 && low != null && high != null
                    && low >= 5 && high >= low
                ) {
                    hopInterval = "${low}s"
                    outbound.addProperty("hop_interval_max", "${high}s")
                }
            }
            outbound.addProperty("hop_interval", hopInterval)
        }
        return true
    }

    private val VMESS_SECURITIES = setOf(
        "aes-128-gcm", "chacha20-poly1305", "auto", "none", "zero",
    )

    // ---- ShadowTLS ----

    private fun buildShadowTls(
        profile: ProfileItem,
        extra: JsonObject,
        options: Options,
        tag: String,
    ): SingBoxOutboundResult? {
        val server = profile.server?.trim().takeUnless { it.isNullOrEmpty() } ?: return null
        val port = portOf(profile) ?: return null
        val outerPassword = profile.password?.takeUnless { it.isEmpty() } ?: return null
        val innerPassword = str(extra, "ShadowTlsInnerPassword", "inner_password")
            ?: return null

        // The outbound under the profile tag is the inner Shadowsocks
        // outbound, detouring through the companion ShadowTLS outbound.
        // The companion tag carries a prefix so tag-prefix matching
        // never picks it up as a selectable proxy of its own.
        val companionTag = "shadowtls-$tag"
        val innerMethod = str(extra, "ShadowTlsInnerMethod", "inner_method")
            ?: SHADOWTLS_DEFAULT_INNER_METHOD
        val inner = JsonObject().apply {
            addProperty("type", "shadowsocks")
            addProperty("tag", tag)
            addProperty("server", server)
            addProperty("server_port", port)
            addProperty(
                "method",
                if (innerMethod in SS_METHODS) innerMethod
                else SHADOWTLS_DEFAULT_INNER_METHOD,
            )
            addProperty("password", innerPassword)
            addProperty("detour", companionTag)
        }
        val companion = JsonObject().apply {
            addProperty("type", "shadowtls")
            addProperty("tag", companionTag)
            addProperty("server", server)
            addProperty("server_port", port)
            addProperty("version", int(extra, "ShadowTlsVersion", "version") ?: 3)
            addProperty("password", outerPassword)
        }
        // The core requires a TLS object on the ShadowTLS outbound; the
        // profile TLS fields describe this handshake.
        val tls = tlsObject(profile, extra, options, force = true) ?: JsonObject().apply {
            addProperty("enabled", true)
            profile.sni?.trim()?.takeUnless { it.isEmpty() }
                ?.let { addProperty("server_name", it) }
            addProperty("insecure", profile.insecure == true)
        }
        companion.add("tls", tls)
        return SingBoxOutboundResult(outbound = inner, extraOutbounds = listOf(companion))
    }

    // ---- DNS tunnels ----

    /**
     * DNSTT, and MasterDNS in tcp mode: the outbound under the profile
     * tag is a SOCKS outbound detouring through the companion tunnel
     * outbound, because the tunnel server forwards every connection to
     * one fixed service and the SOCKS handshake names the destination.
     */
    private fun buildDnsTunnelSocks(
        profile: ProfileItem,
        extra: JsonObject,
        tag: String,
    ): SingBoxOutboundResult? {
        val tunnelTag = "${protocolType(profile.configType)}-$tag"
        val main = JsonObject().apply {
            addProperty("type", "socks")
            addProperty("tag", tag)
            addProperty("server", AppConfig.LOOPBACK)
            addProperty("server_port", 1080)
            addProperty("version", "5")
            val socksPassword = str(extra, "DnsSocksPassword", "socks_password")
            if (!profile.username.isNullOrEmpty() && !socksPassword.isNullOrEmpty()) {
                addProperty("username", profile.username)
                addProperty("password", socksPassword)
            }
            addProperty("detour", tunnelTag)
        }
        val tunnel = JsonObject().apply {
            addProperty("type", protocolType(profile.configType))
            addProperty("tag", tunnelTag)
        }
        if (!fillDnsTunnel(profile, extra, tunnel)) return null
        return SingBoxOutboundResult(outbound = main, extraOutbounds = listOf(tunnel))
    }

    private fun buildDnsTunnel(
        profile: ProfileItem,
        extra: JsonObject,
        tag: String,
    ): JsonObject? {
        val outbound = JsonObject().apply {
            addProperty("type", protocolType(profile.configType))
            addProperty("tag", tag)
        }
        return if (fillDnsTunnel(profile, extra, outbound)) outbound else null
    }

    /**
     * Fill a dnstt/masterdns/soar outbound. These have no server
     * fields: the tunnel domain and resolver list address the server.
     * Resolvers default to "auto" discovery; with the smart pool off,
     * masterdns cannot discover, so "auto" becomes well-known public
     * resolvers. The pool is on by core default, so only an explicit
     * off is emitted.
     */
    private fun fillDnsTunnel(
        profile: ProfileItem,
        extra: JsonObject,
        outbound: JsonObject,
    ): Boolean {
        var resolvers = splitList(str(extra, "DnsResolvers", "resolvers"))
        if (resolvers.isEmpty()) {
            resolvers = listOf("auto")
        }
        val smartPoolOff = bool(extra, "DnsSmartPool", "smart_pool") == false
        if (profile.configType == EConfigType.MASTERDNS
            && smartPoolOff && "auto" in resolvers
        ) {
            resolvers = (resolvers.filter { it != "auto" }
                + listOf("8.8.8.8", "1.1.1.1", "9.9.9.9")).distinct()
        }
        outbound.add("resolvers", stringArray(resolvers))
        if (smartPoolOff) {
            outbound.addProperty("smart_pool", false)
        }

        val address = profile.server?.trim().takeUnless { it.isNullOrEmpty() }
            ?: return false
        val password = profile.password?.takeUnless { it.isEmpty() }
        when (profile.configType) {
            EConfigType.DNSTT -> {
                outbound.addProperty("domain", address)
                outbound.addProperty("pubkey", password ?: return false)
                str(extra, "DnsttRecordType", "record-type", "record_type")
                    ?.let { outbound.addProperty("record-type", it) }
                str(extra, "DnsttUtls", "utls")
                    ?.let { outbound.addProperty("utls", it) }
                int(extra, "DnsttMtu", "mtu")?.takeIf { it > 0 }
                    ?.let { outbound.addProperty("mtu", it) }
                double(extra, "DnsttRps", "rps")?.takeIf { it > 0 }
                    ?.let { outbound.addProperty("rps", it) }
                if (bool(extra, "DnsttCompat", "dnstt-compat") == true) {
                    outbound.addProperty("dnstt-compat", true)
                }
            }
            EConfigType.MASTERDNS -> {
                val domains = splitList(address)
                if (domains.isEmpty()) return false
                outbound.add("domains", stringArray(domains))
                val encryption = str(extra, "MasterDnsEncryption", "encryption") ?: "xor"
                outbound.addProperty("encryption", encryption)
                if (encryption != "none") {
                    outbound.addProperty("key", password ?: return false)
                }
                outbound.addProperty(
                    "mode",
                    str(extra, "MasterDnsMode", "mode") ?: "socks5",
                )
                str(extra, "MasterDnsBalancing", "balancing")
                    ?.let { outbound.addProperty("balancing", it) }
                int(extra, "MasterDnsPacketDuplication", "packet_duplication")
                    ?.takeIf { it > 0 }
                    ?.let { outbound.addProperty("packet_duplication", it) }
            }
            EConfigType.SOAR -> {
                outbound.addProperty("domain", address)
                outbound.addProperty("public_key", password ?: return false)
                str(extra, "SoarTcp", "tcp")
                    ?.let { outbound.addProperty("tcp", it) }
            }
            else -> return false
        }
        return true
    }

    // ---- Bond ----

    /**
     * Each leg is a full outbound written inline under "outbounds",
     * with its download/upload ratios and count. A leg written as a
     * share link is parsed by the caller's parser; a leg written as
     * profile remarks is resolved by the caller's resolver. A leg that
     * cannot be resolved, cannot be a leg, or would recurse into a
     * profile already on the chain is left out and the ratios are
     * re-split evenly over the legs that remain. With no legs left the
     * profile is invalid and null is returned.
     */
    private fun buildBond(
        profile: ProfileItem,
        extra: JsonObject,
        options: Options,
        tag: String,
        depth: Int,
        seen: Set<String>,
    ): JsonObject? {
        if (depth >= MAX_BOND_DEPTH) return null
        val legLines = BondFmt.splitLegs(str(extra, "BondLegs", "legs"))
        if (legLines.isEmpty()) return null
        val counts = effectiveCounts(str(extra, "BondCounts", "counts"), legLines.size)
        var download = counts?.let {
            effectiveRatios(str(extra, "BondDownloadRatios", "download_ratios"), it)
        }
        var upload = counts?.let {
            effectiveRatios(str(extra, "BondUploadRatios", "upload_ratios"), it)
        }

        val chain = seen + profileIdentity(profile)
        val legs = JsonArray()
        val keptCounts = mutableListOf<Int>()
        val keptIndexes = mutableListOf<Int>()
        for ((i, legLine) in legLines.withIndex()) {
            val legProfile = if (legLine.contains("://")) {
                options.parseShareLink?.invoke(legLine)
            } else {
                options.resolveRemarkLeg?.invoke(legLine)
            } ?: continue
            if (!isLegType(legProfile)) continue
            if (profileIdentity(legProfile) in chain) continue
            val legResult = buildInternal(
                legProfile, options, "bond-leg-${i + 1}", depth + 1, chain,
            ) ?: continue
            // A leg is one plain outbound inline; endpoint and
            // companion-detour expansions cannot be legs.
            val legOutbound = legResult.outbound
            if (legOutbound == null || legResult.endpoint != null
                || legResult.extraOutbounds.isNotEmpty()
            ) {
                continue
            }
            val count = counts?.get(i) ?: 1
            keptCounts.add(count)
            keptIndexes.add(i)
            legs.add(JsonObject().apply {
                add("outbound", legOutbound)
                addProperty("download_ratio", download?.get(i) ?: 0)
                addProperty("upload_ratio", upload?.get(i) ?: 0)
                addProperty("count", count)
            })
        }
        if (legs.size() == 0) return null

        // Ratios written for dropped legs, or no usable stored ratios,
        // would not add up to 100; split evenly over what remains.
        if (legs.size() != legLines.size || download == null || upload == null) {
            val even = effectiveRatios(null, keptCounts)
            if (even != null) {
                for (i in 0 until legs.size()) {
                    val leg = legs[i].asJsonObject
                    if (legs.size() != legLines.size || download == null) {
                        leg.addProperty("download_ratio", even[i])
                    }
                    if (legs.size() != legLines.size || upload == null) {
                        leg.addProperty("upload_ratio", even[i])
                    }
                }
                download = even
                upload = even
            }
        }

        return JsonObject().apply {
            addProperty("type", "bond")
            addProperty("tag", tag)
            add("outbounds", legs)
        }
    }

    /**
     * Whether a profile type can be a bond leg: a single plain
     * outbound inline, so endpoint types, groups, custom profiles, a
     * nested bond and companion-detour types cannot be legs.
     */
    private fun isLegType(leg: ProfileItem): Boolean = when (leg.configType) {
        EConfigType.WARP, EConfigType.AMNEZIAWG, EConfigType.OPENVPN,
        EConfigType.OPENCONNECT, EConfigType.IKEV2, EConfigType.SSTP,
        EConfigType.TAILSCALE, EConfigType.BOND, EConfigType.SHADOWTLS,
        EConfigType.DNSTT, EConfigType.WIREGUARD, EConfigType.MASQUE,
        EConfigType.CUSTOM, EConfigType.POLICYGROUP,
        EConfigType.PROXYCHAIN, EConfigType.CUSTOM_OUTBOUND,
        EConfigType.HYSTERIA -> false
        EConfigType.MASTERDNS ->
            str(SingBoxFmt.extraObject(leg), "MasterDnsMode") != "tcp"
        else -> true
    }

    private fun parseNumbers(value: String?): List<Int>? {
        val normalized = SingBoxFmt.normalizeList(value) ?: return null
        return normalized.split(',').map { it.toIntOrNull() ?: return null }
    }

    /** Per-leg counts, defaulting to one each; null when unusable. */
    private fun effectiveCounts(stored: String?, legCount: Int): List<Int>? {
        if (stored.isNullOrEmpty()) return List(legCount) { 1 }
        val counts = parseNumbers(stored) ?: return null
        if (counts.size != legCount
            || counts.any { it !in 1..255 }
            || counts.sum() > 255
        ) {
            return null
        }
        return counts
    }

    /**
     * Per-leg ratios of one direction. A stored list must match the
     * legs and add up to 100 counting each leg's count. Without one
     * the legs split evenly, representable only when every count is 1.
     */
    private fun effectiveRatios(stored: String?, counts: List<Int>): List<Int>? {
        if (!stored.isNullOrEmpty()) {
            val ratios = parseNumbers(stored) ?: return null
            if (ratios.size != counts.size
                || ratios.any { it !in 0..100 }
                || ratios.zip(counts).sumOf { (ratio, count) -> ratio * count } != 100
            ) {
                return null
            }
            return ratios
        }
        if (counts.isEmpty() || counts.any { it != 1 }) return null
        val each = 100 / counts.size
        val even = MutableList(counts.size) { each }
        for (i in 0 until 100 - each * counts.size) {
            even[i]++
        }
        return even
    }

    // ---- endpoints ----

    private fun buildWarp(
        profile: ProfileItem,
        extra: JsonObject,
        options: Options,
        tag: String,
    ): JsonObject {
        // The core registers a free account by itself and keeps the
        // device in its cache file, keyed by unique_identifier; the
        // profile key keeps the same device across runs. server and
        // server_port only carry a custom Cloudflare endpoint;
        // "auto"/"auto4"/"auto6" and an empty address leave the choice
        // to Cloudflare.
        val endpoint = JsonObject()
        endpoint.addProperty("type", "warp")
        endpoint.addProperty("tag", tag)
        val address = profile.server?.trim()
        if (!WarpFmt.isAutoAddress(address)) {
            endpoint.addProperty("server", address)
            portOf(profile)?.let { endpoint.addProperty("server_port", it) }
        }
        val mode = WarpFmt.normalizeMode(str(extra, "WarpMode", "mode"))
        mode?.let { endpoint.addProperty("mode", it) }
        int(extra, "WarpMtu", "mtu")?.takeIf { it > 0 }
            ?.let { endpoint.addProperty("mtu", it) }
        endpoint.addProperty(
            "unique_identifier",
            "v2rayng-${profileKey(profile, options)}",
        )
        str(extra, "WarpLicense", "license")?.trim()?.takeUnless { it.isEmpty() }
            ?.let { license ->
                endpoint.add("profile", JsonObject().apply {
                    addProperty("license", license)
                })
            }
        val (noise, noisePreset) = buildWarpNoise(extra)
        noise?.let { endpoint.add("noise", it) }
        if (bool(extra, "WarpScanner", "scanner") == true || noisePreset != null) {
            val scanner = JsonObject()
            scanner.addProperty("enabled", true)
            if (noisePreset != null) {
                // ifpm values like dns/sip/stun name a scanner noise
                // preset, not a fake-packet mode.
                scanner.addProperty("search_noise", true)
                scanner.add("noise_presets", stringArray(listOf(noisePreset)))
            }
            endpoint.add("scanner", scanner)
        }
        val vhttp = WarpFmt.normalizeVhttp(str(extra, "WarpVhttp", "vhttp"))
        if (mode == "masque"
            || (!vhttp.isNullOrEmpty() && mode != "wg" && mode != "awg")
        ) {
            // An empty masque object is dropped by the core, so
            // defaults are written explicitly.
            endpoint.add("masque", JsonObject().apply {
                if (!vhttp.isNullOrEmpty() && vhttp != "auto") {
                    addProperty("vhttp", vhttp)
                } else {
                    addProperty("enabled", true)
                }
            })
        }
        return endpoint
    }

    private fun buildWarpNoise(extra: JsonObject): Pair<JsonObject?, String?> {
        val count = WarpFmt.normalizeRange(str(extra, "WarpNoiseCount", "ifp"))
        val size = WarpFmt.normalizeRange(str(extra, "WarpNoiseSize", "ifps"))
        val delay = WarpFmt.normalizeRange(str(extra, "WarpNoiseDelay", "ifpd"))
        val noiseMode = WarpFmt.normalizeNoiseMode(str(extra, "WarpNoiseMode", "ifpm"))
        if (count.isNullOrEmpty() && size.isNullOrEmpty()
            && delay.isNullOrEmpty() && noiseMode.isNullOrEmpty()
        ) {
            return null to null
        }
        val fakePacket = JsonObject()
        fakePacket.addProperty("enabled", true)
        count?.let { fakePacket.addProperty("count", it) }
        size?.let { fakePacket.addProperty("size", it) }
        delay?.let { fakePacket.addProperty("delay", it) }
        var noisePreset: String? = null
        when (noiseMode) {
            "random" -> fakePacket.addProperty("mode", "raw")
            "quic", "quic-mimic" -> fakePacket.addProperty("mode", "quic")
            "dns" -> noisePreset = "dns-google"
            "dns-cloudflare", "sip", "stun" -> noisePreset = noiseMode
        }
        return JsonObject().apply { add("fake_packet", fakePacket) } to noisePreset
    }

    private fun buildAmneziaWg(
        profile: ProfileItem,
        extra: JsonObject,
        tag: String,
    ): JsonObject? {
        val server = profile.server?.trim().takeUnless { it.isNullOrEmpty() } ?: return null
        val port = portOf(profile) ?: return null
        val privateKey = profile.password?.takeUnless { it.isEmpty() } ?: return null
        val publicKey = str(extra, "WgPublicKey", "public_key")
            ?.takeUnless { it.isEmpty() } ?: return null
        val endpoint = JsonObject()
        endpoint.addProperty("type", "awg")
        endpoint.addProperty("tag", tag)
        val addresses = splitList(str(extra, "WgInterfaceAddress", "address"))
        endpoint.add(
            "address",
            stringArray(addresses.ifEmpty { listOf("10.8.0.2/32") }),
        )
        endpoint.addProperty("private_key", privateKey)
        int(extra, "WgMtu", "mtu")?.takeIf { it > 0 }
            ?.let { endpoint.addProperty("mtu", it) }
        val peer = JsonObject()
        peer.addProperty("public_key", publicKey)
        str(extra, "WgPresharedKey", "preshared_key")
            ?.let { peer.addProperty("preshared_key", it) }
        parseReserved(str(extra, "WgReserved", "reserved"))
            ?.let { reserved ->
                peer.add("reserved", JsonArray().apply {
                    reserved.forEach { add(it) }
                })
            }
        peer.addProperty("address", server)
        peer.addProperty("port", port)
        val allowedIps = splitList(str(extra, "AwgAllowedIps", "allowed_ips"))
        peer.add(
            "allowed_ips",
            stringArray(allowedIps.ifEmpty { listOf("0.0.0.0/0", "::/0") }),
        )
        int(extra, "AwgKeepalive", "keepalive")?.takeIf { it > 0 }
            ?.let { peer.addProperty("persistent_keepalive_interval", it) }
        endpoint.add("peers", JsonArray().apply { add(peer) })
        buildAwgBlock(extra)?.let { endpoint.add("awg", it) }
        return endpoint
    }

    private fun parseReserved(reserved: String?): List<Int>? {
        val parts = splitList(reserved)
        if (parts.isEmpty()) return null
        val values = parts.map { it.toIntOrNull() ?: return null }
        return values.takeUnless { it.isEmpty() }
    }

    /** The awg obfuscation block; omitted when no value is set. */
    private fun buildAwgBlock(extra: JsonObject): JsonObject? {
        val block = JsonObject()
        fun addInt(key: String, extraKey: String) {
            int(extra, extraKey)?.takeIf { it > 0 }
                ?.let { block.addProperty(key, it) }
        }
        fun addText(key: String, extraKey: String) {
            str(extra, extraKey)?.trim()?.takeUnless { it.isEmpty() }
                ?.let { block.addProperty(key, it) }
        }
        addInt("jc", "AwgJc")
        addInt("jmin", "AwgJmin")
        addInt("jmax", "AwgJmax")
        addInt("s1", "AwgS1")
        addInt("s2", "AwgS2")
        addInt("s3", "AwgS3")
        addInt("s4", "AwgS4")
        addText("h1", "AwgH1")
        addText("h2", "AwgH2")
        addText("h3", "AwgH3")
        addText("h4", "AwgH4")
        addText("i1", "AwgI1")
        addText("i2", "AwgI2")
        addText("i3", "AwgI3")
        addText("i4", "AwgI4")
        addText("i5", "AwgI5")
        return if (block.size() > 0) block else null
    }

    private fun buildOpenVpn(
        profile: ProfileItem,
        extra: JsonObject,
        tag: String,
    ): JsonObject? {
        val server = profile.server?.trim().takeUnless { it.isNullOrEmpty() } ?: return null
        val port = portOf(profile) ?: 1194
        val endpoint = JsonObject()
        endpoint.addProperty("type", "openvpn-client")
        endpoint.addProperty("tag", tag)
        endpoint.addProperty("server", server)
        endpoint.addProperty("server_port", port)
        OpenVpnFmt.normalizeNetwork(str(extra, "OvpnNetwork", "network"))
            ?.let { endpoint.addProperty("network", it) }
        profile.username?.takeUnless { it.isEmpty() }
            ?.let { endpoint.addProperty("username", it) }
        profile.password?.takeUnless { it.isEmpty() }
            ?.let { endpoint.addProperty("password", it) }
        int(extra, "OvpnMtu", "mtu")?.takeIf { it > 0 }
            ?.let { endpoint.addProperty("mtu", it) }
        str(extra, "OvpnAuth", "auth")
            ?.let { endpoint.addProperty("auth", it) }
        // The .ovpn cipher is data_ciphers_fallback in TLS mode; the
        // plain cipher field is static-key mode only.
        splitList(str(extra, "OvpnDataCiphers", "data_ciphers")?.replace(':', ','))
            .takeUnless { it.isEmpty() }
            ?.let { endpoint.add("data_ciphers", stringArray(it)) }
        str(extra, "OvpnCipher", "cipher")
            ?.let { endpoint.addProperty("data_ciphers_fallback", it) }
        val extraServers = OpenVpnFmt.splitServers(str(extra, "OvpnServers", "servers"))
        if (extraServers.isNotEmpty()) {
            val servers = JsonArray()
            servers.add(JsonObject().apply {
                addProperty("server", server)
                addProperty("server_port", port)
            })
            for ((host, serverPort, proto) in extraServers) {
                servers.add(JsonObject().apply {
                    addProperty("server", host)
                    addProperty("server_port", serverPort)
                    if (proto.isNotEmpty()) addProperty("network", proto)
                })
            }
            endpoint.add("servers", servers)
            endpoint.remove("server")
            endpoint.remove("server_port")
        }
        // The core requires a tls object in TLS mode.
        val tls = JsonObject()
        val sni = profile.sni?.trim().takeUnless { it.isNullOrEmpty() }
        sni?.let {
            tls.addProperty("server_name", it)
            tls.addProperty("server_name_type", "name")
        }
        materialList(str(extra, "OvpnCa", "ca"))
            ?.let { tls.add("certificate", stringArray(it)) }
        materialList(str(extra, "OvpnCert", "cert"))
            ?.let { tls.add("client_certificate", stringArray(it)) }
        materialList(str(extra, "OvpnKey", "key"))
            ?.let { tls.add("client_key", stringArray(it)) }
        str(extra, "OvpnRemoteCertTls", "remote_certificate_tls")
            ?.let { tls.addProperty("remote_certificate_tls", it) }
        buildOpenVpnControlWrap(extra)?.let { tls.add("control_wrap", it) }
        endpoint.add("tls", tls)
        return endpoint
    }

    private fun buildOpenVpnControlWrap(extra: JsonObject): JsonObject? {
        val (type, key) = when {
            !str(extra, "OvpnTlsAuthKey").isNullOrEmpty() ->
                "tls_auth" to str(extra, "OvpnTlsAuthKey")
            !str(extra, "OvpnTlsCryptKey").isNullOrEmpty() ->
                "tls_crypt" to str(extra, "OvpnTlsCryptKey")
            !str(extra, "OvpnTlsCryptV2Key").isNullOrEmpty() ->
                "tls_crypt_v2" to str(extra, "OvpnTlsCryptV2Key")
            else -> return null
        }
        val wrap = JsonObject()
        wrap.addProperty("type", type)
        wrap.add("key", stringArray(materialList(key) ?: return null))
        // Direction is a tls-auth notion only in the core.
        val direction = OpenVpnFmt.normalizeKeyDirection(
            str(extra, "OvpnKeyDirection", "key_direction")
        )
        if (type == "tls_auth" && !direction.isNullOrEmpty()) {
            wrap.addProperty("direction", direction)
        }
        return wrap
    }

    private fun buildOpenConnect(
        profile: ProfileItem,
        extra: JsonObject,
        tag: String,
    ): JsonObject? {
        val server = profile.server?.trim().takeUnless { it.isNullOrEmpty() } ?: return null
        val endpoint = JsonObject()
        endpoint.addProperty("type", "openconnect")
        endpoint.addProperty("tag", tag)
        // The server field is the whole server URL authority; there is
        // no server_port.
        val path = str(extra, "OcPath", "path")?.trim()
        val authority = "${formatHost(server)}:${portOf(profile) ?: 443}" +
            if (!path.isNullOrEmpty()) {
                if (path.startsWith("/")) path else "/$path"
            } else {
                ""
            }
        endpoint.addProperty("server", authority)
        OpenConnectFmt.normalizeFlavor(str(extra, "OcFlavor", "flavor"))
            ?.let { endpoint.addProperty("flavor", it) }
        profile.username?.takeUnless { it.isEmpty() }
            ?.let { endpoint.addProperty("username", it) }
        profile.password?.takeUnless { it.isEmpty() }
            ?.let { endpoint.addProperty("password", it) }
        str(extra, "OcAuthGroup", "auth_group")
            ?.let { endpoint.addProperty("auth_group", it) }
        str(extra, "OcCookie", "cookie")
            ?.let { endpoint.addProperty("cookie", it) }
        str(extra, "OcCamouflageSecret", "camouflage_secret")
            ?.let { endpoint.addProperty("camouflage_secret", it) }
        if (bool(extra, "OcNoUdp", "no_udp") == true) {
            endpoint.addProperty("no_udp", true)
        }
        int(extra, "OcBaseMtu", "base_mtu")?.takeIf { it > 0 }
            ?.let { endpoint.addProperty("base_mtu", it) }
        str(extra, "OcTotpSecret", "totp_secret")?.trim()
            ?.takeUnless { it.isEmpty() }
            ?.let { secret ->
                endpoint.add("token", JsonObject().apply {
                    addProperty("mode", "totp")
                    addProperty("secret", secret)
                })
            }
        val pin = str(extra, "OcPin", "pin")
        val ca = str(extra, "OcCa", "ca")
        val clientCert = str(extra, "OcClientCert", "client_certificate")
        if (!profile.sni.isNullOrEmpty() || profile.insecure == true
            || !pin.isNullOrEmpty() || !ca.isNullOrEmpty()
            || !clientCert.isNullOrEmpty()
        ) {
            val tls = JsonObject()
            profile.sni?.trim()?.takeUnless { it.isEmpty() }
                ?.let { tls.addProperty("server_name", it) }
            if (profile.insecure == true) {
                tls.addProperty("insecure", true)
            }
            pin?.trim()?.takeUnless { it.isEmpty() }
                ?.let { tls.add("peer_fingerprint", stringArray(listOf(it))) }
            materialList(ca)?.let { tls.add("certificate_authority", stringArray(it)) }
            materialList(clientCert)
                ?.let { tls.add("client_certificate", stringArray(it)) }
            materialList(str(extra, "OcClientKey", "client_key"))
                ?.let { tls.add("client_key", stringArray(it)) }
            endpoint.add("tls", tls)
        }
        return endpoint
    }

    private fun buildIkeV2(
        profile: ProfileItem,
        extra: JsonObject,
        tag: String,
    ): JsonObject? {
        val server = profile.server?.trim().takeUnless { it.isNullOrEmpty() } ?: return null
        val endpoint = JsonObject()
        endpoint.addProperty("type", "ikev2-client")
        endpoint.addProperty("tag", tag)
        endpoint.addProperty("server", server)
        endpoint.addProperty("server_port", portOf(profile) ?: 500)
        Ikev2Fmt.normalizeTransport(str(extra, "IkeTransport", "transport"))
            ?.let { endpoint.addProperty("transport", it) }
        profile.username?.takeUnless { it.isEmpty() }
            ?.let { endpoint.addProperty("username", it) }
        profile.password?.takeUnless { it.isEmpty() }
            ?.let { endpoint.addProperty("password", it) }
        str(extra, "IkePsk", "pre_shared_key")
            ?.let { endpoint.addProperty("pre_shared_key", it) }
        str(extra, "IkeLocalId", "local_id")
            ?.let { endpoint.addProperty("local_id", it) }
        str(extra, "IkeRemoteId", "remote_id")
            ?.let { endpoint.addProperty("remote_id", it) }
        materialList(str(extra, "IkeCa", "ca"))
            ?.let { endpoint.add("certificate", stringArray(it)) }
        materialList(str(extra, "IkeClientCert", "client_certificate"))
            ?.let { endpoint.add("client_certificate", stringArray(it)) }
        materialList(str(extra, "IkeClientKey", "client_key"))
            ?.let { endpoint.add("client_key", stringArray(it)) }
        return endpoint
    }

    private fun buildSstp(
        profile: ProfileItem,
        extra: JsonObject,
        options: Options,
        tag: String,
    ): JsonObject? {
        val server = profile.server?.trim().takeUnless { it.isNullOrEmpty() } ?: return null
        val endpoint = JsonObject()
        endpoint.addProperty("type", "sstp-client")
        endpoint.addProperty("tag", tag)
        endpoint.addProperty("server", server)
        endpoint.addProperty("server_port", portOf(profile) ?: 443)
        profile.username?.takeUnless { it.isEmpty() }
            ?.let { endpoint.addProperty("username", it) }
        profile.password?.takeUnless { it.isEmpty() }
            ?.let { endpoint.addProperty("password", it) }
        splitList(SstpFmt.normalizeAuthMethods(
            str(extra, "SstpAuthMethods", "auth_methods")
        )).takeUnless { it.isEmpty() }
            ?.let { endpoint.add("auth_methods", stringArray(it)) }
        if (bool(extra, "SstpMppe", "mppe") == true) {
            endpoint.addProperty("mppe", true)
        }
        str(extra, "SstpHost", "host")
            ?.let { endpoint.addProperty("host", it) }
        str(extra, "SstpPath", "path")
            ?.let { endpoint.addProperty("path", it) }
        str(extra, "SstpIdentity", "identity")
            ?.let { endpoint.addProperty("identity", it) }
        // SSTP always runs inside TLS; fragment follows the global
        // fragment setting like other TLS outbounds.
        val tls = JsonObject()
        tls.addProperty("enabled", true)
        profile.sni?.trim()?.takeUnless { it.isEmpty() }
            ?.let { tls.addProperty("server_name", it) }
        tls.addProperty("insecure", profile.insecure == true)
        materialList(str(extra, "SstpCa", "ca"))
            ?.let { tls.add("certificate", stringArray(it)) }
        materialList(str(extra, "SstpClientCert", "client_certificate"))
            ?.let { tls.add("client_certificate", stringArray(it)) }
        materialList(str(extra, "SstpClientKey", "client_key"))
            ?.let { tls.add("client_key", stringArray(it)) }
        if (options.fragmentEnabled) {
            tls.add("fragment", fragmentObject())
        }
        endpoint.add("tls", tls)
        return endpoint
    }

    private fun buildTailscale(
        profile: ProfileItem,
        extra: JsonObject,
        options: Options,
        tag: String,
    ): JsonObject {
        // Serverless: the state directory is generated per profile,
        // never stored in the profile.
        val endpoint = JsonObject()
        endpoint.addProperty("type", "tailscale")
        endpoint.addProperty("tag", tag)
        endpoint.addProperty(
            "state_directory",
            dataDirectory(profile, options, "tailscale"),
        )
        str(extra, "TsAuthKey", "auth_key")
            ?.let { endpoint.addProperty("auth_key", it) }
        str(extra, "TsControlUrl", "control_url")
            ?.let { endpoint.addProperty("control_url", it) }
        str(extra, "TsHostname", "hostname")
            ?.let { endpoint.addProperty("hostname", it) }
        if (bool(extra, "TsEphemeral", "ephemeral") == true) {
            endpoint.addProperty("ephemeral", true)
        }
        if (bool(extra, "TsAcceptRoutes", "accept_routes") == true) {
            endpoint.addProperty("accept_routes", true)
        }
        str(extra, "TsExitNode", "exit_node")
            ?.let { endpoint.addProperty("exit_node", it) }
        if (bool(extra, "TsExitNodeAllowLan", "exit_node_allow_lan_access") == true) {
            endpoint.addProperty("exit_node_allow_lan_access", true)
        }
        splitList(str(extra, "TsAdvertiseRoutes", "advertise_routes"))
            .takeUnless { it.isEmpty() }
            ?.let { endpoint.add("advertise_routes", stringArray(it)) }
        if (bool(extra, "TsAdvertiseExitNode", "advertise_exit_node") == true) {
            endpoint.addProperty("advertise_exit_node", true)
        }
        splitList(str(extra, "TsAdvertiseTags", "advertise_tags"))
            .takeUnless { it.isEmpty() }
            ?.let { endpoint.add("advertise_tags", stringArray(it)) }
        return endpoint
    }

    // ---- TLS / transport ----

    /**
     * The TLS object for an outbound, or null when the profile carries
     * no TLS security or the type has no TLS object. [force] builds it
     * regardless (the ShadowTLS companion handshake).
     */
    private fun tlsObject(
        profile: ProfileItem,
        extra: JsonObject,
        options: Options,
        force: Boolean = false,
    ): JsonObject? {
        val security = profile.security?.trim()?.lowercase()
        if (!force && security != AppConfig.TLS && security != AppConfig.REALITY) {
            return null
        }
        if (!force && profile.configType in NO_TLS_TYPES) {
            return null
        }
        val serverName = profile.sni?.trim().takeUnless { it.isNullOrEmpty() }
            ?: when (profile.network?.trim()?.lowercase()) {
                "tcp", "raw", "ws", "httpupgrade", "xhttp" ->
                    splitList(profile.host).firstOrNull()
                "grpc" -> splitList(profile.authority).firstOrNull()
                else -> null
            }
        val tls = JsonObject()
        tls.addProperty("enabled", true)
        tls.addProperty("server_name", serverName ?: "")
        tls.addProperty("insecure", profile.insecure == true)
        alpnList(profile)?.let { tls.add("alpn", stringArray(it)) }
        // sing-box rejects fragment on naive outbounds; QUIC-based
        // trusttunnel/juicity TLS has no ClientHello to fragment, and
        // the ShadowTLS handshake is relayed as-is.
        if (options.fragmentEnabled && profile.configType !in NO_FRAGMENT_TYPES) {
            tls.add("fragment", fragmentObject())
        }
        profile.fingerPrint?.trim()?.takeUnless { it.isEmpty() }?.let { fingerprint ->
            tls.add("utls", JsonObject().apply {
                addProperty("enabled", true)
                addProperty("fingerprint", fingerprint)
            })
        }
        if (security == AppConfig.REALITY) {
            tls.add("reality", JsonObject().apply {
                addProperty("enabled", true)
                addProperty("public_key", profile.publicKey ?: "")
                addProperty("short_id", profile.shortId ?: "")
            })
            tls.addProperty("insecure", false)
        } else if (security == AppConfig.TLS) {
            // Pinned leaf hashes; insecure is redundant alongside them
            // in the core, which forces it on.
            val pins = splitList(profile.pinnedCA256)
                .map { hexToBase64(it) ?: it }
            if (pins.isNotEmpty()) {
                tls.add("certificate_sha256", stringArray(pins))
            }
        }
        // The core only supports ECH on ShadowTLS version 2.
        val echSupported = profile.configType != EConfigType.SHADOWTLS
            || int(extra, "ShadowTlsVersion", "version") == 2
        if (echSupported) {
            echObject(profile.echConfigList)?.let { tls.add("ech", it) }
        }
        return tls
    }

    private fun echObject(echConfig: String?): JsonObject? {
        val config = echConfig?.trim().takeUnless { it.isNullOrEmpty() } ?: return null
        val ech = JsonObject()
        ech.addProperty("enabled", true)
        if (!config.contains("://")) {
            ech.add("config", stringArray(listOf(
                "-----BEGIN ECH CONFIGS-----\n$config\n-----END ECH CONFIGS-----"
            )))
        } else {
            val idx = config.indexOf('+')
            if (idx > 0) {
                ech.addProperty("query_server_name", config.substring(0, idx))
            }
        }
        return ech
    }

    private fun fragmentObject(): JsonObject = JsonObject().apply {
        addProperty("segment", true)
        addProperty("record", true)
    }

    private fun transportObject(profile: ProfileItem): JsonObject? {
        val transport = JsonObject()
        when (profile.network?.trim()?.lowercase()) {
            "tcp", "raw", null, "" -> {
                if (!profile.headerType.equals("http", ignoreCase = true)) {
                    return null
                }
                transport.addProperty("type", "http")
                splitList(profile.host).takeUnless { it.isEmpty() }
                    ?.let { transport.add("host", stringArray(it)) }
                profile.path?.trim()?.takeUnless { it.isEmpty() }
                    ?.let { transport.addProperty("path", it) }
            }
            "ws" -> {
                transport.addProperty("type", "ws")
                var wsPath = profile.path
                if (!wsPath.isNullOrEmpty()) {
                    // Keep the '?'/'&' in front of "ed" out of the match
                    // so removing it leaves a well-formed query.
                    val edRegex = Regex("""(?<=[?&])ed=(\d+)&?""")
                    val edMatch = edRegex.find(wsPath)
                    if (edMatch != null) {
                        edMatch.groupValues[1].toIntOrNull()?.let { earlyData ->
                            transport.addProperty("max_early_data", earlyData)
                            transport.addProperty(
                                "early_data_header_name",
                                "Sec-WebSocket-Protocol",
                            )
                        }
                        wsPath = edRegex.replace(wsPath, "")
                            .trimEnd('&').trimEnd('?')
                    }
                    val ehMatch = Regex("""[?&]eh=([^&]+)""").find(wsPath)
                    if (ehMatch != null) {
                        transport.addProperty(
                            "early_data_header_name",
                            SingBoxFmt.decode(ehMatch.groupValues[1]),
                        )
                    }
                }
                wsPath?.trim()?.takeUnless { it.isEmpty() }
                    ?.let { transport.addProperty("path", it) }
                profile.host?.trim()?.takeUnless { it.isEmpty() }?.let { host ->
                    transport.add("headers", JsonObject().apply {
                        addProperty("Host", host)
                    })
                }
            }
            "httpupgrade" -> {
                transport.addProperty("type", "httpupgrade")
                profile.path?.trim()?.takeUnless { it.isEmpty() }
                    ?.let { transport.addProperty("path", it) }
                profile.host?.trim()?.takeUnless { it.isEmpty() }
                    ?.let { transport.addProperty("host", it) }
            }
            "grpc" -> {
                transport.addProperty("type", "grpc")
                profile.serviceName?.trim()?.takeUnless { it.isEmpty() }
                    ?.let { transport.addProperty("service_name", it) }
            }
            else -> return null
        }
        return transport
    }

    // ---- helpers ----

    private fun protocolType(configType: EConfigType): String = when (configType) {
        EConfigType.VMESS -> "vmess"
        EConfigType.SHADOWSOCKS -> "shadowsocks"
        EConfigType.SOCKS -> "socks"
        EConfigType.HTTP -> "http"
        EConfigType.VLESS -> "vless"
        EConfigType.TROJAN -> "trojan"
        EConfigType.HYSTERIA2 -> "hysteria2"
        EConfigType.TUIC -> "tuic"
        EConfigType.ANYTLS -> "anytls"
        EConfigType.NAIVE -> "naive"
        EConfigType.SNELL -> "snell"
        EConfigType.MIERU -> "mieru"
        EConfigType.SUDOKU -> "sudoku"
        EConfigType.TRUSTTUNNEL -> "trusttunnel"
        EConfigType.SSH -> "ssh"
        EConfigType.SHADOWQUIC -> "shadowquic"
        EConfigType.JUICITY -> "juicity"
        EConfigType.GOOSERELAY -> "gooserelay"
        EConfigType.SHADOWTLS -> "shadowtls"
        EConfigType.DNSTT -> "dnstt"
        EConfigType.MASTERDNS -> "masterdns"
        EConfigType.SOAR -> "soar"
        EConfigType.PSIPHON -> "psiphon"
        EConfigType.TOR -> "tor"
        EConfigType.WARP -> "warp"
        EConfigType.AMNEZIAWG -> "awg"
        EConfigType.OPENVPN -> "openvpn-client"
        EConfigType.OPENCONNECT -> "openconnect"
        EConfigType.IKEV2 -> "ikev2-client"
        EConfigType.SSTP -> "sstp-client"
        EConfigType.TAILSCALE -> "tailscale"
        EConfigType.BOND -> "bond"
        EConfigType.CALL -> "call"
        else -> configType.name.lowercase()
    }

    private fun portOf(profile: ProfileItem): Int? =
        profile.serverPort?.trim()?.toIntOrNull()?.takeIf { it in 1..65535 }

    private fun alpnList(profile: ProfileItem): List<String>? =
        splitList(profile.alpn).takeUnless { it.isEmpty() }

    private fun splitList(value: String?): List<String> = SingBoxFmt.splitList(value)

    /**
     * GooseRelay list fields are multiline in the editor, so entries may
     * be separated by newlines, spaces, semicolons, or commas. Deployment
     * URLs reduce to their ID. Other list types keep comma splitting
     * because their entries can contain spaces.
     */
    private fun gooseList(value: String?): List<String> =
        value.orEmpty().split(Regex("[,;\\s]+"))
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .map { entry ->
                val marker = "/macros/s/"
                val start = entry.indexOf(marker, ignoreCase = true)
                if (start < 0) {
                    entry
                } else {
                    entry.substring(start + marker.length).substringBefore('/')
                }
            }
            .filter { it.isNotEmpty() }
            .distinct()

    private fun stringArray(values: List<String>): JsonArray =
        JsonArray().apply { values.forEach { add(it) } }

    /** PEM or static-key text as the core's listable material field. */
    private fun materialList(material: String?): List<String>? {
        if (material.isNullOrEmpty()) return null
        val lines = material.replace("\r\n", "\n").split('\n')
            .map { it.trimEnd() }
            .filter { it.isNotEmpty() }
        return lines.takeUnless { it.isEmpty() }
    }

    private fun formatHost(address: String): String {
        val host = address.trim()
        return if (isIpv6(host) && !host.startsWith("[")) "[$host]" else host
    }

    private fun isIpv6(address: String): Boolean =
        address.contains(':') && address.count { it == ':' } >= 2

    private fun hexToBase64(hex: String): String? {
        val cleaned = hex.replace(":", "").replace(" ", "")
        if (cleaned.length % 2 != 0
            || !cleaned.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }
        ) {
            return null
        }
        val bytes = ByteArray(cleaned.length / 2) { i ->
            cleaned.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
        return Base64.getEncoder().encodeToString(bytes)
    }

    /**
     * Writable state directory for a serverless type, keyed by profile
     * so profiles never share state: `<base>/<type>-<key>`, with the
     * app files directory as base on Android.
     */
    private fun dataDirectory(
        profile: ProfileItem,
        options: Options,
        kind: String,
    ): String {
        val base = options.dataDirectoryBase?.trimEnd('/')
            .takeUnless { it.isNullOrEmpty() } ?: "singbox"
        return "$base/$kind-${profileKey(profile, options)}"
    }

    private fun profileKey(profile: ProfileItem, options: Options): String {
        val supplied = options.profileKey
            ?.filter { it.isLetterOrDigit() || it == '-' || it == '_' }
            .takeUnless { it.isNullOrEmpty() }
        return supplied ?: profileHash(profile)
    }

    /** Stable per-profile key when no GUID is known; never logged. */
    private fun profileHash(profile: ProfileItem): String {
        val identity = listOf(
            profile.configType.name,
            profile.remarks,
            profile.server ?: "",
            profile.serverPort ?: "",
            profile.username ?: "",
            profile.password ?: "",
            profile.singBoxExtra ?: "",
        ).joinToString("|")
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(identity.toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }.take(16)
    }

    private fun profileIdentity(profile: ProfileItem): String =
        "${profile.configType}|${profile.remarks}|${profile.server}|${profile.serverPort}"

    // ---- singBoxExtra accessors (desktop key, then aliases) ----

    private fun str(extra: JsonObject, vararg keys: String): String? {
        for (key in keys) {
            SingBoxFmt.extraString(extra, key)
                ?.takeUnless { it.isEmpty() }
                ?.let { return it }
        }
        return null
    }

    private fun int(extra: JsonObject, vararg keys: String): Int? {
        for (key in keys) {
            SingBoxFmt.extraInt(extra, key)?.let { return it }
        }
        return null
    }

    private fun long(extra: JsonObject, vararg keys: String): Long? {
        for (key in keys) {
            SingBoxFmt.extraLong(extra, key)?.let { return it }
        }
        return null
    }

    private fun double(extra: JsonObject, vararg keys: String): Double? {
        for (key in keys) {
            SingBoxFmt.extraDouble(extra, key)?.let { return it }
        }
        return null
    }

    private fun bool(extra: JsonObject, vararg keys: String): Boolean? {
        for (key in keys) {
            SingBoxFmt.extraBoolean(extra, key)?.let { return it }
        }
        return null
    }
}
