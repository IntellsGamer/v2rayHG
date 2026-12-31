package com.v2ray.ang.ui

import androidx.annotation.StringRes
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.v2ray.ang.R
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType

/**
 * Field definitions for the generic sing-box profile editor.
 *
 * One [ServerSingBoxActivity] renders every sing-box profile type from the
 * spec list for that type. A spec maps a form field either to a flat
 * [ProfileItem] field or to a key of the JSON object in
 * [ProfileItem.singBoxExtra], whose keys mirror the desktop fork's
 * ProtocolExtra field names. Form values travel as strings (switches as
 * "true"/"false") so load/save conversion stays in this pure object and is
 * unit-testable without a UI toolkit. MASQUE profiles use the same form
 * machinery with flat fields only.
 */
object SingBoxFieldSpecs {

    enum class Kind { TEXT, MULTILINE, NUMBER, DECIMAL, SWITCH, DROPDOWN }

    enum class ValueType { STRING, INT, LONG, DOUBLE, BOOL, LIST }

    enum class FlatField {
        USERNAME, PASSWORD, SECURITY, SNI, ALPN, INSECURE, FINGERPRINT,
        PINNED_CA256, ECH_CONFIG_LIST,
        SECRET_KEY, PUBLIC_KEY, HOST, PATH, LOCAL_ADDRESS, REMOTE_DNS, HEADERS,
    }

    sealed interface Target {
        data class Flat(val field: FlatField) : Target
        data class Extra(val key: String, val type: ValueType) : Target
    }

    data class Spec(
        val key: String,
        @StringRes val labelRes: Int,
        val kind: Kind,
        val target: Target,
        val options: List<String> = emptyList(),
        val required: Boolean = false,
        val defaultValue: String = "",
    )

    /** Types with no server of their own; address/port are not shown. */
    val SERVERLESS_TYPES = setOf(
        EConfigType.PSIPHON, EConfigType.TOR, EConfigType.TAILSCALE,
        EConfigType.BOND, EConfigType.CALL,
    )

    /** Addressed by tunnel domain; the port is fixed at 53. */
    val DNS_TUNNEL_TYPES = setOf(EConfigType.DNSTT, EConfigType.MASTERDNS, EConfigType.SOAR)

    const val DNS_TUNNEL_PORT = 53

    fun showsAddress(type: EConfigType): Boolean = type !in SERVERLESS_TYPES

    /** WARP keeps an optional custom endpoint; DNS tunnels fix the port. */
    fun showsPort(type: EConfigType): Boolean =
        type !in SERVERLESS_TYPES && type !in DNS_TUNNEL_TYPES

    fun addressRequired(type: EConfigType): Boolean =
        type !in SERVERLESS_TYPES && type != EConfigType.WARP && type != EConfigType.GOOSERELAY

    fun portRequired(type: EConfigType, values: Map<String, String>): Boolean = when {
        type in SERVERLESS_TYPES || type in DNS_TUNNEL_TYPES || type == EConfigType.WARP -> false
        // A Mieru port range replaces the single port.
        type == EConfigType.MIERU && !values["MieruPortRange"].isNullOrBlank() -> false
        else -> true
    }

    fun defaultPort(type: EConfigType): Int = when (type) {
        EConfigType.SSH -> 22
        EConfigType.AMNEZIAWG -> 51820
        EConfigType.OPENVPN -> 1194
        in DNS_TUNNEL_TYPES -> DNS_TUNNEL_PORT
        in SERVERLESS_TYPES -> 0
        else -> 443
    }

    // ---- spec builders -------------------------------------------------

    private fun flat(
        key: String,
        @StringRes labelRes: Int,
        field: FlatField,
        kind: Kind = Kind.TEXT,
        options: List<String> = emptyList(),
        required: Boolean = false,
        defaultValue: String = "",
    ) = Spec(key, labelRes, kind, Target.Flat(field), options, required, defaultValue)

    private fun extra(
        key: String,
        @StringRes labelRes: Int,
        type: ValueType = ValueType.STRING,
        kind: Kind? = null,
        options: List<String> = emptyList(),
        required: Boolean = false,
        defaultValue: String = "",
    ) = Spec(
        key, labelRes,
        kind ?: when {
            options.isNotEmpty() -> Kind.DROPDOWN
            type == ValueType.BOOL -> Kind.SWITCH
            type == ValueType.INT || type == ValueType.LONG -> Kind.NUMBER
            type == ValueType.DOUBLE -> Kind.DECIMAL
            type == ValueType.LIST -> Kind.MULTILINE
            else -> Kind.TEXT
        },
        Target.Extra(key, type), options, required, defaultValue,
    )

    private fun username(required: Boolean = false, uuid: Boolean = false) = flat(
        "username",
        if (uuid) R.string.sb_username_uuid else R.string.sb_username,
        FlatField.USERNAME, required = required,
    )

    private fun password(@StringRes labelRes: Int = R.string.sb_password, required: Boolean = true) =
        flat("password", labelRes, FlatField.PASSWORD, required = required)

    private val UTLS_OPTIONS = listOf(
        "", "chrome", "firefox", "safari", "ios", "android", "edge", "360",
        "qq", "random", "randomized",
    )

    private fun tlsFields(ech: Boolean = false): List<Spec> = listOfNotNull(
        flat(
            "security", R.string.server_lab_stream_security, FlatField.SECURITY,
            kind = Kind.DROPDOWN, options = listOf("", "tls", "reality"),
            defaultValue = "tls",
        ),
        flat("sni", R.string.server_lab_sni, FlatField.SNI),
        flat("alpn", R.string.server_lab_stream_alpn, FlatField.ALPN),
        flat(
            "insecure", R.string.server_lab_allow_insecure, FlatField.INSECURE,
            kind = Kind.SWITCH,
        ),
        flat(
            "fingerPrint", R.string.server_lab_stream_fingerprint, FlatField.FINGERPRINT,
            kind = Kind.DROPDOWN, options = UTLS_OPTIONS,
        ),
        flat("pinnedCA256", R.string.server_lab_pinned_ca256, FlatField.PINNED_CA256),
        if (ech) {
            flat("echConfigList", R.string.server_lab_ech_config_list, FlatField.ECH_CONFIG_LIST, kind = Kind.MULTILINE)
        } else {
            null
        },
    )

    private fun sniAndInsecure(): List<Spec> = listOf(
        flat("sni", R.string.server_lab_sni, FlatField.SNI),
        flat(
            "insecure", R.string.server_lab_allow_insecure, FlatField.INSECURE,
            kind = Kind.SWITCH,
        ),
    )

    private fun congestion(options: List<String>) =
        extra("CongestionControl", R.string.sb_congestion_control, options = options)

    private fun dnsTunnelCommon(): List<Spec> = listOf(
        extra("DnsResolvers", R.string.sb_dns_resolvers, ValueType.LIST),
        extra(
            "DnsSmartPool", R.string.sb_dns_smart_pool, ValueType.BOOL,
            defaultValue = "true",
        ),
    )

    fun specsFor(type: EConfigType): List<Spec> = when (type) {
        EConfigType.TUIC -> listOf(
            username(required = true, uuid = true), password(),
            congestion(listOf("", "cubic", "new_reno", "bbr")),
        ) + tlsFields()

        EConfigType.SNELL -> listOf(
            password(R.string.sb_psk),
            extra(
                "SnellVersion", R.string.sb_snell_version, ValueType.INT,
                options = listOf("4", "6"), required = true, defaultValue = "4",
            ),
            extra(
                "SnellObfsMode", R.string.sb_snell_obfs_mode,
                options = listOf("", "none", "http", "tls"),
            ),
            extra("SnellObfsHost", R.string.sb_snell_obfs_host),
            extra("SnellUserKey", R.string.sb_snell_user_key),
            extra("SnellReuse", R.string.sb_snell_reuse, ValueType.BOOL),
            extra(
                "SnellMode", R.string.sb_snell_mode,
                options = listOf("", "default", "unshaped", "unsafe-raw"),
            ),
        )

        EConfigType.MIERU -> listOf(
            username(required = true), password(),
            extra("MieruProtocol", R.string.sb_mieru_protocol, options = listOf("", "TCP", "UDP")),
            extra("MieruPortRange", R.string.sb_mieru_port_range),
            extra(
                "MieruMultiplexing", R.string.sb_mieru_multiplexing,
                options = listOf(
                    "", "MULTIPLEXING_OFF", "MULTIPLEXING_LOW",
                    "MULTIPLEXING_MIDDLE", "MULTIPLEXING_HIGH",
                ),
            ),
            extra(
                "MieruHandshakeMode", R.string.sb_mieru_handshake_mode,
                options = listOf("", "HANDSHAKE_STANDARD", "HANDSHAKE_NO_WAIT"),
            ),
        )

        EConfigType.SUDOKU -> listOf(
            password(),
            extra("SudokuAeadMethod", R.string.sb_sudoku_aead_method),
            extra("SudokuTableType", R.string.sb_sudoku_table_type),
            extra("SudokuPaddingMin", R.string.sb_sudoku_padding_min, ValueType.INT),
            extra("SudokuPaddingMax", R.string.sb_sudoku_padding_max, ValueType.INT),
        )

        EConfigType.TRUSTTUNNEL -> listOf(
            username(), password(),
            extra("TrustTunnelQuic", R.string.sb_trusttunnel_quic, ValueType.BOOL),
            congestion(listOf("", "bbr", "cubic", "new_reno")),
        ) + tlsFields()

        EConfigType.SSH -> listOf(
            username(required = true), password(required = false),
            extra("SshPrivateKey", R.string.sb_ssh_private_key, kind = Kind.MULTILINE),
            extra("SshHostKey", R.string.sb_ssh_host_key, kind = Kind.MULTILINE),
        )

        EConfigType.SHADOWQUIC -> listOf(
            username(), password(),
            flat("sni", R.string.server_lab_sni, FlatField.SNI),
            flat("alpn", R.string.server_lab_stream_alpn, FlatField.ALPN),
            congestion(listOf("", "bbr", "cubic", "new_reno")),
        )

        EConfigType.JUICITY -> listOf(
            username(required = true, uuid = true), password(),
            congestion(listOf("", "bbr", "cubic", "new_reno")),
            extra("JuicityPinnedCertSha", R.string.sb_juicity_pinned_cert),
        ) + tlsFields()

        EConfigType.GOOSERELAY -> listOf(
            password(R.string.sb_tunnel_key),
            extra("GooseScriptKeys", R.string.sb_goose_script_keys, ValueType.LIST, required = true),
            extra("GooseSni", R.string.sb_goose_sni, ValueType.LIST),
        )

        EConfigType.SHADOWTLS -> listOf(
            password(),
            extra(
                "ShadowTlsVersion", R.string.sb_shadowtls_version, ValueType.INT,
                options = listOf("1", "2", "3"), required = true, defaultValue = "3",
            ),
            extra("ShadowTlsInnerMethod", R.string.sb_shadowtls_inner_method),
            extra("ShadowTlsInnerPassword", R.string.sb_shadowtls_inner_password),
        ) + tlsFields(ech = true)

        EConfigType.DNSTT -> listOf(
            password(R.string.sb_public_key),
            flat("username", R.string.sb_socks_user, FlatField.USERNAME),
            extra("DnsSocksPassword", R.string.sb_socks_password),
        ) + dnsTunnelCommon() + listOf(
            extra(
                "DnsttRecordType", R.string.sb_dnstt_record_type,
                options = listOf("", "txt", "cname", "a", "aaaa", "mx", "ns", "srv"),
            ),
            extra("DnsttUtls", R.string.sb_dnstt_utls, options = UTLS_OPTIONS),
            extra("DnsttMtu", R.string.sb_dnstt_mtu, ValueType.INT),
            extra("DnsttRps", R.string.sb_dnstt_rps, ValueType.DOUBLE),
            extra("DnsttCompat", R.string.sb_dnstt_compat, ValueType.BOOL),
        )

        EConfigType.MASTERDNS -> listOf(
            password(R.string.sb_encryption_key, required = false),
            flat("username", R.string.sb_socks_user, FlatField.USERNAME),
            extra("DnsSocksPassword", R.string.sb_socks_password),
        ) + dnsTunnelCommon() + listOf(
            extra(
                "MasterDnsEncryption", R.string.sb_masterdns_encryption,
                options = listOf(
                    "", "none", "xor", "chacha20",
                    "aes-128-gcm", "aes-192-gcm", "aes-256-gcm",
                ),
            ),
            extra(
                "MasterDnsMode", R.string.sb_masterdns_mode,
                options = listOf("", "socks5", "tcp"),
            ),
            extra(
                "MasterDnsBalancing", R.string.sb_masterdns_balancing,
                options = listOf(
                    "", "random", "round-robin", "least-loss", "lowest-latency",
                    "hybrid", "loss-then-latency", "least-loss-top-random",
                    "least-loss-top-round-robin",
                ),
            ),
            extra(
                "MasterDnsPacketDuplication",
                R.string.sb_masterdns_packet_duplication, ValueType.INT,
            ),
        )

        EConfigType.SOAR -> listOf(
            password(R.string.sb_public_key),
        ) + dnsTunnelCommon() + listOf(
            extra(
                "SoarTcp", R.string.sb_soar_tcp,
                options = listOf("", "auto", "on", "only", "off"),
            ),
        )

        EConfigType.PSIPHON -> listOf(
            extra("PsiphonEgressRegion", R.string.sb_psiphon_region),
            extra(
                "PsiphonProtocolMode", R.string.sb_psiphon_protocol_mode,
                options = listOf("", "auto", "direct", "cdn", "inproxy"),
            ),
            extra("PsiphonSponsorId", R.string.sb_psiphon_sponsor_id),
            extra("PsiphonPropagationChannelId", R.string.sb_psiphon_propagation_channel_id),
            extra("PsiphonConfig", R.string.sb_psiphon_config, kind = Kind.MULTILINE),
        )

        EConfigType.TOR -> listOf(
            extra("TorBridges", R.string.sb_tor_bridges, ValueType.LIST),
            extra("TorTransportPlugin", R.string.sb_tor_transport_plugin),
            extra("TorExitNodes", R.string.sb_tor_exit_nodes, ValueType.LIST),
            extra("TorExecutablePath", R.string.sb_tor_executable_path),
        )

        EConfigType.WARP -> listOf(
            extra(
                "WarpMode", R.string.sb_warp_mode,
                options = listOf("", "auto", "wg", "awg", "masque"),
            ),
            extra("WarpLicense", R.string.sb_warp_license),
            extra("WarpMtu", R.string.sb_warp_mtu, ValueType.INT),
            extra("WarpScanner", R.string.sb_warp_scanner, ValueType.BOOL),
            extra(
                "WarpVhttp", R.string.sb_warp_vhttp,
                options = listOf("", "auto", "h3", "h2"),
            ),
            extra(
                "WarpNoiseMode", R.string.sb_warp_noise_mode,
                options = listOf(
                    "", "m4", "random", "quic", "quic-mimic",
                    "dns", "dns-cloudflare", "sip", "stun",
                ),
            ),
            extra("WarpNoiseCount", R.string.sb_warp_noise_count),
            extra("WarpNoiseSize", R.string.sb_warp_noise_size),
            extra("WarpNoiseDelay", R.string.sb_warp_noise_delay),
        )

        EConfigType.AMNEZIAWG -> listOf(
            password(R.string.sb_private_key),
            extra("WgPublicKey", R.string.sb_wg_public_key, required = true),
            extra("WgPresharedKey", R.string.sb_wg_preshared_key),
            extra("WgInterfaceAddress", R.string.sb_wg_interface_address),
            extra("AwgAllowedIps", R.string.sb_wg_allowed_ips),
            extra("WgReserved", R.string.sb_wg_reserved),
            extra("WgMtu", R.string.sb_wg_mtu, ValueType.INT),
            extra("WgDns", R.string.sb_wg_dns),
            extra("AwgKeepalive", R.string.sb_wg_keepalive, ValueType.INT),
            extra("AwgJc", R.string.sb_awg_jc, ValueType.INT),
            extra("AwgJmin", R.string.sb_awg_jmin, ValueType.INT),
            extra("AwgJmax", R.string.sb_awg_jmax, ValueType.INT),
            extra("AwgS1", R.string.sb_awg_s1, ValueType.INT),
            extra("AwgS2", R.string.sb_awg_s2, ValueType.INT),
            extra("AwgS3", R.string.sb_awg_s3, ValueType.INT),
            extra("AwgS4", R.string.sb_awg_s4, ValueType.INT),
            extra("AwgH1", R.string.sb_awg_h1),
            extra("AwgH2", R.string.sb_awg_h2),
            extra("AwgH3", R.string.sb_awg_h3),
            extra("AwgH4", R.string.sb_awg_h4),
            extra("AwgI1", R.string.sb_awg_i1),
            extra("AwgI2", R.string.sb_awg_i2),
            extra("AwgI3", R.string.sb_awg_i3),
            extra("AwgI4", R.string.sb_awg_i4),
            extra("AwgI5", R.string.sb_awg_i5),
        )

        EConfigType.OPENVPN -> listOf(
            username(), password(required = false),
            flat("sni", R.string.server_lab_sni, FlatField.SNI),
            extra(
                "OvpnNetwork", R.string.sb_ovpn_network,
                options = listOf("", "udp", "tcp", "udp4", "udp6", "tcp4", "tcp6"),
            ),
            extra("OvpnServers", R.string.sb_ovpn_servers, ValueType.LIST),
            extra("OvpnCa", R.string.sb_ovpn_ca, kind = Kind.MULTILINE),
            extra("OvpnCert", R.string.sb_ovpn_cert, kind = Kind.MULTILINE),
            extra("OvpnKey", R.string.sb_ovpn_key, kind = Kind.MULTILINE),
            extra("OvpnCipher", R.string.sb_ovpn_cipher),
            extra("OvpnDataCiphers", R.string.sb_ovpn_data_ciphers),
            extra("OvpnAuth", R.string.sb_ovpn_auth),
            extra("OvpnTlsAuthKey", R.string.sb_ovpn_tls_auth_key, kind = Kind.MULTILINE),
            extra("OvpnTlsCryptKey", R.string.sb_ovpn_tls_crypt_key, kind = Kind.MULTILINE),
            extra("OvpnTlsCryptV2Key", R.string.sb_ovpn_tls_crypt_v2_key, kind = Kind.MULTILINE),
            extra("OvpnKeyDirection", R.string.sb_ovpn_key_direction),
            extra("OvpnRemoteCertTls", R.string.sb_ovpn_remote_cert_tls),
            extra("OvpnMtu", R.string.sb_ovpn_mtu, ValueType.INT),
        )

        EConfigType.OPENCONNECT -> listOf(
            username(), password(required = false),
        ) + sniAndInsecure() + listOf(
            extra(
                "OcFlavor", R.string.sb_oc_flavor,
                options = listOf("", "anyconnect", "gp", "fortinet", "f5", "pulse", "nc"),
            ),
            extra("OcAuthGroup", R.string.sb_oc_auth_group),
            extra("OcCookie", R.string.sb_oc_cookie, kind = Kind.MULTILINE),
            extra("OcCamouflageSecret", R.string.sb_oc_camouflage_secret),
            extra("OcPath", R.string.sb_oc_path),
            extra("OcNoUdp", R.string.sb_oc_no_udp, ValueType.BOOL),
            extra("OcPin", R.string.sb_oc_pin),
            extra("OcCa", R.string.sb_oc_ca, kind = Kind.MULTILINE),
            extra("OcClientCert", R.string.sb_oc_client_cert, kind = Kind.MULTILINE),
            extra("OcClientKey", R.string.sb_oc_client_key, kind = Kind.MULTILINE),
            extra("OcBaseMtu", R.string.sb_oc_base_mtu, ValueType.INT),
            extra("OcTotpSecret", R.string.sb_oc_totp_secret),
        )

        EConfigType.IKEV2 -> listOf(
            username(), password(required = false),
            extra(
                "IkeTransport", R.string.sb_ike_transport,
                options = listOf("", "udp", "udp_encapsulation", "tcp"),
            ),
            extra("IkePsk", R.string.sb_ike_psk),
            extra("IkeLocalId", R.string.sb_ike_local_id),
            extra("IkeRemoteId", R.string.sb_ike_remote_id),
            extra("IkeCa", R.string.sb_ike_ca, kind = Kind.MULTILINE),
            extra("IkeClientCert", R.string.sb_ike_client_cert, kind = Kind.MULTILINE),
            extra("IkeClientKey", R.string.sb_ike_client_key, kind = Kind.MULTILINE),
        )

        EConfigType.SSTP -> listOf(
            username(), password(required = false),
        ) + sniAndInsecure() + listOf(
            extra(
                "SstpAuthMethods", R.string.sb_sstp_auth_methods,
                options = listOf(
                    "", "mschapv2", "eap-mschapv2", "peap", "mschap",
                    "chap", "pap", "eap-tls", "eap-md5",
                ),
            ),
            extra("SstpMppe", R.string.sb_sstp_mppe, ValueType.BOOL),
            extra("SstpHost", R.string.sb_sstp_host),
            extra("SstpPath", R.string.sb_sstp_path),
            extra("SstpIdentity", R.string.sb_sstp_identity),
            extra("SstpCa", R.string.sb_sstp_ca, kind = Kind.MULTILINE),
            extra("SstpClientCert", R.string.sb_sstp_client_cert, kind = Kind.MULTILINE),
            extra("SstpClientKey", R.string.sb_sstp_client_key, kind = Kind.MULTILINE),
        )

        EConfigType.TAILSCALE -> listOf(
            extra("TsAuthKey", R.string.sb_ts_auth_key),
            extra("TsControlUrl", R.string.sb_ts_control_url),
            extra("TsHostname", R.string.sb_ts_hostname),
            extra("TsEphemeral", R.string.sb_ts_ephemeral, ValueType.BOOL),
            extra("TsAcceptRoutes", R.string.sb_ts_accept_routes, ValueType.BOOL),
            extra("TsExitNode", R.string.sb_ts_exit_node),
            extra("TsExitNodeAllowLan", R.string.sb_ts_exit_node_allow_lan, ValueType.BOOL),
            extra("TsAdvertiseRoutes", R.string.sb_ts_advertise_routes, ValueType.LIST),
            extra("TsAdvertiseTags", R.string.sb_ts_advertise_tags, ValueType.LIST),
            extra("TsAdvertiseExitNode", R.string.sb_ts_advertise_exit_node, ValueType.BOOL),
        )

        EConfigType.BOND -> listOf(
            extra("BondLegs", R.string.sb_bond_legs, ValueType.LIST, required = true),
            extra("BondCounts", R.string.sb_bond_counts),
            extra("BondDownloadRatios", R.string.sb_bond_download_ratios),
            extra("BondUploadRatios", R.string.sb_bond_upload_ratios),
        )

        EConfigType.CALL -> listOf(
            extra(
                "CallPlatform", R.string.sb_call_platform,
                options = listOf("vk", "telemost", "dion", "wbstream", "bitrix", "blink"),
                required = true, defaultValue = "vk",
            ),
            extra("CallJoinLink", R.string.sb_call_join_link, required = true),
            extra(
                "CallMode", R.string.sb_call_mode,
                options = listOf("", "dc", "video"),
            ),
            extra("CallCookies", R.string.sb_call_cookies, kind = Kind.MULTILINE),
            extra("CallReadBuffer", R.string.sb_call_read_buffer, ValueType.INT),
            extra("CallMaxBufferedAmount", R.string.sb_call_max_buffered_amount, ValueType.INT),
            extra("CallMemoryLimit", R.string.sb_call_memory_limit, ValueType.LONG),
            extra("CallCredentialsPath", R.string.sb_call_credentials_path),
        )

        EConfigType.ANYTLS -> listOf(password()) + tlsFields()

        EConfigType.NAIVE -> listOf(
            username(), password(),
            extra("NaiveQuic", R.string.sb_naive_quic, ValueType.BOOL),
            congestion(listOf("", "bbr", "bbr2", "cubic", "reno")),
            extra("InsecureConcurrency", R.string.sb_insecure_concurrency, ValueType.INT),
            extra("Uot", R.string.sb_udp_over_tcp, ValueType.BOOL),
        ) + tlsFields()

        EConfigType.MASQUE -> listOf(
            flat(
                "secretKey", R.string.server_lab_secret_key, FlatField.SECRET_KEY,
                kind = Kind.MULTILINE, required = true,
            ),
            flat("publicKey", R.string.server_lab_public_key, FlatField.PUBLIC_KEY, required = true),
            flat("sni", R.string.server_lab_sni, FlatField.SNI),
            flat("host", R.string.server_lab_request_host, FlatField.HOST),
            flat("path", R.string.server_lab_path, FlatField.PATH),
            flat(
                "alpn", R.string.server_lab_stream_alpn, FlatField.ALPN,
                kind = Kind.DROPDOWN, options = listOf("h3", "h2"), defaultValue = "h3",
            ),
            flat("localAddress", R.string.server_lab_local_address, FlatField.LOCAL_ADDRESS),
            flat("remoteDNS", R.string.sb_remote_dns, FlatField.REMOTE_DNS),
            flat("headers", R.string.sb_headers, FlatField.HEADERS, kind = Kind.MULTILINE),
        )

        else -> emptyList()
    }

    // ---- load / save ---------------------------------------------------

    fun loadValues(profile: ProfileItem): Map<String, String> {
        val extra = parseExtra(profile.singBoxExtra)
        return specsFor(profile.configType).associate { spec ->
            spec.key to when (val target = spec.target) {
                is Target.Flat -> flatValue(profile, target.field)
                    .ifEmpty { spec.defaultValue }
                is Target.Extra -> extraValue(extra, target.key)
                    ?: spec.defaultValue.ifEmpty {
                        if (target.type == ValueType.BOOL) "false" else ""
                    }
            }
        }
    }

    /**
     * Return [profile] with the form [values] applied. Extra keys the
     * editor does not know are preserved; a blank field removes its key.
     * An unparseable stored extra object cannot be merged and is replaced.
     */
    fun applyValues(profile: ProfileItem, values: Map<String, String>): ProfileItem {
        var result = profile
        val extra = parseExtra(profile.singBoxExtra) ?: JsonObject()
        for (spec in specsFor(profile.configType)) {
            val value = values[spec.key] ?: continue
            when (val target = spec.target) {
                is Target.Flat -> result = withFlatValue(result, target.field, value)
                is Target.Extra -> putExtra(extra, target, value)
            }
        }
        result = result.copy(
            singBoxExtra = if (extra.size() > 0) extra.toString() else null,
        )
        return when {
            profile.configType in SERVERLESS_TYPES ->
                result.copy(server = "", serverPort = "0")
            profile.configType in DNS_TUNNEL_TYPES ->
                result.copy(serverPort = DNS_TUNNEL_PORT.toString())
            profile.configType == EConfigType.MASQUE ->
                result.copy(security = "tls", network = "masque", insecure = false)
            else -> result
        }
    }

    /**
     * Label resource of the first invalid field, or null when valid.
     * Required-field rules mirror the desktop editor: a password is
     * required unless a key/certificate/cookie alternative is set, and
     * MasterDNS with encryption "none" needs no key.
     */
    @StringRes
    fun validate(profile: ProfileItem): Int? {
        val values = loadValues(profile)
        for (spec in specsFor(profile.configType)) {
            val value = values[spec.key].orEmpty().trim()
            if (spec.required && value.isEmpty()) return spec.labelRes
            if (value.isNotEmpty()) {
                when (spec.kind) {
                    Kind.NUMBER -> if (value.toLongOrNull() == null) return spec.labelRes
                    Kind.DECIMAL -> if (value.toDoubleOrNull() == null) return spec.labelRes
                    else -> Unit
                }
            }
        }
        fun blank(key: String) = values[key].isNullOrBlank()
        return when (profile.configType) {
            EConfigType.SNELL ->
                if (values["SnellVersion"] !in listOf("4", "6")) {
                    R.string.sb_snell_version
                } else {
                    null
                }
            EConfigType.SHADOWTLS ->
                if (values["ShadowTlsVersion"] !in listOf("1", "2", "3")) {
                    R.string.sb_shadowtls_version
                } else {
                    null
                }
            EConfigType.SSH ->
                if (blank("password") && blank("SshPrivateKey")) R.string.sb_password else null
            EConfigType.MASTERDNS ->
                if (blank("password") &&
                    !values["MasterDnsEncryption"].equals("none", ignoreCase = true)
                ) {
                    R.string.sb_encryption_key
                } else {
                    null
                }
            EConfigType.OPENVPN ->
                if (blank("password") && blank("OvpnCert")) R.string.sb_password else null
            EConfigType.OPENCONNECT ->
                if (blank("password") && blank("OcCookie") && blank("OcClientCert")) {
                    R.string.sb_password
                } else {
                    null
                }
            EConfigType.IKEV2 ->
                if (blank("password") && blank("IkePsk") && blank("IkeClientCert")) {
                    R.string.sb_password
                } else {
                    null
                }
            EConfigType.SSTP ->
                if (blank("password") && blank("SstpClientCert")) R.string.sb_password else null
            EConfigType.MASQUE -> when {
                values["alpn"] !in listOf("h2", "h3") -> R.string.server_lab_stream_alpn
                !blank("headers") && parseExtra(values["headers"]) == null -> R.string.sb_headers
                else -> null
            }
            else -> null
        }
    }

    // ---- conversion helpers --------------------------------------------

    private fun parseExtra(raw: String?): JsonObject? {
        if (raw.isNullOrBlank()) return null
        return try {
            JsonParser.parseString(raw).takeIf { it.isJsonObject }?.asJsonObject
        } catch (e: Exception) {
            null
        }
    }

    private fun extraValue(extra: JsonObject?, key: String): String? {
        val element = extra?.get(key) ?: return null
        return when {
            element.isJsonNull -> null
            element.isJsonArray -> element.asJsonArray.joinToString("\n") { item ->
                if (item.isJsonPrimitive) item.asString else item.toString()
            }
            element.isJsonPrimitive -> element.asString
            else -> element.toString()
        }
    }

    private fun putExtra(extra: JsonObject, target: Target.Extra, rawValue: String) {
        val value = rawValue.trim()
        if (value.isEmpty() && target.type != ValueType.BOOL) {
            extra.remove(target.key)
            return
        }
        when (target.type) {
            ValueType.STRING, ValueType.LIST -> extra.addProperty(target.key, value)
            ValueType.INT -> value.toIntOrNull()?.let { extra.addProperty(target.key, it) }
                ?: extra.remove(target.key)
            ValueType.LONG -> value.toLongOrNull()?.let { extra.addProperty(target.key, it) }
                ?: extra.remove(target.key)
            ValueType.DOUBLE -> value.toDoubleOrNull()?.let { extra.addProperty(target.key, it) }
                ?: extra.remove(target.key)
            ValueType.BOOL -> extra.addProperty(target.key, value.equals("true", ignoreCase = true))
        }
    }

    private fun flatValue(profile: ProfileItem, field: FlatField): String = when (field) {
        FlatField.USERNAME -> profile.username.orEmpty()
        FlatField.PASSWORD -> profile.password.orEmpty()
        FlatField.SECURITY -> profile.security.orEmpty()
        FlatField.SNI -> profile.sni.orEmpty()
        FlatField.ALPN -> profile.alpn.orEmpty()
        FlatField.INSECURE -> (profile.insecure == true).toString()
        FlatField.FINGERPRINT -> profile.fingerPrint.orEmpty()
        FlatField.PINNED_CA256 -> profile.pinnedCA256.orEmpty()
        FlatField.ECH_CONFIG_LIST -> profile.echConfigList.orEmpty()
        FlatField.SECRET_KEY -> profile.secretKey.orEmpty()
        FlatField.PUBLIC_KEY -> profile.publicKey.orEmpty()
        FlatField.HOST -> profile.host.orEmpty()
        FlatField.PATH -> profile.path.orEmpty()
        FlatField.LOCAL_ADDRESS -> profile.localAddress.orEmpty()
        FlatField.REMOTE_DNS -> profile.remoteDNS.orEmpty()
        FlatField.HEADERS -> profile.headers.orEmpty()
    }

    private fun withFlatValue(
        profile: ProfileItem,
        field: FlatField,
        value: String,
    ): ProfileItem = when (field) {
        FlatField.USERNAME -> profile.copy(username = value)
        FlatField.PASSWORD -> profile.copy(password = value)
        FlatField.SECURITY -> profile.copy(security = value)
        FlatField.SNI -> profile.copy(sni = value)
        FlatField.ALPN -> profile.copy(alpn = value)
        FlatField.INSECURE -> profile.copy(
            insecure = value.equals("true", ignoreCase = true),
        )
        FlatField.FINGERPRINT -> profile.copy(fingerPrint = value)
        FlatField.PINNED_CA256 -> profile.copy(pinnedCA256 = value)
        FlatField.ECH_CONFIG_LIST -> profile.copy(echConfigList = value)
        FlatField.SECRET_KEY -> profile.copy(secretKey = value)
        FlatField.PUBLIC_KEY -> profile.copy(publicKey = value)
        FlatField.HOST -> profile.copy(host = value)
        FlatField.PATH -> profile.copy(path = value)
        FlatField.LOCAL_ADDRESS -> profile.copy(localAddress = value)
        FlatField.REMOTE_DNS -> profile.copy(remoteDNS = value)
        FlatField.HEADERS -> profile.copy(headers = value)
    }

    /** Extra JSON as an editable text block for the TV editor. */
    fun extraJsonText(profile: ProfileItem): String = profile.singBoxExtra.orEmpty()

    /** Parse TV-edited extra JSON; null when it is not a JSON object. */
    fun withExtraJsonText(profile: ProfileItem, text: String): ProfileItem? {
        if (text.isBlank()) return profile.copy(singBoxExtra = null)
        val parsed = parseExtra(text) ?: return null
        return profile.copy(singBoxExtra = parsed.toString())
    }
}
