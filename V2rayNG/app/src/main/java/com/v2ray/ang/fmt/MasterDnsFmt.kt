package com.v2ray.ang.fmt

import com.google.gson.JsonObject
import com.v2ray.ang.AppConfig
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.fmt.SingBoxFmt.nullIfEmpty

/**
 * MasterDNS share links: masterdns://v.example.com?key=<key>
 * &resolvers=8.8.8.8,1.1.1.1&encryption=xor#name. The host is the
 * tunnel domain (several domains ride in a domains= parameter), key
 * the server encryption key, which may also sit in the userinfo.
 * encryption is none/xor/chacha20/aes-128-gcm/aes-192-gcm/
 * aes-256-gcm or its number 0 to 5; mode is socks5 (default) or tcp.
 * A missing resolver list means "auto" discovery. The base64 forms
 * are read too: a MasterDnsVPN client JSON config and a WhiteDNS
 * profile JSON.
 */
object MasterDnsFmt : FmtBase() {
    private val encryptions = listOf(
        "none", "xor", "chacha20", "aes-128-gcm", "aes-192-gcm", "aes-256-gcm",
    )
    private val balancingModes = listOf(
        "random", "round-robin", "least-loss", "lowest-latency", "hybrid",
        "loss-then-latency", "least-loss-top-random", "least-loss-top-round-robin",
    )

    fun parse(str: String): ProfileItem? {
        SingBoxFmt.tryBase64Json(str, AppConfig.MASTERDNS)?.let { (json, remarks) ->
            return parseJson(json, remarks)
        }
        val link = SingBoxFmt.parseLink(str) ?: return null
        if (link.host.isEmpty()) return null
        val config = ProfileItem.create(EConfigType.MASTERDNS)
        config.remarks = link.remarks
        config.server = SingBoxFmt.normalizeList(
            SingBoxFmt.firstQueryValue(link.query, "domains", "domain"),
        ) ?: link.host
        config.serverPort = DnsTunnelFmt.PORT.toString()
        config.username =
            SingBoxFmt.firstQueryValue(link.query, "socks-user", "socks_user")
        config.password = SingBoxFmt.firstQueryValue(link.query, "key", "mkey", "encryption_key")
            .nullIfEmpty() ?: SingBoxFmt.decode(link.rawUserInfo)
        config.singBoxExtra = SingBoxFmt.ExtraBuilder()
            .putString(
                "DnsResolvers",
                SingBoxFmt.normalizeList(
                    SingBoxFmt.firstQueryValue(link.query, "resolvers", "resolver"),
                ) ?: "auto",
            )
            .putBoolean("DnsSmartPool", DnsTunnelFmt.smartPoolFromQuery(link.query))
            .putString(
                "DnsSocksPassword",
                SingBoxFmt.firstQueryValue(link.query, "socks-password", "socks_password")
                    .nullIfEmpty(),
            )
            .putString(
                "MasterDnsEncryption",
                normalizeEncryption(SingBoxFmt.queryValue(link.query, "encryption")),
            )
            .putString("MasterDnsMode", normalizeMode(SingBoxFmt.queryValue(link.query, "mode")))
            .putString(
                "MasterDnsBalancing",
                normalizeBalancing(SingBoxFmt.queryValue(link.query, "balancing")),
            )
            .putInt(
                "MasterDnsPacketDuplication",
                SingBoxFmt.firstQueryValue(link.query, "packet_duplication", "packet-duplication")
                    .toIntOrNull()?.takeIf { it > 0 },
            )
            .build()
        return config
    }

    private fun parseJson(json: JsonObject, remarks: String): ProfileItem {
        val config = ProfileItem.create(EConfigType.MASTERDNS)
        config.remarks = remarks.nullIfEmpty()
            ?: SingBoxFmt.jsonValue(json, "name", "remarks", "tag")
        config.server = SingBoxFmt.jsonList(json, "DOMAINS", "domains", "domain", "DOMAIN") ?: ""
        config.serverPort = DnsTunnelFmt.PORT.toString()
        config.username = SingBoxFmt.jsonValue(json, "socksUser", "socks_user")
        config.password = SingBoxFmt.jsonValue(json, "ENCRYPTION_KEY", "encryption_key", "key")
        config.singBoxExtra = SingBoxFmt.ExtraBuilder()
            .putString(
                "DnsResolvers",
                SingBoxFmt.jsonList(json, "RESOLVERS", "resolvers", "resolver") ?: "auto",
            )
            .putString(
                "DnsSocksPassword",
                SingBoxFmt.jsonValue(json, "socksPassword", "socks_password").nullIfEmpty(),
            )
            .putString(
                "MasterDnsEncryption",
                normalizeEncryption(
                    SingBoxFmt.jsonValue(json, "DATA_ENCRYPTION_METHOD", "encryption"),
                ),
            )
            .putString(
                "MasterDnsMode",
                normalizeMode(SingBoxFmt.jsonValue(json, "PROTOCOL_TYPE", "mode")),
            )
            .putString(
                "MasterDnsBalancing",
                normalizeBalancing(
                    SingBoxFmt.jsonValue(json, "RESOLVER_BALANCING_STRATEGY", "balancing"),
                ),
            )
            .putInt(
                "MasterDnsPacketDuplication",
                SingBoxFmt.jsonValue(json, "PACKET_DUPLICATION", "packet_duplication")
                    .toIntOrNull()?.takeIf { it > 0 },
            )
            .build()
        return config
    }

    fun toUri(config: ProfileItem): String {
        val extra = SingBoxFmt.extraObject(config)
        val domains = SingBoxFmt.splitList(config.server)
        val host = domains.firstOrNull() ?: ""
        val dicQuery = LinkedHashMap<String, String>()
        if (domains.size > 1) {
            SingBoxFmt.addListQuery(dicQuery, "domains", config.server)
        }
        SingBoxFmt.addQuery(dicQuery, "key", config.password)
        SingBoxFmt.addListQuery(dicQuery, "resolvers", SingBoxFmt.extraString(extra, "DnsResolvers"))
        SingBoxFmt.addQuery(dicQuery, "encryption", SingBoxFmt.extraString(extra, "MasterDnsEncryption"))
        SingBoxFmt.addQuery(dicQuery, "mode", SingBoxFmt.extraString(extra, "MasterDnsMode"))
        SingBoxFmt.addQuery(dicQuery, "balancing", SingBoxFmt.extraString(extra, "MasterDnsBalancing"))
        SingBoxFmt.extraInt(extra, "MasterDnsPacketDuplication")?.takeIf { it > 0 }?.let {
            dicQuery["packet_duplication"] = it.toString()
        }
        DnsTunnelFmt.addSmartPoolQuery(dicQuery, SingBoxFmt.extraBoolean(extra, "DnsSmartPool"))
        SingBoxFmt.addQuery(dicQuery, "socks-user", config.username)
        SingBoxFmt.addQuery(dicQuery, "socks-password", SingBoxFmt.extraString(extra, "DnsSocksPassword"))
        return DnsTunnelFmt.buildUriPart(host, dicQuery, config)
    }

    /**
     * Encryption as a name: a number 0 to 5 maps through the method
     * list, a name is kept lowercased, empty stays empty.
     */
    internal fun normalizeEncryption(value: String?): String? {
        val text = value?.trim()?.lowercase().nullIfEmpty() ?: return null
        val number = text.toIntOrNull()
        return if (number != null && number in encryptions.indices) {
            encryptions[number]
        } else {
            text
        }
    }

    internal fun normalizeMode(value: String?): String? =
        when (val text = value?.trim()?.lowercase().nullIfEmpty()) {
            null -> null
            "socks" -> "socks5"
            "custom" -> "tcp"
            // Client config files carry the mode as a number whose
            // mapping is not part of the link format; fall back to the
            // default instead of storing a value validation rejects.
            else -> if (text.toIntOrNull() != null) null else text
        }

    internal fun normalizeBalancing(value: String?): String? {
        val text = value?.trim()?.lowercase().nullIfEmpty() ?: return null
        val number = text.toIntOrNull()
        return if (number != null && number in 1..balancingModes.size) {
            balancingModes[number - 1]
        } else {
            text
        }
    }
}
