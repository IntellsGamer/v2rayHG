package com.v2ray.ang.fmt

import com.google.gson.JsonObject
import com.v2ray.ang.AppConfig
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.fmt.SingBoxFmt.nullIfEmpty

/**
 * dnst:// links of the dnst URL spec:
 * dnst://t.example.com/dnstt/socks?pubkey=<hex>#name
 * dnst://v.example.com/masterdns/socks?mkey=<key>&encryption=5#name
 * The host is the tunnel domain, the path names the transport and
 * the backend behind it. The dnstt and vaydns transports import as
 * DNSTT profiles and masterdns as a MasterDNS profile; the socks
 * backend maps to the profile's backend SOCKS fields and the
 * masterdns custom backend to tcp mode. Other transports and
 * backends (slipstream, ssh, shadowsocks, reverse) have no profile
 * type here and are rejected. The base64-JSON form of the spec,
 * with transport and backend objects, is read the same way.
 * Export writes the native dnstt:// / masterdns:// forms.
 */
object DnstFmt : FmtBase() {
    fun parse(str: String): ProfileItem? {
        SingBoxFmt.tryBase64Json(str, AppConfig.DNST)?.let { (json, remarks) ->
            return parseJson(json, remarks)
        }
        val link = SingBoxFmt.parseLink(str) ?: return null
        if (link.host.isEmpty()) return null
        val segments = link.path.split('/').filter { it.isNotEmpty() }
        if (segments.size < 2) return null
        val transport = segments[0].lowercase()
        val backend = segments[1].lowercase()
        return when (transport) {
            "dnstt", "vaydns" ->
                if (backend == "socks") parseDnstt(link.host, link.remarks, link.query) else null
            "masterdns" ->
                if (backend == "socks" || backend == "custom") {
                    parseMasterDns(link.host, link.remarks, link.query, backend)
                } else {
                    null
                }
            else -> null
        }
    }

    private fun parseDnstt(
        domain: String,
        remarks: String,
        query: Map<String, String>,
    ): ProfileItem {
        val config = ProfileItem.create(EConfigType.DNSTT)
        config.remarks = remarks
        config.server = domain
        config.serverPort = DnsTunnelFmt.PORT.toString()
        config.username = SingBoxFmt.queryValue(query, "user")
        config.password = SingBoxFmt.firstQueryValue(query, "pubkey", "public_key", "pk")
        config.singBoxExtra = SingBoxFmt.ExtraBuilder()
            .putString(
                "DnsResolvers",
                SingBoxFmt.normalizeList(
                    SingBoxFmt.firstQueryValue(query, "resolver", "resolvers"),
                ) ?: "auto",
            )
            .putBoolean("DnsSmartPool", DnsTunnelFmt.smartPoolFromQuery(query))
            .putString("DnsSocksPassword", SingBoxFmt.queryValue(query, "password").nullIfEmpty())
            .putString(
                "DnsttRecordType",
                SingBoxFmt.firstQueryValue(query, "record-type", "record_type")
                    .nullIfEmpty()?.lowercase(),
            )
            .putString("DnsttUtls", SingBoxFmt.queryValue(query, "utls").nullIfEmpty())
            .putBoolean(
                "DnsttCompat",
                if (SingBoxFmt.queryBool(query, "dnstt-compat", "dnstt_compat", "compat") == true) {
                    true
                } else {
                    null
                },
            )
            .build()
        return config
    }

    private fun parseMasterDns(
        domain: String,
        remarks: String,
        query: Map<String, String>,
        backend: String,
    ): ProfileItem {
        val config = ProfileItem.create(EConfigType.MASTERDNS)
        config.remarks = remarks
        config.server = SingBoxFmt.normalizeList(
            SingBoxFmt.firstQueryValue(query, "domains", "domain"),
        ) ?: domain
        config.serverPort = DnsTunnelFmt.PORT.toString()
        config.username = SingBoxFmt.queryValue(query, "user")
        config.password = SingBoxFmt.firstQueryValue(query, "mkey", "key", "encryption_key")
        config.singBoxExtra = SingBoxFmt.ExtraBuilder()
            .putString(
                "DnsResolvers",
                SingBoxFmt.normalizeList(
                    SingBoxFmt.firstQueryValue(query, "resolvers", "resolver"),
                ) ?: "auto",
            )
            .putBoolean("DnsSmartPool", DnsTunnelFmt.smartPoolFromQuery(query))
            .putString("DnsSocksPassword", SingBoxFmt.queryValue(query, "password").nullIfEmpty())
            .putString(
                "MasterDnsEncryption",
                MasterDnsFmt.normalizeEncryption(SingBoxFmt.queryValue(query, "encryption")),
            )
            .putString("MasterDnsMode", if (backend == "custom") "tcp" else "socks5")
            .putString(
                "MasterDnsBalancing",
                MasterDnsFmt.normalizeBalancing(SingBoxFmt.queryValue(query, "balancing")),
            )
            .build()
        return config
    }

    private fun parseJson(json: JsonObject, remarks: String): ProfileItem? {
        val transport = json.get("transport")?.takeIf { it.isJsonObject }?.asJsonObject
            ?: return null
        val backend = json.get("backend")?.takeIf { it.isJsonObject }?.asJsonObject
            ?: return null
        val transportType = SingBoxFmt.jsonValue(transport, "type").lowercase()
        val backendType = SingBoxFmt.jsonValue(backend, "type").lowercase()
        val domain = SingBoxFmt.jsonValue(transport, "domain")
        val name = remarks.nullIfEmpty()
            ?: SingBoxFmt.jsonValue(json, "tag", "name", "remarks")

        return when {
            (transportType == "dnstt" || transportType == "vaydns") && backendType == "socks" -> {
                val config = ProfileItem.create(EConfigType.DNSTT)
                config.remarks = name
                config.server = domain
                config.serverPort = DnsTunnelFmt.PORT.toString()
                config.username = SingBoxFmt.jsonValue(backend, "user", "username")
                config.password = SingBoxFmt.jsonValue(transport, "pubkey", "public_key", "pk")
                config.singBoxExtra = SingBoxFmt.ExtraBuilder()
                    .putString(
                        "DnsResolvers",
                        SingBoxFmt.jsonList(transport, "resolvers", "resolver") ?: "auto",
                    )
                    .putString(
                        "DnsSocksPassword",
                        SingBoxFmt.jsonValue(backend, "password").nullIfEmpty(),
                    )
                    .putString(
                        "DnsttRecordType",
                        SingBoxFmt.jsonValue(transport, "record-type", "record_type")
                            .nullIfEmpty()?.lowercase(),
                    )
                    .build()
                config
            }
            transportType == "masterdns" && (backendType == "socks" || backendType == "custom") -> {
                val config = ProfileItem.create(EConfigType.MASTERDNS)
                config.remarks = name
                config.server = SingBoxFmt.jsonList(transport, "domains", "domain") ?: domain
                config.serverPort = DnsTunnelFmt.PORT.toString()
                config.username = SingBoxFmt.jsonValue(backend, "user", "username")
                config.password = SingBoxFmt.jsonValue(
                    transport, "mkey", "key", "encryption_key",
                )
                config.singBoxExtra = SingBoxFmt.ExtraBuilder()
                    .putString(
                        "DnsResolvers",
                        SingBoxFmt.jsonList(transport, "resolvers", "resolver") ?: "auto",
                    )
                    .putString(
                        "DnsSocksPassword",
                        SingBoxFmt.jsonValue(backend, "password").nullIfEmpty(),
                    )
                    .putString(
                        "MasterDnsEncryption",
                        MasterDnsFmt.normalizeEncryption(
                            SingBoxFmt.jsonValue(transport, "encryption"),
                        ),
                    )
                    .putString(
                        "MasterDnsMode",
                        if (backendType == "custom") "tcp" else "socks5",
                    )
                    .build()
                config
            }
            else -> null
        }
    }
}
