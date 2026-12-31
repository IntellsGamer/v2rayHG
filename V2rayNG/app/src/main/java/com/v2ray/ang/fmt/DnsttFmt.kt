package com.v2ray.ang.fmt

import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.fmt.SingBoxFmt.nullIfEmpty

/**
 * DNSTT share links: dnstt://t.example.com?pubkey=<hex>
 * &resolver=8.8.8.8,1.1.1.1#name. The host is the tunnel domain,
 * pubkey the server Noise public key in hex (it may also sit in the
 * userinfo), and resolver the comma-joined resolver list; "auto" or
 * a missing list turns on resolver discovery. Optional parameters:
 * record-type, utls, mtu, rps, dnstt-compat=1, smart_pool=0 and
 * socks-user/socks-password. The dnst:// form is read by [DnstFmt].
 */
object DnsttFmt : FmtBase() {
    fun parse(str: String): ProfileItem? {
        val link = SingBoxFmt.parseLink(str) ?: return null
        if (link.host.isEmpty()) return null
        val config = ProfileItem.create(EConfigType.DNSTT)
        config.remarks = link.remarks
        config.server =
            SingBoxFmt.firstQueryValue(link.query, "domain").nullIfEmpty() ?: link.host
        config.serverPort = DnsTunnelFmt.PORT.toString()
        config.username =
            SingBoxFmt.firstQueryValue(link.query, "socks-user", "socks_user", "user")
        config.password = SingBoxFmt.firstQueryValue(
            link.query, "pubkey", "public_key", "public-key", "pk",
        ).nullIfEmpty() ?: SingBoxFmt.decode(link.rawUserInfo)
        config.singBoxExtra = SingBoxFmt.ExtraBuilder()
            .putString(
                "DnsResolvers",
                SingBoxFmt.normalizeList(
                    SingBoxFmt.firstQueryValue(link.query, "resolver", "resolvers"),
                ) ?: "auto",
            )
            .putBoolean("DnsSmartPool", DnsTunnelFmt.smartPoolFromQuery(link.query))
            .putString(
                "DnsSocksPassword",
                SingBoxFmt.firstQueryValue(link.query, "socks-password", "socks_password")
                    .nullIfEmpty(),
            )
            .putString(
                "DnsttRecordType",
                SingBoxFmt.firstQueryValue(link.query, "record-type", "record_type")
                    .nullIfEmpty()?.lowercase(),
            )
            .putString("DnsttUtls", SingBoxFmt.queryValue(link.query, "utls").nullIfEmpty())
            .putInt(
                "DnsttMtu",
                SingBoxFmt.queryValue(link.query, "mtu").toIntOrNull()?.takeIf { it > 0 },
            )
            .putDouble(
                "DnsttRps",
                SingBoxFmt.queryValue(link.query, "rps").toDoubleOrNull()?.takeIf { it > 0 },
            )
            .putBoolean(
                "DnsttCompat",
                if (SingBoxFmt.queryBool(link.query, "dnstt-compat", "dnstt_compat", "compat") == true) {
                    true
                } else {
                    null
                },
            )
            .build()
        return config
    }

    fun toUri(config: ProfileItem): String {
        val extra = SingBoxFmt.extraObject(config)
        val dicQuery = LinkedHashMap<String, String>()
        SingBoxFmt.addQuery(dicQuery, "pubkey", config.password)
        SingBoxFmt.addListQuery(dicQuery, "resolver", SingBoxFmt.extraString(extra, "DnsResolvers"))
        SingBoxFmt.addQuery(dicQuery, "record-type", SingBoxFmt.extraString(extra, "DnsttRecordType"))
        SingBoxFmt.addQuery(dicQuery, "utls", SingBoxFmt.extraString(extra, "DnsttUtls"))
        SingBoxFmt.extraInt(extra, "DnsttMtu")?.takeIf { it > 0 }?.let {
            dicQuery["mtu"] = it.toString()
        }
        SingBoxFmt.extraDouble(extra, "DnsttRps")?.takeIf { it > 0 }?.let {
            dicQuery["rps"] = formatDouble(it)
        }
        if (SingBoxFmt.extraBoolean(extra, "DnsttCompat") == true) {
            dicQuery["dnstt-compat"] = "1"
        }
        DnsTunnelFmt.addSmartPoolQuery(dicQuery, SingBoxFmt.extraBoolean(extra, "DnsSmartPool"))
        SingBoxFmt.addQuery(dicQuery, "socks-user", config.username)
        SingBoxFmt.addQuery(dicQuery, "socks-password", SingBoxFmt.extraString(extra, "DnsSocksPassword"))
        return DnsTunnelFmt.buildUriPart(config.server.orEmpty(), dicQuery, config)
    }

    internal fun formatDouble(value: Double): String =
        if (value == value.toLong().toDouble()) value.toLong().toString() else value.toString()
}
