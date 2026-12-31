package com.v2ray.ang.fmt

import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.fmt.SingBoxFmt.nullIfEmpty

/**
 * Mieru share links: mierus://user:pass@host:port?protocol=TCP
 * &multiplexing=MULTIPLEXING_LOW&handshake-mode=HANDSHAKE_STANDARD
 * &port-range=8964-8970#name. The mieru:// spelling is read too, and
 * standard links may carry the port only in the query.
 */
object MieruFmt : FmtBase() {
    fun parse(str: String): ProfileItem? {
        val link = SingBoxFmt.parseLink(str) ?: return null
        if (link.host.isEmpty()) return null
        val config = ProfileItem.create(EConfigType.MIERU)
        config.remarks = link.remarks
        config.server = link.host
        config.serverPort = (link.port ?: -1).toString()
        SingBoxFmt.parseUserInfo(link, config)
        // The query port wins when both are present.
        SingBoxFmt.queryValue(link.query, "port").toIntOrNull()?.takeIf { it > 0 }?.let {
            config.serverPort = it.toString()
        }
        config.singBoxExtra = SingBoxFmt.ExtraBuilder()
            .putString("MieruProtocol", SingBoxFmt.queryValue(link.query, "protocol").nullIfEmpty())
            .putString("MieruPortRange", SingBoxFmt.firstQueryValue(link.query, "port-range", "port_range", "portRange").nullIfEmpty())
            .putString("MieruMultiplexing", SingBoxFmt.queryValue(link.query, "multiplexing").nullIfEmpty())
            .putString("MieruHandshakeMode", SingBoxFmt.firstQueryValue(link.query, "handshake-mode", "handshake_mode").nullIfEmpty())
            .build()
        return config
    }

    fun toUri(config: ProfileItem): String {
        val extra = SingBoxFmt.extraObject(config)
        val dicQuery = LinkedHashMap<String, String>()
        dicQuery["port"] = SingBoxFmt.portOf(config).toString()
        SingBoxFmt.addQuery(dicQuery, "protocol", SingBoxFmt.extraString(extra, "MieruProtocol"))
        SingBoxFmt.addQuery(dicQuery, "multiplexing", SingBoxFmt.extraString(extra, "MieruMultiplexing"))
        SingBoxFmt.addQuery(dicQuery, "handshake-mode", SingBoxFmt.extraString(extra, "MieruHandshakeMode"))
        SingBoxFmt.addQuery(dicQuery, "port-range", SingBoxFmt.extraString(extra, "MieruPortRange"))
        return SingBoxFmt.buildUriPart(
            SingBoxFmt.authority(SingBoxFmt.buildUserInfo(config), config),
            dicQuery, config,
        )
    }
}
