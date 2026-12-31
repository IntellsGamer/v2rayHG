package com.v2ray.ang.fmt

import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.fmt.SingBoxFmt.nullIfEmpty

/**
 * ShadowQUIC share links: sq://user:pass@host:port?sni=name
 * &congestion-control=bbr#name. The shadowquic:// spelling is read
 * too. The SNI becomes the outbound server_name; there is no TLS
 * object.
 */
object ShadowQuicFmt : FmtBase() {
    fun parse(str: String): ProfileItem? {
        val link = SingBoxFmt.parseLink(str) ?: return null
        if (link.host.isEmpty()) return null
        val config = ProfileItem.create(EConfigType.SHADOWQUIC)
        config.remarks = link.remarks
        config.server = link.host
        config.serverPort = (link.port ?: -1).toString()
        SingBoxFmt.parseUserInfo(link, config)
        config.sni = SingBoxFmt.queryValue(link.query, "sni").nullIfEmpty()
        config.alpn = SingBoxFmt.queryValue(link.query, "alpn").nullIfEmpty()
        config.singBoxExtra = SingBoxFmt.ExtraBuilder()
            .putString("CongestionControl", SingBoxFmt.firstQueryValue(link.query, "congestion-control", "congestion_control").nullIfEmpty())
            .build()
        return config
    }

    fun toUri(config: ProfileItem): String {
        val extra = SingBoxFmt.extraObject(config)
        val dicQuery = LinkedHashMap<String, String>()
        SingBoxFmt.addQuery(dicQuery, "sni", config.sni)
        SingBoxFmt.addQuery(dicQuery, "alpn", config.alpn)
        SingBoxFmt.addQuery(dicQuery, "congestion-control", SingBoxFmt.extraString(extra, "CongestionControl"))
        return SingBoxFmt.buildUriPart(
            SingBoxFmt.authority(SingBoxFmt.buildUserInfo(config), config),
            dicQuery, config,
        )
    }
}
