package com.v2ray.ang.fmt

import com.v2ray.ang.AppConfig
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.fmt.SingBoxFmt.nullIfEmpty

/**
 * TrustTunnel share links: trusttunnel://user:pass@host:port
 * ?sni=name&quic=1&congestion-control=cubic#name.
 */
object TrustTunnelFmt : FmtBase() {
    fun parse(str: String): ProfileItem? {
        val link = SingBoxFmt.parseLink(str) ?: return null
        if (link.host.isEmpty()) return null
        val config = ProfileItem.create(EConfigType.TRUSTTUNNEL)
        config.remarks = link.remarks
        config.server = link.host
        config.serverPort = (link.port ?: -1).toString()
        config.security = AppConfig.TLS
        SingBoxFmt.parseUserInfo(link, config)
        config.sni = SingBoxFmt.queryValue(link.query, "sni").nullIfEmpty()
        config.alpn = SingBoxFmt.queryValue(link.query, "alpn").nullIfEmpty()
        if (SingBoxFmt.queryBool(link.query, "insecure", "allow-insecure", "allow_insecure") == true) {
            config.insecure = true
        }
        config.singBoxExtra = SingBoxFmt.ExtraBuilder()
            .putBoolean("TrustTunnelQuic", SingBoxFmt.queryBool(link.query, "quic"))
            .putString("CongestionControl", SingBoxFmt.firstQueryValue(link.query, "congestion-control", "congestion_control").nullIfEmpty())
            .build()
        return config
    }

    fun toUri(config: ProfileItem): String {
        val extra = SingBoxFmt.extraObject(config)
        val dicQuery = LinkedHashMap<String, String>()
        SingBoxFmt.addQuery(dicQuery, "sni", config.sni)
        SingBoxFmt.addQuery(dicQuery, "alpn", config.alpn)
        SingBoxFmt.extraBoolean(extra, "TrustTunnelQuic")?.let {
            dicQuery["quic"] = if (it) "1" else "0"
        }
        SingBoxFmt.addQuery(dicQuery, "congestion-control", SingBoxFmt.extraString(extra, "CongestionControl"))
        if (config.insecure == true) {
            dicQuery["insecure"] = "1"
        }
        return SingBoxFmt.buildUriPart(
            SingBoxFmt.authority(SingBoxFmt.buildUserInfo(config), config),
            dicQuery, config,
        )
    }
}
