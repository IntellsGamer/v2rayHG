package com.v2ray.ang.fmt

import com.v2ray.ang.AppConfig
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.fmt.SingBoxFmt.nullIfEmpty

/**
 * Juicity share links: juicity://<uuid>:pass@host:port?sni=name
 * &allow-insecure=1&pinned-certchain-sha256=hash#name. ALPN defaults
 * to h3 and is only written out when different.
 */
object JuicityFmt : FmtBase() {
    fun parse(str: String): ProfileItem? {
        val link = SingBoxFmt.parseLink(str) ?: return null
        if (link.host.isEmpty()) return null
        val config = ProfileItem.create(EConfigType.JUICITY)
        config.remarks = link.remarks
        config.server = link.host
        config.serverPort = (link.port ?: -1).toString()
        config.security = AppConfig.TLS
        // The username is the UUID.
        SingBoxFmt.parseUserInfo(link, config)
        config.sni = SingBoxFmt.queryValue(link.query, "sni").nullIfEmpty()
        config.alpn = SingBoxFmt.queryValue(link.query, "alpn").nullIfEmpty() ?: "h3"
        if (SingBoxFmt.queryBool(link.query, "allow-insecure", "allow_insecure", "insecure") == true) {
            config.insecure = true
        }
        config.singBoxExtra = SingBoxFmt.ExtraBuilder()
            .putString("CongestionControl", SingBoxFmt.firstQueryValue(link.query, "congestion-control", "congestion_control").nullIfEmpty())
            .putString("JuicityPinnedCertSha", SingBoxFmt.firstQueryValue(link.query, "pinned-certchain-sha256", "pinned_certchain_sha256").nullIfEmpty())
            .build()
        return config
    }

    fun toUri(config: ProfileItem): String {
        val extra = SingBoxFmt.extraObject(config)
        val dicQuery = LinkedHashMap<String, String>()
        SingBoxFmt.addQuery(dicQuery, "sni", config.sni)
        if (!config.alpn.isNullOrEmpty() && config.alpn != "h3") {
            SingBoxFmt.addQuery(dicQuery, "alpn", config.alpn)
        }
        SingBoxFmt.addQuery(dicQuery, "congestion-control", SingBoxFmt.extraString(extra, "CongestionControl"))
        if (config.insecure == true) {
            dicQuery["allow-insecure"] = "1"
        }
        SingBoxFmt.addQuery(dicQuery, "pinned-certchain-sha256", SingBoxFmt.extraString(extra, "JuicityPinnedCertSha"))
        return SingBoxFmt.buildUriPart(
            SingBoxFmt.authority(SingBoxFmt.buildUserInfo(config), config),
            dicQuery, config,
        )
    }
}
