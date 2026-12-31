package com.v2ray.ang.fmt

import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.fmt.SingBoxFmt.nullIfEmpty

/**
 * TUIC share links: tuic://<uuid>:pass@host:port?sni=name
 * &alpn=h3&allow_insecure=1&congestion_control=bbr#name.
 */
object TuicFmt : FmtBase() {
    fun parse(str: String): ProfileItem? {
        val link = SingBoxFmt.parseLink(str) ?: return null
        if (link.host.isEmpty()) return null
        val config = ProfileItem.create(EConfigType.TUIC)
        config.server = link.host
        config.serverPort = (link.port ?: -1).toString()
        config.remarks = link.remarks
        // Desktop TUIC decodes the whole userinfo, then splits it.
        val userInfo = SingBoxFmt.decode(link.rawUserInfo)
        val parts = userInfo.split(":", limit = 2)
        if (parts.size == 2) {
            config.username = parts[0]
            config.password = parts[1]
        }
        SingBoxFmt.resolveTransportQuery(config, link.query)
        if (SingBoxFmt.queryValue(link.query, "allow_insecure") == "1") {
            config.insecure = true
        }
        config.singBoxExtra = SingBoxFmt.ExtraBuilder()
            .putString(
                "CongestionControl",
                SingBoxFmt.queryValue(link.query, "congestion_control").nullIfEmpty(),
            )
            .build()
        return config
    }

    fun toUri(config: ProfileItem): String {
        val dicQuery = LinkedHashMap<String, String>()
        SingBoxFmt.addQuery(dicQuery, "sni", config.sni)
        SingBoxFmt.addQuery(dicQuery, "alpn", config.alpn)
        if (config.insecure == true) {
            dicQuery["allow_insecure"] = "1"
        }
        SingBoxFmt.addQuery(
            dicQuery, "congestion_control",
            SingBoxFmt.extraString(config, "CongestionControl"),
        )
        // The userinfo is encoded as one piece, as the desktop writer does.
        val userInfo = SingBoxFmt.encode("${config.username ?: ""}:${config.password ?: ""}")
        return SingBoxFmt.buildUriPart(
            SingBoxFmt.authority(userInfo, config),
            dicQuery, config,
        )
    }
}
