package com.v2ray.ang.fmt

import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.fmt.SingBoxFmt.nullIfEmpty

/**
 * Snell share links: snell://<psk>@host:port?version=4&obfs=http
 * &obfs-host=cdn.example#name. Links without a version use the
 * classic protocol version 4; version 6 links carry version=6 with
 * mode/userkey/reuse. An unsupported version is kept as-is.
 */
object SnellFmt : FmtBase() {
    fun parse(str: String): ProfileItem? {
        val link = SingBoxFmt.parseLink(str) ?: return null
        if (link.host.isEmpty()) return null
        val config = ProfileItem.create(EConfigType.SNELL)
        config.remarks = link.remarks
        config.server = link.host
        config.serverPort = (link.port ?: -1).toString()
        // The pre-shared key is the whole userinfo.
        config.password = SingBoxFmt.decode(link.rawUserInfo)
        config.sni = SingBoxFmt.queryValue(link.query, "sni").nullIfEmpty()
        config.singBoxExtra = SingBoxFmt.ExtraBuilder()
            .putInt("SnellVersion", SingBoxFmt.queryValue(link.query, "version").toIntOrNull() ?: 4)
            .putString("SnellObfsMode", SingBoxFmt.firstQueryValue(link.query, "obfs", "obfs_mode").nullIfEmpty())
            .putString("SnellObfsHost", SingBoxFmt.firstQueryValue(link.query, "obfs-host", "obfs_host").nullIfEmpty())
            .putString("SnellUserKey", SingBoxFmt.firstQueryValue(link.query, "userkey", "user-key").nullIfEmpty())
            .putBoolean("SnellReuse", SingBoxFmt.queryBool(link.query, "reuse"))
            .putString("SnellMode", SingBoxFmt.queryValue(link.query, "mode").nullIfEmpty())
            .build()
        return config
    }

    fun toUri(config: ProfileItem): String {
        val extra = SingBoxFmt.extraObject(config)
        val dicQuery = LinkedHashMap<String, String>()
        dicQuery["version"] = (SingBoxFmt.extraInt(extra, "SnellVersion") ?: 4).toString()
        SingBoxFmt.addQuery(dicQuery, "obfs", SingBoxFmt.extraString(extra, "SnellObfsMode"))
        SingBoxFmt.addQuery(dicQuery, "obfs-host", SingBoxFmt.extraString(extra, "SnellObfsHost"))
        SingBoxFmt.addQuery(dicQuery, "userkey", SingBoxFmt.extraString(extra, "SnellUserKey"))
        SingBoxFmt.extraBoolean(extra, "SnellReuse")?.let {
            dicQuery["reuse"] = if (it) "1" else "0"
        }
        SingBoxFmt.addQuery(dicQuery, "mode", SingBoxFmt.extraString(extra, "SnellMode"))
        SingBoxFmt.addQuery(dicQuery, "sni", config.sni)
        return SingBoxFmt.buildUriPart(
            SingBoxFmt.authority(SingBoxFmt.encode(config.password ?: ""), config),
            dicQuery, config,
        )
    }
}
