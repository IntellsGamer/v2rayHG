package com.v2ray.ang.fmt

import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType

/**
 * AnyTLS share links: anytls://<password>@host:port?sni=name
 * &insecure=1#name. The port defaults to 443; an explicit ":0"
 * stays 0.
 */
object AnytlsFmt : FmtBase() {
    fun parse(str: String): ProfileItem? {
        val link = SingBoxFmt.parseLink(str) ?: return null
        if (link.host.isEmpty()) return null
        val config = ProfileItem.create(EConfigType.ANYTLS)
        config.remarks = link.remarks
        config.server = link.host
        config.serverPort = (link.port ?: 443).toString()
        config.password = SingBoxFmt.decode(link.rawUserInfo)
        SingBoxFmt.resolveTransportQuery(config, link.query)
        if (SingBoxFmt.queryValue(link.query, "insecure") == "1") {
            config.insecure = true
        }
        return config
    }

    fun toUri(config: ProfileItem): String {
        val dicQuery = LinkedHashMap<String, String>()
        if (config.insecure == true) {
            dicQuery["insecure"] = "1"
        }
        SingBoxFmt.buildTransportQuery(config, "none", dicQuery)
        return SingBoxFmt.buildUriPart(
            SingBoxFmt.authority(SingBoxFmt.encode(config.password ?: ""), config),
            dicQuery, config,
        )
    }
}
