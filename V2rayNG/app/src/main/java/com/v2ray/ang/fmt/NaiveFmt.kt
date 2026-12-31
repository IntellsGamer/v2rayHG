package com.v2ray.ang.fmt

import com.v2ray.ang.AppConfig
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType

/**
 * NaiveProxy share links: naive+https://user:pass@host:port#name
 * and naive+quic://… for QUIC; the plain naive:// spelling is read
 * too. Export writes the naive+https/naive+quic scheme, so
 * [scheme] picks the prefix share code must use instead of the
 * profile type's recorded naive:// scheme. The port defaults to
 * 443; an explicit ":0" stays 0.
 */
object NaiveFmt : FmtBase() {
    fun parse(str: String): ProfileItem? {
        val link = SingBoxFmt.parseLink(str) ?: return null
        if (link.host.isEmpty()) return null
        val config = ProfileItem.create(EConfigType.NAIVE)
        config.remarks = link.remarks
        config.server = link.host
        config.serverPort = (link.port ?: 443).toString()
        // Split before decoding: export percent-encodes a ':' inside
        // the username or password. A userinfo without ':' is the
        // password alone.
        val raw = link.rawUserInfo
        val colon = raw.indexOf(':')
        if (colon >= 0) {
            config.username = SingBoxFmt.decode(raw.substring(0, colon))
            config.password = SingBoxFmt.decode(raw.substring(colon + 1))
        } else {
            config.username = ""
            config.password = SingBoxFmt.decode(raw)
        }
        SingBoxFmt.resolveTransportQuery(config, link.query)
        val insecureConcurrency =
            SingBoxFmt.queryValue(link.query, "insecure-concurrency").toIntOrNull() ?: 0
        config.singBoxExtra = SingBoxFmt.ExtraBuilder()
            .putBoolean("NaiveQuic", if (link.scheme.contains("quic")) true else null)
            .putInt(
                "InsecureConcurrency",
                if (insecureConcurrency > 0) insecureConcurrency else null,
            )
            .build()
        return config
    }

    /** The scheme an exported link carries for this profile. */
    fun scheme(config: ProfileItem): String =
        if (SingBoxFmt.extraBoolean(SingBoxFmt.extraObject(config), "NaiveQuic") == true) {
            AppConfig.NAIVE_QUIC
        } else {
            AppConfig.NAIVE_HTTPS
        }

    fun toUri(config: ProfileItem): String {
        val dicQuery = LinkedHashMap<String, String>()
        SingBoxFmt.buildTransportQuery(config, "none", dicQuery)
        val extra = SingBoxFmt.extraObject(config)
        SingBoxFmt.extraInt(extra, "InsecureConcurrency")?.takeIf { it > 0 }?.let {
            dicQuery["insecure-concurrency"] = it.toString()
        }
        val userInfo = if (!config.username.isNullOrEmpty()) {
            "${SingBoxFmt.encode(config.username.orEmpty())}:${SingBoxFmt.encode(config.password ?: "")}"
        } else {
            SingBoxFmt.encode(config.password ?: "")
        }
        return SingBoxFmt.buildUriPart(
            SingBoxFmt.authority(userInfo, config),
            dicQuery, config,
        )
    }
}
