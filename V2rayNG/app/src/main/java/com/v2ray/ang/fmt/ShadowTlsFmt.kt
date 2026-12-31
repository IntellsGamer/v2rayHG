package com.v2ray.ang.fmt

import com.v2ray.ang.AppConfig
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.fmt.SingBoxFmt.nullIfEmpty

/**
 * ShadowTLS share links. There is no standard link format, so this
 * client reads and writes shadowtls://<shadowtls-password>@host:port
 * ?version=3&sni=example.com&inner-method=2022-blake3-aes-128-gcm
 * &inner-password=<inner-password>#name. The inner parameters
 * describe the Shadowsocks outbound over the ShadowTLS connection.
 * On import, method/ss-method and ss-password are aliases, and an
 * inner=<ss:// link> parameter is read for method and password.
 */
object ShadowTlsFmt : FmtBase() {
    const val DEFAULT_INNER_METHOD = "2022-blake3-aes-128-gcm"

    fun parse(str: String): ProfileItem? {
        val link = SingBoxFmt.parseLink(str) ?: return null
        if (link.host.isEmpty()) return null
        val config = ProfileItem.create(EConfigType.SHADOWTLS)
        config.remarks = link.remarks
        config.server = link.host
        config.serverPort = (link.port?.takeIf { it > 0 } ?: 443).toString()
        config.security = AppConfig.TLS
        // The ShadowTLS password is the whole userinfo.
        config.password = SingBoxFmt.decode(link.rawUserInfo)
        config.sni = SingBoxFmt.queryValue(link.query, "sni").nullIfEmpty()
        config.fingerPrint =
            SingBoxFmt.firstQueryValue(link.query, "fp", "fingerprint").nullIfEmpty()
        if (SingBoxFmt.queryBool(link.query, "allow-insecure", "allow_insecure", "insecure") == true) {
            config.insecure = true
        }
        // Links without a version use version 3; an unsupported version
        // is kept as-is so validation fails instead of changing it.
        val version = SingBoxFmt.queryValue(link.query, "version").toIntOrNull() ?: 3
        var innerMethod = SingBoxFmt.firstQueryValue(
            link.query, "inner-method", "inner_method", "ss-method", "method",
        )
        var innerPassword = SingBoxFmt.firstQueryValue(
            link.query, "inner-password", "inner_password", "ss-password", "ss_password",
        )
        val innerLink = SingBoxFmt.queryValue(link.query, "inner")
        if (innerLink.isNotEmpty()) {
            ShadowsocksFmt.parse(innerLink)?.let { inner ->
                if (innerMethod.isEmpty()) {
                    innerMethod = inner.method ?: ""
                }
                if (innerPassword.isEmpty()) {
                    innerPassword = inner.password ?: ""
                }
            }
        }
        config.singBoxExtra = SingBoxFmt.ExtraBuilder()
            .putInt("ShadowTlsVersion", version)
            .putString("ShadowTlsInnerMethod", innerMethod.nullIfEmpty() ?: DEFAULT_INNER_METHOD)
            .putString("ShadowTlsInnerPassword", innerPassword.nullIfEmpty())
            .build()
        return config
    }

    fun toUri(config: ProfileItem): String {
        val extra = SingBoxFmt.extraObject(config)
        val dicQuery = LinkedHashMap<String, String>()
        dicQuery["version"] = (SingBoxFmt.extraInt(extra, "ShadowTlsVersion") ?: 3).toString()
        SingBoxFmt.addQuery(dicQuery, "sni", config.sni)
        SingBoxFmt.addQuery(dicQuery, "fp", config.fingerPrint)
        if (config.insecure == true) {
            dicQuery["allow-insecure"] = "1"
        }
        SingBoxFmt.addQuery(
            dicQuery, "inner-method",
            SingBoxFmt.extraString(extra, "ShadowTlsInnerMethod") ?: DEFAULT_INNER_METHOD,
        )
        SingBoxFmt.addQuery(
            dicQuery, "inner-password",
            SingBoxFmt.extraString(extra, "ShadowTlsInnerPassword"),
        )
        return SingBoxFmt.buildUriPart(
            SingBoxFmt.authority(SingBoxFmt.encode(config.password ?: ""), config),
            dicQuery, config,
        )
    }
}
