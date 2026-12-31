package com.v2ray.ang.fmt

import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.fmt.SingBoxFmt.nullIfEmpty

/**
 * Call tunnel share links. There is no standard call share link, so
 * this client reads and writes:
 * call://<platform>?join_link=<call link>&mode=dc#name
 * mode is the carrier for wbstream and bitrix (dc or video) and
 * blink's own mode value; other platforms ignore it. cookies,
 * read_buffer, max_buffered_amount, memory_limit and
 * credentials_path may follow as query parameters. The join link is
 * the tunnel key, so a call link is a secret.
 */
object CallFmt : FmtBase() {
    private val platforms = setOf("vk", "telemost", "dion", "wbstream", "bitrix", "blink")

    fun parse(str: String): ProfileItem? {
        val link = SingBoxFmt.parseLink(str) ?: return null
        val platform = normalizePlatform(
            SingBoxFmt.firstQueryValue(link.query, "platform").nullIfEmpty() ?: link.host,
        )
        val joinLink = SingBoxFmt.firstQueryValue(link.query, "join_link", "join", "link")
            .trim().nullIfEmpty()
        if (platform.isNullOrEmpty() || joinLink.isNullOrEmpty()) {
            return null
        }
        val config = ProfileItem.create(EConfigType.CALL)
        config.remarks = SingBoxFmt.serverlessRemarks(link)
        config.server = ""
        config.serverPort = "0"
        config.singBoxExtra = SingBoxFmt.ExtraBuilder()
            .putString("CallPlatform", platform)
            .putString("CallJoinLink", joinLink)
            .putString("CallMode", normalizeMode(SingBoxFmt.firstQueryValue(link.query, "mode")))
            .putString(
                "CallCookies",
                SingBoxFmt.firstQueryValue(link.query, "cookies", "cookie").trim().nullIfEmpty(),
            )
            .putInt(
                "CallReadBuffer",
                SingBoxFmt.firstQueryValue(link.query, "read_buffer").toIntOrNull(),
            )
            .putInt(
                "CallMaxBufferedAmount",
                SingBoxFmt.firstQueryValue(link.query, "max_buffered_amount").toIntOrNull(),
            )
            .putLong(
                "CallMemoryLimit",
                SingBoxFmt.firstQueryValue(link.query, "memory_limit").toLongOrNull(),
            )
            .putString(
                "CallCredentialsPath",
                SingBoxFmt.firstQueryValue(link.query, "credentials_path").trim().nullIfEmpty(),
            )
            .build()
        return config
    }

    fun toUri(config: ProfileItem): String {
        val extra = SingBoxFmt.extraObject(config)
        val dicQuery = LinkedHashMap<String, String>()
        SingBoxFmt.addQuery(dicQuery, "join_link", SingBoxFmt.extraString(extra, "CallJoinLink"))
        SingBoxFmt.addQuery(
            dicQuery, "mode",
            normalizeMode(SingBoxFmt.extraString(extra, "CallMode")),
        )
        SingBoxFmt.addQuery(dicQuery, "cookies", SingBoxFmt.extraString(extra, "CallCookies"))
        SingBoxFmt.extraInt(extra, "CallReadBuffer")?.let {
            dicQuery["read_buffer"] = it.toString()
        }
        SingBoxFmt.extraInt(extra, "CallMaxBufferedAmount")?.let {
            dicQuery["max_buffered_amount"] = it.toString()
        }
        SingBoxFmt.extraLong(extra, "CallMemoryLimit")?.let {
            dicQuery["memory_limit"] = it.toString()
        }
        SingBoxFmt.addQuery(
            dicQuery, "credentials_path",
            SingBoxFmt.extraString(extra, "CallCredentialsPath"),
        )
        return SingBoxFmt.buildUriPart(
            normalizePlatform(SingBoxFmt.extraString(extra, "CallPlatform")) ?: "",
            dicQuery, config,
        )
    }

    internal fun normalizePlatform(value: String?): String? {
        val platform = value?.trim()?.lowercase().nullIfEmpty()
        return if (platform != null && platform in platforms) platform else null
    }

    internal fun normalizeMode(value: String?): String? =
        value?.trim()?.lowercase().nullIfEmpty()
}
