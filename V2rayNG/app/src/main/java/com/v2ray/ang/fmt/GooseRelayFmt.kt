package com.v2ray.ang.fmt

import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType

/**
 * GooseRelay share links: gooserelay://<tunnel-key>@<google-front>
 * ?script=id1,id2&sni=www.google.com#name. The Google front address
 * may be left out (empty authority), in which case the core uses its
 * default; it may also ride in a google_host parameter, and the key
 * in a key/tunnel_key parameter. Script entries may be Apps Script
 * deployment URLs; only the deployment ID is kept.
 */
object GooseRelayFmt : FmtBase() {
    fun parse(str: String): ProfileItem? {
        val link = SingBoxFmt.parseLink(str) ?: return null
        var address = link.host
        var port = link.port?.takeIf { it > 0 } ?: 443
        if (address.isEmpty()) {
            address = SingBoxFmt.queryValue(link.query, "google_host").trim()
            // google_host may carry its own port when the authority has none.
            val hostPort = address.split(":", limit = 2)
            if (hostPort.size == 2) {
                hostPort[1].toIntOrNull()?.takeIf { it > 0 }?.let { googlePort ->
                    address = hostPort[0]
                    if ((link.port ?: 0) <= 0) {
                        port = googlePort
                    }
                }
            }
        }
        val config = ProfileItem.create(EConfigType.GOOSERELAY)
        config.remarks = link.remarks
        config.server = address
        config.serverPort = port.toString()
        // The tunnel key is the whole userinfo.
        config.password = SingBoxFmt.decode(link.rawUserInfo)
        if (config.password.isNullOrEmpty()) {
            config.password = SingBoxFmt.firstQueryValue(link.query, "key", "tunnel_key")
        }
        config.singBoxExtra = SingBoxFmt.ExtraBuilder()
            .putString(
                "GooseScriptKeys",
                normalizeList(
                    SingBoxFmt.firstQueryValue(link.query, "script", "script_keys"),
                    extractScriptIds = true,
                ),
            )
            .putString(
                "GooseSni",
                normalizeList(SingBoxFmt.queryValue(link.query, "sni"), extractScriptIds = false),
            )
            .build()
        return config
    }

    fun toUri(config: ProfileItem): String {
        val extra = SingBoxFmt.extraObject(config)
        val dicQuery = LinkedHashMap<String, String>()
        SingBoxFmt.addListQuery(dicQuery, "script", SingBoxFmt.extraString(extra, "GooseScriptKeys"))
        SingBoxFmt.addListQuery(dicQuery, "sni", SingBoxFmt.extraString(extra, "GooseSni"))
        val encodedKey = SingBoxFmt.encode(config.password ?: "")
        return if (!config.server.isNullOrEmpty()) {
            val port = SingBoxFmt.portOf(config).takeIf { it > 0 } ?: 443
            SingBoxFmt.buildUriPart(
                "$encodedKey@${SingBoxFmt.ipv6Host(config.server.orEmpty())}:$port",
                dicQuery, config,
            )
        } else {
            // No Google front address: the link keeps the empty authority.
            SingBoxFmt.buildUriPart("$encodedKey@", dicQuery, config)
        }
    }

    internal fun normalizeList(value: String?, extractScriptIds: Boolean): String? {
        if (value.isNullOrEmpty()) return null
        val entries = value.split(Regex("[,;\\s]+"))
            .map { it.trim() }
            .map { if (extractScriptIds) extractScriptId(it) else it }
            .filter { it.isNotEmpty() }
        return if (entries.isNotEmpty()) entries.joinToString(",") else null
    }

    private fun extractScriptId(entry: String): String {
        val marker = "/macros/s/"
        val start = entry.indexOf(marker, ignoreCase = true)
        if (start < 0) return entry
        val rest = entry.substring(start + marker.length)
        val end = rest.indexOf('/')
        return if (end >= 0) rest.substring(0, end) else rest
    }
}
