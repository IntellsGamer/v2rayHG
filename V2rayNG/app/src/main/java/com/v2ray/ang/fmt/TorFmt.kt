package com.v2ray.ang.fmt

import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.fmt.SingBoxFmt.nullIfEmpty

/**
 * Tor share links. The embedded Tor client needs no server, so the
 * plain form is just tor://#name. Optional parameters: bridges
 * (comma-joined bridge lines, each percent-encoded),
 * transport_plugin, exit_nodes and executable_path.
 */
object TorFmt : FmtBase() {
    fun parse(str: String): ProfileItem? {
        val link = SingBoxFmt.parseLink(str) ?: return null
        val config = ProfileItem.create(EConfigType.TOR)
        config.remarks = SingBoxFmt.serverlessRemarks(link)
        config.server = ""
        config.serverPort = "0"
        config.singBoxExtra = SingBoxFmt.ExtraBuilder()
            .putString(
                "TorBridges",
                normalizeBridges(SingBoxFmt.firstQueryValue(link.query, "bridges", "bridge")),
            )
            .putString(
                "TorTransportPlugin",
                SingBoxFmt.firstQueryValue(link.query, "transport_plugin", "client_transport_plugin")
                    .nullIfEmpty(),
            )
            .putString(
                "TorExitNodes",
                SingBoxFmt.firstQueryValue(link.query, "exit_nodes", "exitnodes").nullIfEmpty(),
            )
            .putString(
                "TorExecutablePath",
                SingBoxFmt.queryValue(link.query, "executable_path").nullIfEmpty(),
            )
            .build()
        return config
    }

    fun toUri(config: ProfileItem): String {
        val extra = SingBoxFmt.extraObject(config)
        val dicQuery = LinkedHashMap<String, String>()
        // Bridge lines are stored newline-joined; in a link they are a
        // comma-joined list of percent-encoded lines.
        SingBoxFmt.addListQuery(
            dicQuery, "bridges",
            normalizeBridges(SingBoxFmt.extraString(extra, "TorBridges"))?.replace("\n", ","),
        )
        SingBoxFmt.addQuery(dicQuery, "transport_plugin", SingBoxFmt.extraString(extra, "TorTransportPlugin"))
        SingBoxFmt.addQuery(dicQuery, "exit_nodes", SingBoxFmt.extraString(extra, "TorExitNodes"))
        SingBoxFmt.addQuery(dicQuery, "executable_path", SingBoxFmt.extraString(extra, "TorExecutablePath"))
        return SingBoxFmt.buildUriPart("", dicQuery, config)
    }

    /**
     * Bridge lines as stored in a profile: one per line, trimmed,
     * empties dropped. A comma-joined link value is split the same
     * way; bridge lines contain spaces but no commas.
     */
    internal fun normalizeBridges(value: String?): String? {
        if (value.isNullOrEmpty()) return null
        val lines = value.split('\n', '\r', ',')
            .map { it.trim() }
            .filter { it.isNotEmpty() }
        return if (lines.isNotEmpty()) lines.joinToString("\n") else null
    }
}
