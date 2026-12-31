package com.v2ray.ang.fmt

import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.fmt.SingBoxFmt.nullIfEmpty

/**
 * Psiphon share links. Psiphon has no server of the user's own; the
 * host part carries the egress region, or "auto" when Psiphon picks
 * the exit country itself: psiphon://auto#name,
 * psiphon://DE?protocol_mode=cdn#name. Optional parameters:
 * egress_region (also region/country, overrides the host),
 * protocol_mode (auto/direct/cdn/inproxy), sponsor_id,
 * propagation_channel_id and config (a base64 Psiphon config).
 */
object PsiphonFmt : FmtBase() {
    private val protocolModes = setOf("auto", "direct", "cdn", "inproxy")

    fun parse(str: String): ProfileItem? {
        val link = SingBoxFmt.parseLink(str) ?: return null
        val region = SingBoxFmt.firstQueryValue(link.query, "egress_region", "region", "country")
            .nullIfEmpty() ?: normalizeRegion(link.host)
        val config = ProfileItem.create(EConfigType.PSIPHON)
        config.remarks = SingBoxFmt.serverlessRemarks(link)
        config.server = ""
        config.serverPort = "0"
        config.singBoxExtra = SingBoxFmt.ExtraBuilder()
            .putString("PsiphonEgressRegion", normalizeRegion(region))
            .putString(
                "PsiphonProtocolMode",
                normalizeProtocolMode(
                    SingBoxFmt.firstQueryValue(link.query, "protocol_mode", "protocol"),
                ),
            )
            .putString("PsiphonSponsorId", SingBoxFmt.queryValue(link.query, "sponsor_id").nullIfEmpty())
            .putString(
                "PsiphonPropagationChannelId",
                SingBoxFmt.queryValue(link.query, "propagation_channel_id").nullIfEmpty(),
            )
            .putString("PsiphonConfig", SingBoxFmt.queryValue(link.query, "config").nullIfEmpty())
            .build()
        return config
    }

    fun toUri(config: ProfileItem): String {
        val extra = SingBoxFmt.extraObject(config)
        val dicQuery = LinkedHashMap<String, String>()
        val protocolMode =
            normalizeProtocolMode(SingBoxFmt.extraString(extra, "PsiphonProtocolMode"))
        if (!protocolMode.isNullOrEmpty() && protocolMode != "auto") {
            dicQuery["protocol_mode"] = protocolMode
        }
        SingBoxFmt.addQuery(dicQuery, "sponsor_id", SingBoxFmt.extraString(extra, "PsiphonSponsorId"))
        SingBoxFmt.addQuery(
            dicQuery, "propagation_channel_id",
            SingBoxFmt.extraString(extra, "PsiphonPropagationChannelId"),
        )
        SingBoxFmt.addQuery(dicQuery, "config", SingBoxFmt.extraString(extra, "PsiphonConfig"))
        val authority =
            normalizeRegion(SingBoxFmt.extraString(extra, "PsiphonEgressRegion")) ?: "auto"
        return SingBoxFmt.buildUriPart(authority, dicQuery, config)
    }

    /** A two-letter egress region in upper case, or null. */
    internal fun normalizeRegion(value: String?): String? {
        val region = value?.trim()?.uppercase()
        return if (region != null && region.length == 2 && region.all { it in 'A'..'Z' }) {
            region
        } else {
            null
        }
    }

    internal fun normalizeProtocolMode(value: String?): String? {
        val mode = value?.trim()?.lowercase()
        return if (!mode.isNullOrEmpty() && mode in protocolModes) mode else null
    }
}
