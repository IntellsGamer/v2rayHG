package com.v2ray.ang.fmt

import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType

/**
 * Bond share links. There is no standard bond share link, so this
 * client reads and writes:
 * bond://?legs=<leg>;<leg>&download=30,70&upload=60,40&count=1,1#name
 * Each leg is a percent-encoded share link of another profile, or
 * the remarks of an existing profile. Legs are separated by ';'
 * because a leg link carries commas of its own. download/upload are
 * the per-leg percentages of each direction; without them the legs
 * split evenly.
 */
object BondFmt : FmtBase() {
    fun parse(str: String): ProfileItem? {
        val link = SingBoxFmt.parseLink(str) ?: return null
        val legs = splitLegs(
            SingBoxFmt.firstQueryValue(link.query, "legs", "leg").replace(';', '\n'),
        )
        if (legs.isEmpty()) return null
        val config = ProfileItem.create(EConfigType.BOND)
        config.remarks = SingBoxFmt.serverlessRemarks(link)
        config.server = ""
        config.serverPort = "0"
        config.singBoxExtra = SingBoxFmt.ExtraBuilder()
            .putString("BondLegs", legs.joinToString("\n"))
            .putString(
                "BondDownloadRatios",
                normalizeRatios(
                    SingBoxFmt.firstQueryValue(
                        link.query, "download", "download_ratio", "download_ratios",
                    ),
                ),
            )
            .putString(
                "BondUploadRatios",
                normalizeRatios(
                    SingBoxFmt.firstQueryValue(
                        link.query, "upload", "upload_ratio", "upload_ratios",
                    ),
                ),
            )
            .putString(
                "BondCounts",
                normalizeRatios(SingBoxFmt.firstQueryValue(link.query, "count", "counts")),
            )
            .build()
        return config
    }

    fun toUri(config: ProfileItem): String {
        val extra = SingBoxFmt.extraObject(config)
        val legs = splitLegs(SingBoxFmt.extraString(extra, "BondLegs"))
        val dicQuery = LinkedHashMap<String, String>()
        if (legs.isNotEmpty()) {
            // Legs are encoded individually so the ';' separators and
            // the commas of the ratio lists stay literal.
            dicQuery["legs"] = legs.joinToString(";") { SingBoxFmt.encode(it) }
        }
        normalizeRatios(SingBoxFmt.extraString(extra, "BondDownloadRatios"))?.let {
            dicQuery["download"] = it
        }
        normalizeRatios(SingBoxFmt.extraString(extra, "BondUploadRatios"))?.let {
            dicQuery["upload"] = it
        }
        normalizeRatios(SingBoxFmt.extraString(extra, "BondCounts"))?.let {
            dicQuery["count"] = it
        }
        return SingBoxFmt.buildUriPart("", dicQuery, config)
    }

    /**
     * Legs as stored in a profile: one per line, trimmed, empties
     * dropped. A leg is a share link (it contains "://") or the
     * remarks of an existing profile.
     */
    internal fun splitLegs(value: String?): List<String> {
        if (value.isNullOrEmpty()) return emptyList()
        return value.split('\n', '\r')
            .map { it.trim() }
            .filter { it.isNotEmpty() }
    }

    /** A comma-joined list of whole numbers, or null when invalid. */
    internal fun normalizeRatios(value: String?): String? {
        val normalized = SingBoxFmt.normalizeList(value) ?: return null
        val numbers = mutableListOf<Int>()
        for (entry in normalized.split(',')) {
            numbers.add(entry.toIntOrNull() ?: return null)
        }
        return numbers.joinToString(",")
    }
}
