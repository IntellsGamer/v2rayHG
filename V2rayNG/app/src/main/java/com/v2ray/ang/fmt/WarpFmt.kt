package com.v2ray.ang.fmt

import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.fmt.SingBoxFmt.nullIfEmpty

/**
 * WARP share links, in the form other clients write:
 * warp://License@IP:port?ifp=n1-n2&ifps=s1-s2&ifpd=d1-d2&ifpm=mode
 * #name. The license (a WARP+ key) is the userinfo and may be left
 * out. The host is a custom Cloudflare endpoint address, or
 * auto/auto4/auto6. ifp/ifps/ifpd are the fake-packet noise count,
 * size and delay ranges, ifpm the noise mode. Optional parameters:
 * mode (auto/wg/awg/masque), mtu, scanner=1 and vhttp (auto/h3/h2).
 * A "&&detour=warp://..." chain cannot fit one profile; the outer
 * link is imported and the detour dropped.
 */
object WarpFmt : FmtBase() {
    private val noiseModes = setOf(
        "m4", "random", "quic", "quic-mimic", "dns", "dns-cloudflare", "sip", "stun",
    )
    private val vhttpModes = setOf("auto", "h3", "h2")

    fun parse(str: String): ProfileItem? {
        val link = SingBoxFmt.parseLink(str) ?: return null
        var address = link.host
        var port = link.port?.takeIf { it > 0 } ?: 0

        // endpoint=1.2.3.4:2408 as an alternative to the host part.
        val endpoint = SingBoxFmt.queryValue(link.query, "endpoint").trim()
        if (endpoint.isNotEmpty() && isAutoAddress(address)) {
            val hostPort = splitHostPort(endpoint)
            address = hostPort.first
            if (port <= 0) {
                port = hostPort.second
            }
        }
        if (address.equals("auto", ignoreCase = true)) {
            address = ""
        }

        val config = ProfileItem.create(EConfigType.WARP)
        config.remarks = SingBoxFmt.serverlessRemarks(link)
        config.server = address
        config.serverPort = port.toString()
        config.singBoxExtra = SingBoxFmt.ExtraBuilder()
            .putString(
                "WarpLicense",
                SingBoxFmt.decode(link.rawUserInfo).nullIfEmpty()
                    ?: SingBoxFmt.queryValue(link.query, "license").nullIfEmpty(),
            )
            .putString(
                "WarpMode",
                normalizeMode(SingBoxFmt.firstQueryValue(link.query, "mode", "tunnel")),
            )
            .putInt(
                "WarpMtu",
                SingBoxFmt.queryValue(link.query, "mtu").toIntOrNull()?.takeIf { it > 0 },
            )
            .putString("WarpNoiseCount", normalizeRange(SingBoxFmt.queryValue(link.query, "ifp")))
            .putString("WarpNoiseSize", normalizeRange(SingBoxFmt.queryValue(link.query, "ifps")))
            .putString("WarpNoiseDelay", normalizeRange(SingBoxFmt.queryValue(link.query, "ifpd")))
            .putString(
                "WarpNoiseMode",
                normalizeNoiseMode(SingBoxFmt.queryValue(link.query, "ifpm")),
            )
            .putBoolean(
                "WarpScanner",
                if (SingBoxFmt.queryBool(link.query, "scanner", "scan") == true) true else null,
            )
            .putString(
                "WarpVhttp",
                normalizeVhttp(SingBoxFmt.firstQueryValue(link.query, "vhttp", "transport")),
            )
            .build()
        return config
    }

    fun toUri(config: ProfileItem): String {
        val extra = SingBoxFmt.extraObject(config)
        val dicQuery = LinkedHashMap<String, String>()
        SingBoxFmt.addQuery(dicQuery, "ifp", normalizeRange(SingBoxFmt.extraString(extra, "WarpNoiseCount")))
        SingBoxFmt.addQuery(dicQuery, "ifps", normalizeRange(SingBoxFmt.extraString(extra, "WarpNoiseSize")))
        SingBoxFmt.addQuery(dicQuery, "ifpd", normalizeRange(SingBoxFmt.extraString(extra, "WarpNoiseDelay")))
        SingBoxFmt.addQuery(dicQuery, "ifpm", normalizeNoiseMode(SingBoxFmt.extraString(extra, "WarpNoiseMode")))
        SingBoxFmt.addQuery(dicQuery, "mode", normalizeMode(SingBoxFmt.extraString(extra, "WarpMode")))
        SingBoxFmt.extraInt(extra, "WarpMtu")?.takeIf { it > 0 }?.let {
            dicQuery["mtu"] = it.toString()
        }
        if (SingBoxFmt.extraBoolean(extra, "WarpScanner") == true) {
            dicQuery["scanner"] = "1"
        }
        val vhttp = normalizeVhttp(SingBoxFmt.extraString(extra, "WarpVhttp"))
        if (!vhttp.isNullOrEmpty() && vhttp != "auto") {
            dicQuery["vhttp"] = vhttp
        }

        val address = config.server?.trim() ?: ""
        var authority = if (address.isEmpty()) "auto" else SingBoxFmt.ipv6Host(address)
        val port = SingBoxFmt.portOf(config)
        if (port > 0 && !isAutoAddress(address)) {
            authority = "$authority:$port"
        }
        val license = SingBoxFmt.extraString(extra, "WarpLicense")
        if (!license.isNullOrEmpty()) {
            authority = "${SingBoxFmt.encode(license)}@$authority"
        }
        return SingBoxFmt.buildUriPart(authority, dicQuery, config)
    }

    internal fun isAutoAddress(address: String?): Boolean =
        address.isNullOrEmpty()
            || address.equals("auto", ignoreCase = true)
            || address.equals("auto4", ignoreCase = true)
            || address.equals("auto6", ignoreCase = true)

    internal fun normalizeMode(value: String?): String? =
        when (value?.trim()?.lowercase()) {
            "auto" -> "auto"
            "wg", "wireguard" -> "wg"
            "awg", "amneziawg" -> "awg"
            "masque" -> "masque"
            else -> null
        }

    /**
     * Noise modes of a warp:// link. Older links carry m1-m6 and
     * h.../g... modes; current cores treat those like the standard
     * m4 noise, so they are normalized to it.
     */
    internal fun normalizeNoiseMode(value: String?): String? {
        val mode = value?.trim()?.lowercase().nullIfEmpty() ?: return null
        if (mode in noiseModes) return mode
        if ((mode.length == 2 && mode[0] == 'm' && mode[1].isDigit())
            || mode.startsWith('h') || mode.startsWith('g')
        ) {
            return "m4"
        }
        return null
    }

    internal fun normalizeVhttp(value: String?): String? {
        val vhttp = value?.trim()?.lowercase()
        return if (!vhttp.isNullOrEmpty() && vhttp in vhttpModes) vhttp else null
    }

    /** A noise range as written in a link: "40" or "40-80". */
    internal fun normalizeRange(value: String?): String? {
        val range = value?.trim().nullIfEmpty() ?: return null
        val parts = range.split('-')
        if (parts.size > 2 || parts.any { part ->
                val number = part.trim().toIntOrNull()
                number == null || number < 0
            }
        ) {
            return null
        }
        return parts.joinToString("-") { it.trim() }
    }

    private fun splitHostPort(endpoint: String): Pair<String, Int> {
        if (endpoint.startsWith("[")) {
            val close = endpoint.indexOf(']')
            if (close > 0) {
                val address = endpoint.substring(1, close)
                val rest = endpoint.substring(close + 1)
                val port = if (rest.startsWith(":")) {
                    rest.substring(1).toIntOrNull()?.takeIf { it > 0 } ?: 0
                } else {
                    0
                }
                return address to port
            }
        }
        val split = endpoint.lastIndexOf(':')
        if (split > 0) {
            endpoint.substring(split + 1).toIntOrNull()?.takeIf { it > 0 }?.let { port ->
                return endpoint.substring(0, split) to port
            }
        }
        return endpoint to 0
    }
}
