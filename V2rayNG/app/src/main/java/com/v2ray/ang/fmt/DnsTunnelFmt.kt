package com.v2ray.ang.fmt

import com.v2ray.ang.dto.entities.ProfileItem

/**
 * Shared pieces of the DNS tunnel share links (dnstt, masterdns,
 * soar and the dnst URL spec). A tunnel profile is addressed by its
 * tunnel domain; the port is fixed at 53 for display and validation
 * only and never written to a link.
 */
internal object DnsTunnelFmt {
    const val PORT = 53

    /**
     * The smart_pool flag as written in a link: only an explicit off
     * value is kept, because the core default is on.
     */
    fun smartPoolFromQuery(query: Map<String, String>): Boolean? =
        if (SingBoxFmt.queryBool(query, "smart_pool", "smart-pool") == false) false else null

    fun addSmartPoolQuery(dicQuery: LinkedHashMap<String, String>, smartPool: Boolean?) {
        if (smartPool == false) {
            dicQuery["smart_pool"] = "0"
        }
    }

    fun buildUriPart(
        host: String,
        dicQuery: LinkedHashMap<String, String>,
        config: ProfileItem,
    ): String = SingBoxFmt.buildUriPart(host, dicQuery, config)
}
