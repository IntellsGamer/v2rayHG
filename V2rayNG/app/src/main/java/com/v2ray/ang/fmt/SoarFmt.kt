package com.v2ray.ang.fmt

import com.google.gson.JsonObject
import com.v2ray.ang.AppConfig
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.fmt.SingBoxFmt.nullIfEmpty

/**
 * Soar share links: soar://t.example.com?pk=<public key>
 * &resolvers=8.8.8.8,1.1.1.1#name. The host is the tunnel zone and
 * pk the server Ed25519 public key, which may also sit in the
 * userinfo. A missing resolver list, or "auto", turns on resolver
 * discovery; country= in a link asks for discovery too. Optional
 * parameters: tcp (auto/on/only/off) and smart_pool=0. The WhiteDNS
 * profile form, soar://<base64url JSON>, is read on import.
 */
object SoarFmt : FmtBase() {
    private val tcpModes = setOf("auto", "on", "only", "off")

    fun parse(str: String): ProfileItem? {
        SingBoxFmt.tryBase64Json(str, AppConfig.SOAR)?.let { (json, remarks) ->
            return parseJson(json, remarks)
        }
        val link = SingBoxFmt.parseLink(str) ?: return null
        if (link.host.isEmpty()) return null
        var resolvers = SingBoxFmt.normalizeList(
            SingBoxFmt.firstQueryValue(link.query, "resolvers", "resolver"),
        )
        if (resolvers == null
            || SingBoxFmt.queryBool(link.query, "discovery") == true
            || SingBoxFmt.queryValue(link.query, "country").isNotEmpty()
        ) {
            resolvers = if (resolvers == null || resolvers == "auto") {
                "auto"
            } else {
                SingBoxFmt.normalizeList("$resolvers,auto")
            }
        }
        val config = ProfileItem.create(EConfigType.SOAR)
        config.remarks = link.remarks
        config.server =
            SingBoxFmt.firstQueryValue(link.query, "domain").nullIfEmpty() ?: link.host
        config.serverPort = DnsTunnelFmt.PORT.toString()
        config.password = SingBoxFmt.firstQueryValue(
            link.query, "pk", "public_key", "public-key", "pubkey",
        ).nullIfEmpty() ?: SingBoxFmt.decode(link.rawUserInfo)
        config.singBoxExtra = SingBoxFmt.ExtraBuilder()
            .putString("DnsResolvers", resolvers)
            .putBoolean("DnsSmartPool", DnsTunnelFmt.smartPoolFromQuery(link.query))
            .putString(
                "SoarTcp",
                SingBoxFmt.queryValue(link.query, "tcp").nullIfEmpty()?.lowercase(),
            )
            .build()
        return config
    }

    private fun parseJson(json: JsonObject, remarks: String): ProfileItem {
        var resolvers = SingBoxFmt.jsonList(json, "resolvers", "resolver")
        val discovery = SingBoxFmt.jsonValue(json, "discovery")
        val country = SingBoxFmt.jsonValue(json, "country")
        if (resolvers == null || discovery == "true" || discovery == "1" || country.isNotEmpty()) {
            resolvers = if (resolvers == null || resolvers == "auto") {
                "auto"
            } else {
                SingBoxFmt.normalizeList("$resolvers,auto")
            }
        }
        val tcp = SingBoxFmt.jsonValue(json, "tcp", "transport").lowercase()
        val config = ProfileItem.create(EConfigType.SOAR)
        config.remarks = remarks.nullIfEmpty()
            ?: SingBoxFmt.jsonValue(json, "name", "remarks", "tag")
        config.server = SingBoxFmt.jsonValue(json, "domain", "zone")
        config.serverPort = DnsTunnelFmt.PORT.toString()
        config.password = SingBoxFmt.jsonValue(
            json, "public_key", "publicKey", "public-key", "pk", "pubkey",
        )
        config.singBoxExtra = SingBoxFmt.ExtraBuilder()
            .putString("DnsResolvers", resolvers)
            .putString("SoarTcp", if (tcp in tcpModes) tcp else null)
            .build()
        return config
    }

    fun toUri(config: ProfileItem): String {
        val extra = SingBoxFmt.extraObject(config)
        val dicQuery = LinkedHashMap<String, String>()
        // The key is written in base64url, the form links carry.
        SingBoxFmt.addQuery(
            dicQuery, "pk",
            config.password?.replace('+', '-')?.replace('/', '_'),
        )
        SingBoxFmt.addListQuery(dicQuery, "resolvers", SingBoxFmt.extraString(extra, "DnsResolvers"))
        SingBoxFmt.addQuery(dicQuery, "tcp", SingBoxFmt.extraString(extra, "SoarTcp"))
        DnsTunnelFmt.addSmartPoolQuery(dicQuery, SingBoxFmt.extraBoolean(extra, "DnsSmartPool"))
        return DnsTunnelFmt.buildUriPart(config.server.orEmpty(), dicQuery, config)
    }
}
