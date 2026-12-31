package com.v2ray.ang.fmt

import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.v2ray.ang.AppConfig
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.util.Base64Util
import com.v2ray.ang.util.Utils

/**
 * Shared pieces of the sing-box share links, mirroring the desktop
 * fork's BaseFmt/ServerlessFmt/DnsTunnelFmt/EndpointFmt helpers.
 *
 * Flat profile fields carry server, port, username, password, sni,
 * alpn, security, insecure and remarks; everything protocol-specific
 * rides in [ProfileItem.singBoxExtra] as a JSON object whose keys are
 * the desktop ProtocolExtraItem field names.
 *
 * Links are split by hand instead of with java.net.URI: several forms
 * have an empty authority host (tor://#name, tailscale://key@?...)
 * that URI rejects or reads as a registry-based authority, and query
 * keys are matched case-insensitively with the first value winning,
 * as the desktop parser does.
 */
internal class ParsedLink(
    val scheme: String,
    val rawUserInfo: String,
    val host: String,
    /** Null when the authority carries no port; an explicit ":0" stays 0. */
    val port: Int?,
    /** Percent-decoded path, "" when absent or "/". */
    val path: String,
    /** Query values by lowercased key; the first occurrence wins. */
    val query: Map<String, String>,
    val remarks: String,
)

internal object SingBoxFmt {

    fun parseLink(str: String): ParsedLink? {
        val text = str.trim()
        val schemeEnd = text.indexOf("://")
        if (schemeEnd <= 0) return null
        val scheme = text.substring(0, schemeEnd).lowercase()
        var rest = text.substring(schemeEnd + 3)

        var fragment = ""
        val hash = rest.indexOf('#')
        if (hash >= 0) {
            fragment = rest.substring(hash + 1)
            rest = rest.substring(0, hash)
        }
        var queryText = ""
        val question = rest.indexOf('?')
        if (question >= 0) {
            queryText = rest.substring(question + 1)
            rest = rest.substring(0, question)
        }
        var path = ""
        val slash = rest.indexOf('/')
        if (slash >= 0) {
            path = rest.substring(slash)
            rest = rest.substring(0, slash)
        }

        var rawUserInfo = ""
        var hostPort = rest
        val at = rest.lastIndexOf('@')
        if (at >= 0) {
            rawUserInfo = rest.substring(0, at)
            hostPort = rest.substring(at + 1)
        }

        var host = hostPort
        var port: Int? = null
        if (hostPort.startsWith("[")) {
            val close = hostPort.indexOf(']')
            if (close < 0) return null
            host = hostPort.substring(1, close)
            val tail = hostPort.substring(close + 1)
            if (tail.isNotEmpty()) {
                if (!tail.startsWith(":")) return null
                port = parsePort(tail.substring(1)) ?: return null
            }
        } else {
            val colon = hostPort.lastIndexOf(':')
            if (colon >= 0) {
                val portText = hostPort.substring(colon + 1)
                if (portText.isNotEmpty()) {
                    port = parsePort(portText) ?: return null
                }
                host = hostPort.substring(0, colon)
            }
        }

        return ParsedLink(
            scheme = scheme,
            rawUserInfo = rawUserInfo,
            host = decode(host).lowercase(),
            port = port,
            path = if (path == "/") "" else decode(path),
            query = parseQuery(queryText),
            remarks = decode(fragment),
        )
    }

    private fun parsePort(text: String): Int? {
        val port = text.toIntOrNull() ?: return null
        return if (port in 0..65535) port else null
    }

    fun parseQuery(queryText: String): Map<String, String> {
        val result = LinkedHashMap<String, String>()
        for (part in queryText.split('&')) {
            val eq = part.indexOf('=')
            if (eq < 0) continue
            val key = decode(part.substring(0, eq)).lowercase()
            if (key !in result) {
                result[key] = decode(part.substring(eq + 1))
            }
        }
        return result
    }

    fun decode(value: String): String = Utils.decodeURIComponent(value)

    fun encode(value: String): String = Utils.encodeURIComponent(value)

    fun queryValue(query: Map<String, String>, key: String): String =
        query[key.lowercase()] ?: ""

    /** First non-empty value among the keys, for alias spellings. */
    fun firstQueryValue(query: Map<String, String>, vararg keys: String): String {
        for (key in keys) {
            val value = queryValue(query, key)
            if (value.isNotEmpty()) return value
        }
        return ""
    }

    fun queryBool(query: Map<String, String>, vararg keys: String): Boolean? =
        when (firstQueryValue(query, *keys).lowercase()) {
            "1", "true" -> true
            "0", "false" -> false
            else -> null
        }

    fun String?.nullIfEmpty(): String? = if (isNullOrEmpty()) null else this

    /**
     * Split the raw userinfo on the first ':' before decoding, so a
     * percent-encoded ':' inside the username or password survives. A
     * userinfo without ':' is the username alone.
     */
    fun parseUserInfo(link: ParsedLink, config: ProfileItem) {
        val raw = link.rawUserInfo
        val colon = raw.indexOf(':')
        if (colon >= 0) {
            config.username = decode(raw.substring(0, colon))
            config.password = decode(raw.substring(colon + 1))
        } else {
            config.username = decode(raw)
            config.password = ""
        }
    }

    fun buildUserInfo(config: ProfileItem): String {
        val username = encode(config.username ?: "")
        return if (config.password.isNullOrEmpty()) {
            username
        } else {
            "$username:${encode(config.password.orEmpty())}"
        }
    }

    /** Remarks for serverless links; a "&&detour=" chain tail is dropped. */
    fun serverlessRemarks(link: ParsedLink): String {
        val detour = link.remarks.indexOf("&&detour=", ignoreCase = true)
        return if (detour >= 0) link.remarks.substring(0, detour) else link.remarks
    }

    fun remarkPart(config: ProfileItem): String =
        if (config.remarks.isNotEmpty()) "#${encode(config.remarks)}" else ""

    /**
     * The part after the scheme: authority, then the query (values
     * already percent-encoded), then the remark.
     */
    fun buildUriPart(
        authority: String,
        dicQuery: LinkedHashMap<String, String>,
        config: ProfileItem,
    ): String {
        val query = if (dicQuery.isNotEmpty()) {
            "?" + dicQuery.entries.joinToString("&") { "${it.key}=${it.value}" }
        } else {
            ""
        }
        return "$authority$query${remarkPart(config)}"
    }

    /** Add a query entry when the value is set; encoded here. */
    fun addQuery(dicQuery: LinkedHashMap<String, String>, key: String, value: String?) {
        if (!value.isNullOrEmpty()) {
            dicQuery[key] = encode(value)
        }
    }

    fun addBoolQuery(dicQuery: LinkedHashMap<String, String>, key: String, value: Boolean?) {
        if (value == true) {
            dicQuery[key] = "1"
        }
    }

    /** Split a comma-joined value, trim entries, drop empties, re-join. */
    fun normalizeList(value: String?): String? {
        val entries = splitList(value)
        return if (entries.isNotEmpty()) entries.joinToString(",") else null
    }

    fun splitList(value: String?): List<String> =
        value.orEmpty().split(',')
            .map { it.trim() }
            .filter { it.isNotEmpty() }

    fun addListQuery(dicQuery: LinkedHashMap<String, String>, key: String, value: String?) {
        val normalized = normalizeList(value) ?: return
        // Entries are encoded individually so the commas stay literal.
        dicQuery[key] = normalized.split(',').joinToString(",") { encode(it) }
    }

    fun ipv6Host(address: String): String = Utils.getIpv6Address(address)

    fun portOf(config: ProfileItem): Int = config.serverPort?.toIntOrNull() ?: 0

    fun authority(encodedUserInfo: String, config: ProfileItem): String =
        "$encodedUserInfo@${ipv6Host(config.server.orEmpty())}:${portOf(config)}"

    fun base64Decode(text: String): String = Base64Util.decode(decode(text.trim()))

    fun base64UrlEncode(text: String): String =
        Base64Util.encode(text, removePadding = true)
            .replace('+', '-').replace('/', '_')

    // ---- singBoxExtra JSON ----

    class ExtraBuilder {
        private val obj = JsonObject()

        fun putString(key: String, value: String?) = apply {
            if (!value.isNullOrEmpty()) obj.addProperty(key, value)
        }

        fun putInt(key: String, value: Int?) = apply {
            if (value != null) obj.addProperty(key, value)
        }

        fun putLong(key: String, value: Long?) = apply {
            if (value != null) obj.addProperty(key, value)
        }

        fun putDouble(key: String, value: Double?) = apply {
            if (value != null) obj.addProperty(key, value)
        }

        fun putBoolean(key: String, value: Boolean?) = apply {
            if (value != null) obj.addProperty(key, value)
        }

        /** The JSON object string, or null when nothing was put. */
        fun build(): String? = if (obj.size() > 0) obj.toString() else null
    }

    fun extraObject(config: ProfileItem): JsonObject {
        val raw = config.singBoxExtra
        if (raw.isNullOrBlank()) return JsonObject()
        return try {
            JsonParser.parseString(raw).takeIf { it.isJsonObject }?.asJsonObject
                ?: JsonObject()
        } catch (e: Exception) {
            JsonObject()
        }
    }

    fun extraString(config: ProfileItem, key: String): String? =
        extraString(extraObject(config), key)

    fun extraString(extra: JsonObject, key: String): String? {
        val element = extra.get(key) ?: return null
        if (!element.isJsonPrimitive) return null
        return element.asString.nullIfEmpty()
    }

    fun extraInt(extra: JsonObject, key: String): Int? {
        val element = extra.get(key) ?: return null
        if (!element.isJsonPrimitive) return null
        val primitive = element.asJsonPrimitive
        return when {
            primitive.isNumber -> primitive.asInt
            primitive.isString -> primitive.asString.trim().toIntOrNull()
            else -> null
        }
    }

    fun extraLong(extra: JsonObject, key: String): Long? {
        val element = extra.get(key) ?: return null
        if (!element.isJsonPrimitive) return null
        val primitive = element.asJsonPrimitive
        return when {
            primitive.isNumber -> primitive.asLong
            primitive.isString -> primitive.asString.trim().toLongOrNull()
            else -> null
        }
    }

    fun extraDouble(extra: JsonObject, key: String): Double? {
        val element = extra.get(key) ?: return null
        if (!element.isJsonPrimitive) return null
        val primitive = element.asJsonPrimitive
        return when {
            primitive.isNumber -> primitive.asDouble
            primitive.isString -> primitive.asString.trim().toDoubleOrNull()
            else -> null
        }
    }

    fun extraBoolean(extra: JsonObject, key: String): Boolean? {
        val element = extra.get(key) ?: return null
        if (!element.isJsonPrimitive) return null
        val primitive = element.asJsonPrimitive
        return when {
            primitive.isBoolean -> primitive.asBoolean
            primitive.isNumber -> primitive.asInt != 0
            primitive.isString -> when (primitive.asString.trim().lowercase()) {
                "true", "1" -> true
                "false", "0" -> false
                else -> null
            }
            else -> null
        }
    }

    // ---- transport query (TUIC/AnyTLS/Naive) ----

    private val networks = setOf("raw", "xhttp", "kcp", "grpc", "ws", "httpupgrade", "xdrive")
    private val xhttpModes = setOf("auto", "packet-up", "stream-up", "stream-one")

    /** The desktop ResolveUriQuery mapping onto the flat profile fields. */
    fun resolveTransportQuery(config: ProfileItem, query: Map<String, String>) {
        config.security = queryValue(query, "security").nullIfEmpty()
        config.sni = queryValue(query, "sni").nullIfEmpty()
        config.alpn = queryValue(query, "alpn").nullIfEmpty()
        config.fingerPrint = queryValue(query, "fp").nullIfEmpty()
        config.publicKey = queryValue(query, "pbk").nullIfEmpty()
        config.shortId = queryValue(query, "sid").nullIfEmpty()
        config.spiderX = queryValue(query, "spx").nullIfEmpty()
        config.mldsa65Verify = queryValue(query, "pqv").nullIfEmpty()
        config.echConfigList = queryValue(query, "ech").nullIfEmpty()
        config.verifyPeerCertByName = queryValue(query, "vcn").nullIfEmpty()
        config.pinnedCA256 = queryValue(query, "pcs").nullIfEmpty()
        config.finalMask = queryValue(query, "fm").nullIfEmpty()

        var network = queryValue(query, "type").nullIfEmpty() ?: "raw"
        if (network == "tcp") network = "raw"
        if (network !in networks) network = "raw"
        config.network = if (network == "raw") "tcp" else network
        when (network) {
            "raw" -> {
                config.headerType = queryValue(query, "headerType").nullIfEmpty() ?: "none"
                config.host = queryValue(query, "host").nullIfEmpty()
                config.path = queryValue(query, "path").nullIfEmpty()
            }
            "kcp" -> {
                config.headerType = queryValue(query, "headerType").nullIfEmpty() ?: "none"
                config.seed = queryValue(query, "seed").nullIfEmpty()
                config.kcpMtu = queryValue(query, "mtu").toIntOrNull()?.takeIf { it > 0 }
            }
            "ws", "httpupgrade" -> {
                config.host = queryValue(query, "host").nullIfEmpty()
                config.path = queryValue(query, "path").nullIfEmpty() ?: "/"
            }
            "xhttp" -> {
                config.host = queryValue(query, "host").nullIfEmpty()
                config.path = queryValue(query, "path").nullIfEmpty() ?: "/"
                config.xhttpMode = queryValue(query, "mode").nullIfEmpty()
                config.xhttpExtra = queryValue(query, "extra").nullIfEmpty()
            }
            "grpc" -> {
                config.authority = queryValue(query, "authority").nullIfEmpty()
                config.serviceName = queryValue(query, "serviceName").nullIfEmpty()
                config.mode = queryValue(query, "mode").nullIfEmpty() ?: "gun"
            }
        }
    }

    /** The desktop ToUriQuery mapping; [securityDef] fills an empty security. */
    fun buildTransportQuery(
        config: ProfileItem,
        securityDef: String?,
        dicQuery: LinkedHashMap<String, String>,
    ) {
        val security = config.security.nullIfEmpty() ?: securityDef
        if (!security.isNullOrEmpty()) {
            dicQuery["security"] = security
        }
        addQuery(dicQuery, "sni", config.sni)
        addQuery(dicQuery, "fp", config.fingerPrint)
        addQuery(dicQuery, "pbk", config.publicKey)
        addQuery(dicQuery, "sid", config.shortId)
        addQuery(dicQuery, "spx", config.spiderX)
        addQuery(dicQuery, "pqv", config.mldsa65Verify)
        if (config.security == AppConfig.TLS) {
            addQuery(dicQuery, "alpn", config.alpn)
        }
        addQuery(dicQuery, "ech", config.echConfigList)
        addQuery(dicQuery, "vcn", config.verifyPeerCertByName)
        addQuery(dicQuery, "pcs", config.pinnedCA256)
        addQuery(dicQuery, "fm", config.finalMask)

        val network = when (val stored = config.network.nullIfEmpty() ?: "tcp") {
            "tcp" -> "raw"
            in networks -> stored
            else -> "raw"
        }
        dicQuery["type"] = if (network == "raw") "tcp" else network
        when (network) {
            "raw" -> {
                dicQuery["headerType"] = config.headerType.nullIfEmpty() ?: "none"
                addQuery(dicQuery, "host", config.host)
                addQuery(dicQuery, "path", config.path)
            }
            "kcp" -> {
                dicQuery["headerType"] = config.headerType.nullIfEmpty() ?: "none"
                addQuery(dicQuery, "seed", config.seed)
                config.kcpMtu?.takeIf { it > 0 }?.let { dicQuery["mtu"] = it.toString() }
            }
            "ws", "httpupgrade" -> {
                addQuery(dicQuery, "host", config.host)
                addQuery(dicQuery, "path", config.path)
            }
            "xhttp" -> {
                addQuery(dicQuery, "host", config.host)
                addQuery(dicQuery, "path", config.path)
                if (config.xhttpMode in xhttpModes) {
                    addQuery(dicQuery, "mode", config.xhttpMode)
                }
                addQuery(dicQuery, "extra", config.xhttpExtra)
            }
            "grpc" -> {
                if (!config.serviceName.isNullOrEmpty()) {
                    dicQuery["authority"] = encode(config.authority ?: "")
                    addQuery(dicQuery, "serviceName", config.serviceName)
                    if (config.mode == "gun" || config.mode == "multi") {
                        addQuery(dicQuery, "mode", config.mode)
                    }
                }
            }
        }
    }

    // ---- DNS tunnel base64-JSON forms ----

    /**
     * The payload of a base64-JSON link form, or null when the link is
     * the plain URL form. Read from the raw link text because host
     * parsing would lowercase and corrupt the base64. A payload never
     * contains a dot, '@' or '?'; a tunnel domain does.
     */
    fun tryBase64Json(str: String, scheme: String): Pair<JsonObject, String>? {
        val text = str.trim()
        if (!text.startsWith(scheme, ignoreCase = true)) return null
        var rest = text.substring(scheme.length)
        var remarks = ""
        val hash = rest.indexOf('#')
        if (hash >= 0) {
            remarks = decode(rest.substring(hash + 1))
            rest = rest.substring(0, hash)
        }
        rest = rest.trim().trimEnd('/')
        if (rest.isEmpty() || rest.contains('.') || rest.contains('@') || rest.contains('?')) {
            return null
        }
        val json = base64Decode(rest)
        if (json.isEmpty()) return null
        return try {
            val parsed = JsonParser.parseString(json)
            if (parsed.isJsonObject) parsed.asJsonObject to remarks else null
        } catch (e: Exception) {
            null
        }
    }

    private fun selfAndNested(obj: JsonObject): List<JsonObject> {
        val result = mutableListOf(obj)
        for ((_, node) in obj.entrySet()) {
            if (node.isJsonObject) result.add(node.asJsonObject)
        }
        return result
    }

    /**
     * First string value among the keys, searched on the object and on
     * any nested object one level down. Numbers and booleans come back
     * in plain text form.
     */
    fun jsonValue(obj: JsonObject, vararg keys: String): String {
        for (candidate in selfAndNested(obj)) {
            for (key in keys) {
                val node = candidate.get(key) ?: continue
                if (!node.isJsonPrimitive) continue
                val primitive = node.asJsonPrimitive
                val text = when {
                    primitive.isString -> primitive.asString
                    primitive.isBoolean -> primitive.asBoolean.toString()
                    primitive.isNumber -> {
                        val number = primitive.asNumber
                        if (number.toDouble() == number.toLong().toDouble()) {
                            number.toLong().toString()
                        } else {
                            number.toString()
                        }
                    }
                    else -> ""
                }
                if (text.isNotEmpty()) return text.trim()
            }
        }
        return ""
    }

    /** First list value among the keys: a JSON array or a comma-joined string. */
    fun jsonList(obj: JsonObject, vararg keys: String): String? {
        for (candidate in selfAndNested(obj)) {
            for (key in keys) {
                val node = candidate.get(key) ?: continue
                if (node.isJsonArray) {
                    val entries = node.asJsonArray
                        .filter { it.isJsonPrimitive }
                        .map { it.asString.trim() }
                        .filter { it.isNotEmpty() }
                    if (entries.isNotEmpty()) return entries.joinToString(",")
                } else if (node.isJsonPrimitive) {
                    val normalized = normalizeList(jsonValue(candidate, key))
                    if (normalized != null) return normalized
                }
            }
        }
        return null
    }

    // ---- VPN endpoint pieces ----

    /** Certificate/key material rides as base64url PEM text. */
    fun encodeMaterial(pem: String?): String =
        if (pem.isNullOrEmpty()) "" else base64UrlEncode(pem.trim())

    fun decodeMaterial(value: String?): String? {
        val text = value?.trim().nullIfEmpty() ?: return null
        if (text.contains("-----BEGIN")) return text
        return base64Decode(text).trim().nullIfEmpty()
    }

    fun addMaterialQuery(dicQuery: LinkedHashMap<String, String>, key: String, pem: String?) {
        if (!pem.isNullOrEmpty()) {
            dicQuery[key] = encodeMaterial(pem)
        }
    }

    fun queryInt(query: Map<String, String>, vararg keys: String): Int? =
        firstQueryValue(query, *keys).toIntOrNull()?.takeIf { it > 0 }

    /**
     * The common user:password@host:port[/path] authority of the
     * OpenConnect, IKEv2, SSTP and plain OpenVPN links. A missing port
     * takes the protocol default.
     */
    fun resolveUserPassLink(
        str: String,
        configType: EConfigType,
        defaultPort: Int,
    ): Pair<ProfileItem, ParsedLink>? {
        val link = parseLink(str) ?: return null
        if (link.host.isEmpty()) return null
        val config = ProfileItem.create(configType)
        config.server = link.host
        config.serverPort = (link.port?.takeIf { it > 0 } ?: defaultPort).toString()
        config.remarks = link.remarks
        config.sni = queryValue(link.query, "sni").nullIfEmpty()
        config.insecure =
            if (queryBool(link.query, "insecure", "allow_insecure") == true) true else null
        parseUserInfo(link, config)
        if (config.username.isNullOrEmpty()) {
            config.username = firstQueryValue(link.query, "username", "user")
        }
        if (config.password.isNullOrEmpty()) {
            config.password = firstQueryValue(link.query, "password", "pass")
        }
        return config to link
    }

    fun buildUserPassUriPart(
        config: ProfileItem,
        path: String,
        dicQuery: LinkedHashMap<String, String>,
    ): String = buildUriPart("${buildUserInfo(config)}@${ipv6Host(config.server.orEmpty())}:${portOf(config)}$path", dicQuery, config)

    fun encodePath(path: String?): String {
        var value = path?.trim().nullIfEmpty() ?: return ""
        if (!value.startsWith("/")) value = "/$value"
        return value.split('/').joinToString("/") { encode(it) }
    }

    fun addTlsQuery(dicQuery: LinkedHashMap<String, String>, config: ProfileItem) {
        addQuery(dicQuery, "sni", config.sni)
        if (config.insecure == true) {
            dicQuery["insecure"] = "1"
        }
    }
}
