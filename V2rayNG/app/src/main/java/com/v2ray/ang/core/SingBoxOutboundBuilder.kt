package com.v2ray.ang.core

import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.v2ray.ang.AppConfig
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType

/**
 * Result of building one sing-box profile.
 *
 * Most types produce a single [outbound] tagged `proxy`. Endpoint-based
 * types (WireGuard-family, OpenVPN, Tailscale, ...) instead produce an
 * [endpoint] tagged `proxy` and no outbound; detour companion outbounds
 * (for example a ShadowTLS or DNSTT leg the main outbound dials through)
 * ride along in [extraOutbounds].
 */
data class SingBoxOutboundResult(
    val outbound: JsonObject? = null,
    val endpoint: JsonObject? = null,
    val extraOutbounds: List<JsonObject> = emptyList(),
)

/**
 * Builds sing-box outbounds/endpoints from [ProfileItem]s.
 *
 * Common fields reuse the flat profile fields (server, serverPort,
 * password, username, sni, alpn, security); protocol-specific options come
 * from the JSON object in [ProfileItem.singBoxExtra], whose keys mirror the
 * desktop fork's ProtocolExtra field names. Snake-case aliases of those
 * keys are accepted as well.
 *
 * Returns null for a profile type that is not implemented yet or whose
 * required fields are missing or invalid; callers turn that into a clear
 * start failure instead of handing the core a broken configuration.
 */
object SingBoxOutboundBuilder {

    fun build(profile: ProfileItem): SingBoxOutboundResult? {
        return when (profile.configType) {
            EConfigType.SNELL -> buildSnell(profile)?.let { SingBoxOutboundResult(outbound = it) }
            else -> null
        }
    }

    private fun buildSnell(profile: ProfileItem): JsonObject? {
        val server = profile.server?.trim().takeUnless { it.isNullOrEmpty() } ?: return null
        val serverPort = profile.serverPort?.trim()?.toIntOrNull()
            ?.takeIf { it in 1..65535 } ?: return null
        val psk = profile.password?.takeUnless { it.isEmpty() } ?: return null

        val extra = parseExtra(profile.singBoxExtra)
        val version = extra.intValue("SnellVersion", "version") ?: 4

        val outbound = JsonObject().apply {
            addProperty("type", "snell")
            addProperty("tag", AppConfig.TAG_PROXY)
            addProperty("server", server)
            addProperty("server_port", serverPort)
            addProperty("version", version)
            addProperty("psk", psk)
        }
        extra.stringValue("SnellUserKey", "userkey", "user_key")
            ?.let { outbound.addProperty("userkey", it) }
        extra.booleanValue("SnellReuse", "reuse")
            ?.let { outbound.addProperty("reuse", it) }
        when (version) {
            4 -> {
                val obfsMode = extra.stringValue("SnellObfsMode", "obfs_mode", "obfs")
                if (obfsMode != null && !obfsMode.equals("none", ignoreCase = true)) {
                    outbound.addProperty("obfs_mode", obfsMode)
                    val obfsHost = extra.stringValue("SnellObfsHost", "obfs_host", "obfs-host")
                        ?: profile.sni?.trim().takeUnless { it.isNullOrEmpty() }
                    obfsHost?.let { outbound.addProperty("obfs_host", it) }
                }
            }
            6 -> {
                extra.stringValue("SnellMode", "mode")
                    ?.let { outbound.addProperty("mode", it) }
            }
        }
        return outbound
    }

    private fun parseExtra(raw: String?): JsonObject {
        if (raw.isNullOrBlank()) {
            return JsonObject()
        }
        return try {
            JsonParser.parseString(raw).takeIf { it.isJsonObject }?.asJsonObject ?: JsonObject()
        } catch (e: Exception) {
            JsonObject()
        }
    }

    private fun JsonObject.stringValue(vararg keys: String): String? {
        for (key in keys) {
            val element = get(key) ?: continue
            if (!element.isJsonPrimitive) continue
            val value = element.asString.trim()
            if (value.isNotEmpty()) {
                return value
            }
        }
        return null
    }

    private fun JsonObject.intValue(vararg keys: String): Int? {
        for (key in keys) {
            val element = get(key) ?: continue
            if (!element.isJsonPrimitive) continue
            val primitive = element.asJsonPrimitive
            val value = when {
                primitive.isNumber -> primitive.asInt
                primitive.isString -> primitive.asString.trim().toIntOrNull()
                else -> null
            }
            if (value != null) {
                return value
            }
        }
        return null
    }

    private fun JsonObject.booleanValue(vararg keys: String): Boolean? {
        for (key in keys) {
            val element = get(key) ?: continue
            if (!element.isJsonPrimitive) continue
            val primitive = element.asJsonPrimitive
            val value = when {
                primitive.isBoolean -> primitive.asBoolean
                primitive.isNumber -> primitive.asInt != 0
                primitive.isString -> when (primitive.asString.trim().lowercase()) {
                    "true", "1", "yes" -> true
                    "false", "0", "no" -> false
                    else -> null
                }
                else -> null
            }
            if (value != null) {
                return value
            }
        }
        return null
    }
}
