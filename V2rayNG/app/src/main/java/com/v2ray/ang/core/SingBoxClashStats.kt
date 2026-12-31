package com.v2ray.ang.core

import com.google.gson.JsonParser
import com.v2ray.ang.AppConfig
import com.v2ray.ang.util.LogUtil
import java.net.HttpURLConnection
import java.net.URL

/**
 * Traffic totals from the sing-box clash API.
 *
 * The generated configuration exposes `clash_api` on loopback; its
 * `/connections` endpoint reports cumulative `downloadTotal` /
 * `uploadTotal` byte counters since core start. Parsing is defensive:
 * any unexpected shape yields null and callers report zero speed rather
 * than crashing the notification loop.
 */
object SingBoxClashStats {

    /** Cumulative byte counters reported by the core. */
    data class Totals(val downloadTotal: Long, val uploadTotal: Long)

    private const val CONNECTIONS_URL = "http://127.0.0.1:9090/connections"
    private const val FETCH_TIMEOUT_MS = 1_000

    /**
     * Parses a `/connections` response body. Accepts numbers or numeric
     * strings, ignores every other field, and returns null when either
     * total is missing or the body is not a JSON object.
     */
    fun parseConnections(body: String?): Totals? {
        if (body.isNullOrBlank()) return null
        return try {
            val root = JsonParser.parseString(body)
            if (!root.isJsonObject) return null
            val obj = root.asJsonObject
            val download = longField(obj, "downloadTotal") ?: return null
            val upload = longField(obj, "uploadTotal") ?: return null
            Totals(downloadTotal = download, uploadTotal = upload)
        } catch (_: Exception) {
            null
        }
    }

    private fun longField(obj: com.google.gson.JsonObject, name: String): Long? {
        val element = obj.get(name) ?: return null
        if (!element.isJsonPrimitive) return null
        val primitive = element.asJsonPrimitive
        return when {
            primitive.isNumber -> primitive.asLong.coerceAtLeast(0L)
            primitive.isString -> primitive.asString.toLongOrNull()?.coerceAtLeast(0L)
            else -> null
        }
    }

    /**
     * Bytes transferred between two cumulative readings. A counter that
     * went backwards means the core restarted, so the current value is
     * the delta. A null [previous] (first reading) yields zero so the
     * speed notification does not spike with traffic from before it
     * started watching.
     */
    fun delta(current: Totals, previous: Totals?): Totals {
        if (previous == null) return Totals(0L, 0L)
        return Totals(
            downloadTotal = counterDelta(current.downloadTotal, previous.downloadTotal),
            uploadTotal = counterDelta(current.uploadTotal, previous.uploadTotal),
        )
    }

    private fun counterDelta(current: Long, previous: Long): Long =
        if (current >= previous) current - previous else current

    /**
     * Fetches current totals from the running core. Blocking network I/O;
     * call off the main thread. Returns null on any failure.
     */
    fun fetchTotals(): Totals? {
        var connection: HttpURLConnection? = null
        return try {
            connection = (URL(CONNECTIONS_URL).openConnection() as HttpURLConnection).apply {
                connectTimeout = FETCH_TIMEOUT_MS
                readTimeout = FETCH_TIMEOUT_MS
                requestMethod = "GET"
            }
            if (connection.responseCode != HttpURLConnection.HTTP_OK) {
                LogUtil.w(AppConfig.TAG, "sing-box clash stats: HTTP ${connection.responseCode}")
                return null
            }
            val body = connection.inputStream.bufferedReader().use { it.readText() }
            parseConnections(body)
        } catch (e: Exception) {
            LogUtil.w(AppConfig.TAG, "sing-box clash stats fetch failed: ${e.message}")
            null
        } finally {
            connection?.disconnect()
        }
    }
}
