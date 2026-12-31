package com.v2ray.ang.core

import com.v2ray.ang.AppConfig
import com.v2ray.ang.util.LogUtil
import okhttp3.Credentials
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.util.concurrent.TimeUnit

/**
 * Real-delay measurement through a sing-box mixed inbound.
 *
 * The delay test URL is fetched through the inbound on loopback, so the
 * measured time covers the full outbound path. The mixed inbound is
 * always used as an HTTP proxy (CONNECT), never SOCKS5: OkHttp resolves
 * the target hostname with the system resolver before a SOCKS5 connect,
 * so on a network with poisoned or blocked system DNS the test dies
 * locally before the core is reached. CONNECT hands the hostname to the
 * core, which resolves it with the generated DNS configuration, the
 * same division of labor as an in-process urlTest dialing through the
 * router.
 *
 * All entry points block and must be called off the main thread.
 */
object SingBoxDelay {

    /** Default real-delay timeout when the preference is unset (seconds). */
    const val DEFAULT_TIMEOUT_SECONDS = 12L

    /** Converts the timeout preference (seconds, 0 = default) to milliseconds. */
    fun timeoutMillis(timeoutSeconds: Long): Long =
        (if (timeoutSeconds > 0) timeoutSeconds else DEFAULT_TIMEOUT_SECONDS) * 1_000L

    /**
     * Waits until something accepts TCP connections on loopback [port],
     * polling until [timeoutMs] elapses or [isAlive] reports the core
     * process died. Returns true when the port accepted a connection.
     */
    fun waitForPort(port: Int, timeoutMs: Long, isAlive: () -> Boolean = { true }): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (!isAlive()) return false
            try {
                Socket().use { socket ->
                    socket.connect(InetSocketAddress(AppConfig.LOOPBACK, port), 200)
                }
                return true
            } catch (_: Exception) {
                try {
                    Thread.sleep(50L)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    return false
                }
            }
        }
        return false
    }

    /**
     * Fetches [url] through the mixed inbound on loopback [socksPort] and
     * returns the elapsed milliseconds, or -1 on any failure or timeout.
     */
    fun measureDelay(
        socksPort: Int,
        url: String,
        timeoutMs: Long,
        username: String? = null,
        password: String? = null,
    ): Long {
        val httpUrl = url.toHttpUrlOrNull() ?: return -1L
        val hasCredentials = !username.isNullOrEmpty() && !password.isNullOrEmpty()
        val proxy = Proxy(
            Proxy.Type.HTTP,
            InetSocketAddress(AppConfig.LOOPBACK, socksPort)
        )
        val client = OkHttpClient.Builder()
            .proxy(proxy)
            .connectTimeout(timeoutMs, TimeUnit.MILLISECONDS)
            .readTimeout(timeoutMs, TimeUnit.MILLISECONDS)
            .callTimeout(timeoutMs, TimeUnit.MILLISECONDS)
            .apply {
                if (hasCredentials) {
                    proxyAuthenticator { _, response ->
                        if (response.request.header("Proxy-Authorization") != null) {
                            null
                        } else {
                            response.request.newBuilder()
                                .header(
                                    "Proxy-Authorization",
                                    Credentials.basic(username.orEmpty(), password.orEmpty())
                                )
                                .build()
                        }
                    }
                }
            }
            .build()
        val request = Request.Builder().url(httpUrl).get().build()
        val start = System.nanoTime()
        return try {
            client.newCall(request).execute().use { response ->
                // Drain a bounded prefix so the measurement includes the
                // response arriving, without downloading a full page when
                // the test URL is not a generate_204 endpoint.
                response.body?.byteStream()?.use { stream ->
                    val buffer = ByteArray(4096)
                    var remaining = 64 * 1024
                    while (remaining > 0) {
                        val read = stream.read(buffer, 0, minOf(buffer.size, remaining))
                        if (read < 0) break
                        remaining -= read
                    }
                }
                if (response.code in 200..399) {
                    ((System.nanoTime() - start) / 1_000_000L).coerceAtLeast(1L)
                } else {
                    LogUtil.w(AppConfig.TAG, "sing-box delay test: HTTP ${response.code}")
                    -1L
                }
            }
        } catch (e: Exception) {
            LogUtil.w(
                AppConfig.TAG,
                "sing-box delay test failed: ${e.javaClass.simpleName}: ${e.message}"
            )
            -1L
        }
    }
}
