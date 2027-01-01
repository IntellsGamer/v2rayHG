package com.v2ray.ang.core

import android.content.Context
import com.google.gson.JsonArray
import com.google.gson.JsonObject
import com.v2ray.ang.AppConfig
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.handler.AngConfigManager
import com.v2ray.ang.handler.MmkvManager
import com.v2ray.ang.handler.SettingsManager
import java.io.File
import java.net.URI

/**
 * Generates the sing-box configuration for one profile.
 *
 * The core always exposes a single mixed (SOCKS + HTTP) inbound on the
 * configured SOCKS port. VPN mode reuses the existing hev tun2socks path
 * feeding that inbound, with this app excluded from the VPN so the core's
 * own sockets bypass the tunnel; proxy-only mode uses the inbound alone.
 * No TUN inbound is generated here.
 *
 * Routing, DNS and per-app rules beyond the private-address bypass are
 * intentionally minimal in this skeleton; the Xray configuration path
 * remains the full-featured one.
 */
object SingBoxConfigManager {

    private const val TAG_INBOUND = "mixed-in"
    private const val TAG_DNS_REMOTE = "dns-remote"
    private const val TAG_DNS_DIRECT = "dns-direct"
    private const val TAG_DNS_LOCAL = "dns-local"
    private const val CLASH_API_LISTEN = "127.0.0.1:9090"

    /**
     * Types whose proxy outbound carries TCP only, so a UDP DNS server
     * detoured through it can never exchange: every hijacked query fails
     * and the client retries with backoff. Their remote DNS server is
     * generated as TCP instead, which the outbound dials as a plain
     * connection to the resolver.
     */
    private val TCP_ONLY_TYPES = setOf(
        EConfigType.GOOSERELAY, EConfigType.TOR,
        EConfigType.SOAR, EConfigType.MASTERDNS,
    )

    /**
     * Builds the configuration for [profile] from current settings.
     *
     * @throws IllegalArgumentException when the profile type is not
     * implemented for the sing-box core yet or its required fields are
     * missing. The message names the type only, never profile secrets.
     */
    fun buildConfig(context: Context, profile: ProfileItem): JsonObject {
        return buildConfig(
            profile = profile,
            socksPort = SettingsManager.getSocksPort(),
            proxySharing = MmkvManager.decodeSettingsBool(AppConfig.PREF_PROXY_SHARING),
            socksUsername = SettingsManager.getSocksUsername(),
            socksPassword = SettingsManager.getSocksPassword(),
            udpEnabled = MmkvManager.decodeSettingsBool(
                AppConfig.PREF_SOCKS_ENABLE_UDP,
                AppConfig.DEFAULT_SOCKS_ENABLE_UDP
            ),
            bypassLan = SettingsManager.routingRulesetsBypassLan(),
            logLevel = MmkvManager.decodeSettingsString(AppConfig.PREF_LOGLEVEL),
            remoteDns = SettingsManager.getRemoteDnsServers().firstOrNull(),
            domesticDns = SettingsManager.getDomesticDnsServers().firstOrNull(),
            ipv6Enabled = MmkvManager.decodeSettingsBool(AppConfig.PREF_IPV6_ENABLED),
            options = builderOptions(context),
        )
    }

    /**
     * Generation context from the app environment: per-profile state
     * directories under `filesDir/singbox`, the global fragment
     * setting, Bond remark legs resolved against the stored profiles
     * by remarks, and Bond share-link legs parsed by the import
     * parsers.
     */
    internal fun builderOptions(context: Context): SingBoxOutboundBuilder.Options =
        SingBoxOutboundBuilder.Options(
            dataDirectoryBase = File(context.filesDir, "singbox").absolutePath,
            fragmentEnabled = MmkvManager.decodeSettingsBool(
                AppConfig.PREF_FRAGMENT_ENABLED
            ),
            resolveRemarkLeg = { remarks ->
                MmkvManager.decodeAllServerList().firstNotNullOfOrNull { guid ->
                    MmkvManager.decodeServerConfig(guid)
                        ?.takeIf { it.remarks == remarks }
                }
            },
            parseShareLink = { link -> AngConfigManager.parseShareLink(link) },
        )

    /**
     * Minimal configuration for a real-delay/speed test of [profile]:
     * one mixed inbound on loopback [socksPort], the profile outbound
     * (plus any companion/endpoint), direct/block, minimal DNS and a
     * route whose final is the proxy. No clash API.
     *
     * @throws IllegalArgumentException when the profile type is not
     * implemented for the sing-box core yet, its required fields are
     * missing, or [socksPort] is out of range. The message names the
     * type only, never profile secrets.
     */
    fun buildConfigForSpeedtest(
        profile: ProfileItem,
        socksPort: Int,
        options: SingBoxOutboundBuilder.Options = SingBoxOutboundBuilder.Options(),
        remoteDns: String? = null,
        domesticDns: String? = null,
        ipv6Enabled: Boolean = false,
    ): JsonObject {
        require(socksPort in 1..65535) { "Speedtest socks port out of range" }
        val result = SingBoxOutboundBuilder.build(profile, options)
            ?: throw IllegalArgumentException(
                "Profile type ${profile.configType} is not supported by the sing-box core yet, " +
                    "or its required fields are missing"
            )
        val config = JsonObject()
        config.add("log", JsonObject().apply {
            addProperty("level", "warn")
            addProperty("timestamp", true)
        })
        // Test DNS final is the domestic resolver dialed direct, not the
        // remote resolver through the proxy: the measurement must not
        // depend on a DoH exchange inside the tunnel being tested, and
        // the profile server hostname resolves through the same direct
        // path. The remote server stays defined for completeness.
        config.add(
            "dns",
            buildDns(
                remoteDns, domesticDns, ipv6Enabled, TAG_DNS_DIRECT,
                tcpOnlyProxy = profile.configType in TCP_ONLY_TYPES,
            )
        )
        config.add("inbounds", JsonArray().apply {
            add(JsonObject().apply {
                addProperty("type", "mixed")
                addProperty("tag", TAG_INBOUND)
                addProperty("listen", AppConfig.LOOPBACK)
                addProperty("listen_port", socksPort)
            })
        })
        config.add("outbounds", buildOutbounds(result))
        result.endpoint?.let { endpoint ->
            config.add("endpoints", JsonArray().apply { add(endpoint) })
        }
        config.add("route", JsonObject().apply {
            addProperty("final", AppConfig.TAG_PROXY)
            // No auto_detect_interface: the core is a plain child process
            // without a platform interface monitor, and there is no TUN
            // inbound to bind around.
            addProperty("default_domain_resolver", TAG_DNS_LOCAL)
        })
        return config
    }

    internal fun buildConfig(
        profile: ProfileItem,
        socksPort: Int,
        proxySharing: Boolean,
        socksUsername: String?,
        socksPassword: String?,
        udpEnabled: Boolean,
        bypassLan: Boolean,
        logLevel: String?,
        remoteDns: String?,
        domesticDns: String?,
        ipv6Enabled: Boolean,
        options: SingBoxOutboundBuilder.Options = SingBoxOutboundBuilder.Options(),
    ): JsonObject {
        val result = SingBoxOutboundBuilder.build(profile, options)
            ?: throw IllegalArgumentException(
                "Profile type ${profile.configType} is not supported by the sing-box core yet, " +
                    "or its required fields are missing"
            )

        val config = JsonObject()
        config.add("log", buildLog(logLevel))
        config.add(
            "dns",
            buildDns(
                remoteDns, domesticDns, ipv6Enabled,
                tcpOnlyProxy = profile.configType in TCP_ONLY_TYPES,
            )
        )
        config.add("inbounds", JsonArray().apply {
            add(buildMixedInbound(socksPort, proxySharing, socksUsername, socksPassword))
        })
        config.add("outbounds", buildOutbounds(result))
        result.endpoint?.let { endpoint ->
            config.add("endpoints", JsonArray().apply { add(endpoint) })
        }
        config.add("route", buildRoute(udpEnabled, bypassLan))
        config.add("experimental", JsonObject().apply {
            add("clash_api", JsonObject().apply {
                addProperty("external_controller", CLASH_API_LISTEN)
            })
        })
        return config
    }

    private fun buildLog(logLevel: String?): JsonObject {
        val level = when (logLevel?.trim()?.lowercase()) {
            "verbose", "trace" -> "trace"
            "debug" -> "debug"
            "info" -> "info"
            "warn", "warning", null, "" -> "warn"
            "error" -> "error"
            "none", "off" -> null
            else -> "warn"
        }
        return JsonObject().apply {
            if (level == null) {
                addProperty("disabled", true)
            } else {
                addProperty("level", level)
            }
            addProperty("timestamp", true)
        }
    }

    private fun buildDns(
        remoteDns: String?,
        domesticDns: String?,
        ipv6Enabled: Boolean,
        finalTag: String = TAG_DNS_REMOTE,
        tcpOnlyProxy: Boolean = false,
    ): JsonObject {
        val domestic = domesticDns?.trim().takeUnless { it.isNullOrEmpty() } ?: AppConfig.DNS_DIRECT
        val servers = JsonArray()
        servers.add(
            dnsServer(
                TAG_DNS_REMOTE, remoteDns ?: AppConfig.DNS_PROXY, AppConfig.TAG_PROXY,
                tcpOnlyDetour = tcpOnlyProxy,
            )
        )
        // No detour for the direct resolvers: dialing without a detour is
        // already direct, and the core rejects a detour to an empty
        // direct outbound at start ("detour to an empty direct outbound
        // makes no sense"), which kills the whole service.
        servers.add(dnsServer(TAG_DNS_DIRECT, domestic, null))
        // Bootstrap resolver for DNS server hostnames; plain domestic address,
        // dialed directly so resolution never depends on the proxy outbound.
        servers.add(JsonObject().apply {
            addProperty("type", "udp")
            addProperty("tag", TAG_DNS_LOCAL)
            addProperty("server", hostOf(domestic))
        })
        return JsonObject().apply {
            add("servers", servers)
            addProperty("final", finalTag)
            addProperty("strategy", if (ipv6Enabled) "prefer_ipv4" else "ipv4_only")
        }
    }

    /**
     * Maps one configured DNS address (plain IP/host, `https://` DoH or
     * `tls://` DoT, as accepted by the existing DNS settings) to a sing-box
     * DNS server object dialed through [detour], or directly when [detour]
     * is null. Never pass the direct outbound tag: the core rejects a
     * detour to an empty direct outbound at start.
     */
    private fun dnsServer(
        tag: String,
        address: String,
        detour: String?,
        tcpOnlyDetour: Boolean = false,
    ): JsonObject {
        val trimmed = address.trim()
        return JsonObject().apply {
            addProperty("tag", tag)
            when {
                trimmed.startsWith("https://", ignoreCase = true) -> {
                    val uri = URI(trimmed)
                    addProperty("type", "https")
                    addProperty("server", uri.host ?: trimmed)
                    if (uri.port > 0) addProperty("server_port", uri.port)
                    val path = uri.rawPath.takeUnless { it.isNullOrEmpty() || it == "/" }
                    if (path != null) addProperty("path", path)
                    addProperty("domain_resolver", TAG_DNS_LOCAL)
                }
                trimmed.startsWith("tls://", ignoreCase = true) -> {
                    val uri = URI(trimmed)
                    addProperty("type", "tls")
                    addProperty("server", uri.host ?: trimmed)
                    if (uri.port > 0) addProperty("server_port", uri.port)
                    addProperty("domain_resolver", TAG_DNS_LOCAL)
                }
                else -> {
                    // A plain resolver detoured through a TCP-only
                    // outbound must speak TCP; UDP can never exchange.
                    addProperty("type", if (tcpOnlyDetour) "tcp" else "udp")
                    addProperty("server", hostOf(trimmed))
                    portOf(trimmed)?.let { addProperty("server_port", it) }
                }
            }
            if (detour != null) addProperty("detour", detour)
        }
    }

    /** Host part of a plain `host`, `host:port` or `[ipv6]:port` address. */
    private fun hostOf(address: String): String {
        val trimmed = address.trim()
        if (trimmed.startsWith("[")) {
            return trimmed.substringAfter("[").substringBefore("]")
        }
        // A bare IPv6 address contains several colons and no port.
        if (trimmed.count { it == ':' } != 1) {
            return trimmed
        }
        return trimmed.substringBefore(":")
    }

    private fun portOf(address: String): Int? {
        val trimmed = address.trim()
        val portPart = when {
            trimmed.startsWith("[") -> trimmed.substringAfter("]:", "")
            trimmed.count { it == ':' } == 1 -> trimmed.substringAfter(":")
            else -> ""
        }
        return portPart.toIntOrNull()?.takeIf { it in 1..65535 }
    }

    private fun buildMixedInbound(
        socksPort: Int,
        proxySharing: Boolean,
        socksUsername: String?,
        socksPassword: String?,
    ): JsonObject {
        return JsonObject().apply {
            addProperty("type", "mixed")
            addProperty("tag", TAG_INBOUND)
            // Loopback unless the user enabled proxy sharing, matching the
            // Xray inbound. hev tun2socks and local apps dial loopback.
            addProperty("listen", if (proxySharing) "0.0.0.0" else AppConfig.LOOPBACK)
            addProperty("listen_port", socksPort)
            if (!socksUsername.isNullOrEmpty() && !socksPassword.isNullOrEmpty()) {
                add("users", JsonArray().apply {
                    add(JsonObject().apply {
                        addProperty("username", socksUsername)
                        addProperty("password", socksPassword)
                    })
                })
            }
        }
    }

    private fun buildOutbounds(result: SingBoxOutboundResult): JsonArray {
        return JsonArray().apply {
            result.outbound?.let { add(it) }
            result.extraOutbounds.forEach { add(it) }
            add(JsonObject().apply {
                addProperty("type", "direct")
                addProperty("tag", AppConfig.TAG_DIRECT)
            })
            add(JsonObject().apply {
                addProperty("type", "block")
                addProperty("tag", AppConfig.TAG_BLOCKED)
            })
        }
    }

    private fun buildRoute(udpEnabled: Boolean, bypassLan: Boolean): JsonObject {
        val rules = JsonArray()
        rules.add(JsonObject().apply {
            addProperty("action", "sniff")
        })
        rules.add(JsonObject().apply {
            addProperty("protocol", "dns")
            addProperty("action", "hijack-dns")
        })
        if (bypassLan) {
            rules.add(JsonObject().apply {
                addProperty("ip_is_private", true)
                addProperty("outbound", AppConfig.TAG_DIRECT)
            })
        }
        if (!udpEnabled) {
            // The mixed inbound has no UDP toggle; enforce the setting here.
            rules.add(JsonObject().apply {
                addProperty("network", "udp")
                addProperty("outbound", AppConfig.TAG_BLOCKED)
            })
        }
        return JsonObject().apply {
            add("rules", rules)
            addProperty("final", AppConfig.TAG_PROXY)
            // No auto_detect_interface: plain child process, no platform
            // interface monitor, no TUN inbound; the app is excluded from
            // the VPN so core sockets already bypass the tunnel.
            addProperty("default_domain_resolver", TAG_DNS_LOCAL)
        }
    }
}
