package com.v2ray.ang.fmt

import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.fmt.SingBoxFmt.nullIfEmpty

/**
 * OpenVPN share links. The form other clients write, and this one
 * exports, carries the whole .ovpn profile base64-encoded:
 * ovpn://<base64 of the .ovpn file>#name. A username/password pair
 * may follow as query parameters when the profile has none inline.
 * On import a plain authority form is also read:
 * ovpn://user:pass@host:port?proto=udp&ca=<base64url PEM>…
 *
 * The .ovpn parser reads remote (all of them), proto, port, inline
 * auth-user-pass credentials, the inline ca/cert/key/tls-auth/
 * tls-crypt/tls-crypt-v2 blocks, cipher, data-ciphers, auth,
 * key-direction, remote-cert-tls, verify-x509-name and tun-mtu.
 * Directives with no counterpart in the core endpoint are not kept.
 * The first remote is the profile server/port; further remotes ride
 * in OvpnServers, comma-joined as host:port[:proto].
 */
object OpenVpnFmt : FmtBase() {
    private val networks = setOf("udp", "tcp", "udp4", "udp6", "tcp4", "tcp6")

    fun parse(str: String): ProfileItem? {
        val text = str.trim()
        val schemeEnd = text.indexOf("://")
        if (schemeEnd < 0) return null
        var rest = text.substring(schemeEnd + 3)
        var name = ""
        val hash = rest.indexOf('#')
        if (hash >= 0) {
            name = SingBoxFmt.decode(rest.substring(hash + 1))
            rest = rest.substring(0, hash)
        }
        var queryText = ""
        val question = rest.indexOf('?')
        if (question >= 0) {
            queryText = rest.substring(question + 1)
            rest = rest.substring(0, question)
        }

        if (!rest.contains('@')) {
            val profile = SingBoxFmt.base64Decode(rest.trim())
            if (profile.isEmpty()) return null
            val query = SingBoxFmt.parseQuery(queryText)
            return parseProfile(
                profile, name,
                SingBoxFmt.firstQueryValue(query, "username", "user"),
                SingBoxFmt.firstQueryValue(query, "password", "pass"),
            )
        }

        val (config, link) = SingBoxFmt.resolveUserPassLink(str, EConfigType.OPENVPN, 1194)
            ?: return null
        val query = link.query
        config.singBoxExtra = SingBoxFmt.ExtraBuilder()
            .putString("OvpnNetwork", normalizeNetwork(SingBoxFmt.firstQueryValue(query, "proto", "network")))
            .putString("OvpnServers", SingBoxFmt.queryValue(query, "servers").nullIfEmpty())
            .putString("OvpnCa", SingBoxFmt.decodeMaterial(SingBoxFmt.queryValue(query, "ca")))
            .putString("OvpnCert", SingBoxFmt.decodeMaterial(SingBoxFmt.queryValue(query, "cert")))
            .putString("OvpnKey", SingBoxFmt.decodeMaterial(SingBoxFmt.queryValue(query, "key")))
            .putString("OvpnCipher", SingBoxFmt.queryValue(query, "cipher").nullIfEmpty())
            .putString("OvpnDataCiphers", SingBoxFmt.firstQueryValue(query, "data_ciphers", "data-ciphers").nullIfEmpty())
            .putString("OvpnAuth", SingBoxFmt.queryValue(query, "auth").nullIfEmpty())
            .putString("OvpnTlsAuthKey", SingBoxFmt.decodeMaterial(SingBoxFmt.firstQueryValue(query, "tls_auth", "tls-auth")))
            .putString("OvpnTlsCryptKey", SingBoxFmt.decodeMaterial(SingBoxFmt.firstQueryValue(query, "tls_crypt", "tls-crypt")))
            .putString("OvpnTlsCryptV2Key", SingBoxFmt.decodeMaterial(SingBoxFmt.firstQueryValue(query, "tls_crypt_v2", "tls-crypt-v2")))
            .putString("OvpnKeyDirection", SingBoxFmt.firstQueryValue(query, "key_direction", "key-direction").nullIfEmpty())
            .putString("OvpnRemoteCertTls", SingBoxFmt.firstQueryValue(query, "remote_cert_tls", "remote-cert-tls").nullIfEmpty())
            .putInt("OvpnMtu", SingBoxFmt.queryInt(query, "mtu"))
            .build()
        return config
    }

    fun toUri(config: ProfileItem): String =
        SingBoxFmt.base64UrlEncode(buildProfile(config)) + SingBoxFmt.remarkPart(config)

    /**
     * The .ovpn text a profile exports as. Credentials ride in an
     * inline auth-user-pass block so the link is self-contained.
     */
    fun buildProfile(config: ProfileItem): String {
        val extra = SingBoxFmt.extraObject(config)
        val lines = mutableListOf(
            "client",
            "dev tun",
            "proto ${normalizeNetwork(SingBoxFmt.extraString(extra, "OvpnNetwork")) ?: "udp"}",
            "remote ${config.server.orEmpty()} ${SingBoxFmt.portOf(config)}",
        )
        for (server in splitServers(SingBoxFmt.extraString(extra, "OvpnServers"))) {
            lines.add(
                if (server.third.isNotEmpty()) {
                    "remote ${server.first} ${server.second} ${server.third}"
                } else {
                    "remote ${server.first} ${server.second}"
                },
            )
        }
        lines.add("resolv-retry infinite")
        lines.add("nobind")
        lines.add("persist-key")
        lines.add("persist-tun")
        if (!config.username.isNullOrEmpty() || !config.password.isNullOrEmpty()) {
            lines.add("<auth-user-pass>")
            lines.add(config.username ?: "")
            lines.add(config.password ?: "")
            lines.add("</auth-user-pass>")
        }
        SingBoxFmt.extraString(extra, "OvpnCipher")?.let { lines.add("cipher $it") }
        SingBoxFmt.extraString(extra, "OvpnDataCiphers")?.let { lines.add("data-ciphers $it") }
        SingBoxFmt.extraString(extra, "OvpnAuth")?.let { lines.add("auth $it") }
        SingBoxFmt.extraString(extra, "OvpnRemoteCertTls")?.let {
            lines.add("remote-cert-tls $it")
        }
        if (!config.sni.isNullOrEmpty()) {
            lines.add("verify-x509-name ${config.sni} name")
        }
        SingBoxFmt.extraInt(extra, "OvpnMtu")?.takeIf { it > 0 }?.let {
            lines.add("tun-mtu $it")
        }
        val keyDirection = SingBoxFmt.extraString(extra, "OvpnKeyDirection")
        if (!keyDirection.isNullOrEmpty()
            && !SingBoxFmt.extraString(extra, "OvpnTlsAuthKey").isNullOrEmpty()
        ) {
            lines.add("key-direction $keyDirection")
        }
        addBlock(lines, "ca", SingBoxFmt.extraString(extra, "OvpnCa"))
        addBlock(lines, "cert", SingBoxFmt.extraString(extra, "OvpnCert"))
        addBlock(lines, "key", SingBoxFmt.extraString(extra, "OvpnKey"))
        addBlock(lines, "tls-auth", SingBoxFmt.extraString(extra, "OvpnTlsAuthKey"))
        addBlock(lines, "tls-crypt", SingBoxFmt.extraString(extra, "OvpnTlsCryptKey"))
        addBlock(lines, "tls-crypt-v2", SingBoxFmt.extraString(extra, "OvpnTlsCryptV2Key"))
        return lines.joinToString("\n") + "\n"
    }

    /**
     * Read a .ovpn profile text into a profile. The username and
     * password arguments are used when the profile carries none.
     */
    fun parseProfile(
        profile: String,
        name: String = "",
        username: String = "",
        password: String = "",
    ): ProfileItem? {
        if (profile.isEmpty()) return null
        val remotes = mutableListOf<Triple<String, Int, String>>()
        val blocks = HashMap<String, String>()
        var proto: String? = null
        var cipher: String? = null
        var dataCiphers: String? = null
        var auth: String? = null
        var keyDirection: String? = null
        var remoteCertTls: String? = null
        var verifyName: String? = null
        var mtu: Int? = null
        var defaultPort = 1194

        val lines = profile.replace("\r\n", "\n").split('\n')
        var i = 0
        while (i < lines.size) {
            val line = lines[i].trim()
            i++
            if (line.isEmpty() || line.startsWith('#') || line.startsWith(';')) {
                continue
            }
            if (line.startsWith('<') && line.endsWith('>') && !line.startsWith("</")) {
                val tag = line.substring(1, line.length - 1).trim().lowercase()
                val body = mutableListOf<String>()
                while (i < lines.size) {
                    val bodyLine = lines[i]
                    i++
                    if (bodyLine.trim().equals("</$tag>", ignoreCase = true)) {
                        break
                    }
                    body.add(bodyLine)
                }
                blocks[tag] = body.joinToString("\n").trim()
                continue
            }

            val parts = line.split(' ', '\t').filter { it.isNotEmpty() }
            if (parts.isEmpty()) continue
            val args = parts.drop(1)
            when (parts[0].lowercase()) {
                "remote" -> if (args.isNotEmpty()) {
                    remotes.add(
                        Triple(
                            args[0],
                            if (args.size >= 2) args[1].toIntOrNull() ?: 0 else 0,
                            if (args.size >= 3) normalizeNetwork(args[2]) ?: "" else "",
                        ),
                    )
                }
                "proto" -> if (args.isNotEmpty()) proto = normalizeNetwork(args[0])
                "port" -> if (args.isNotEmpty()) {
                    args[0].toIntOrNull()?.let { defaultPort = it }
                }
                "cipher" -> if (args.isNotEmpty()) cipher = args[0]
                "data-ciphers" -> if (args.isNotEmpty()) dataCiphers = args[0]
                "auth" -> if (args.isNotEmpty()) auth = args[0]
                "key-direction" -> if (args.isNotEmpty()) {
                    keyDirection = normalizeKeyDirection(args[0])
                }
                "remote-cert-tls" -> if (args.isNotEmpty()) {
                    remoteCertTls = args[0].lowercase()
                }
                "verify-x509-name" -> if (args.isNotEmpty()) {
                    verifyName = args[0].trim('\'', '"')
                }
                "tun-mtu" -> if (args.isNotEmpty()) {
                    mtu = args[0].toIntOrNull()?.takeIf { it > 0 }
                }
            }
        }

        if (remotes.isEmpty()) return null
        val first = remotes[0]
        val config = ProfileItem.create(EConfigType.OPENVPN)
        config.server = first.first
        config.serverPort = (first.second.takeIf { it > 0 } ?: defaultPort).toString()
        config.remarks = name.nullIfEmpty() ?: first.first
        config.sni = verifyName
        config.username = username
        config.password = password
        blocks["auth-user-pass"]?.let { credentials ->
            val credentialLines = credentials.split('\n')
            if (credentialLines.isNotEmpty() && credentialLines[0].trim().isNotEmpty()) {
                config.username = credentialLines[0].trim()
            }
            if (credentialLines.size >= 2 && credentialLines[1].trim().isNotEmpty()) {
                config.password = credentialLines[1].trim()
            }
        }
        fun block(tag: String): String? = blocks[tag].nullIfEmpty()
        val extraServers = remotes.drop(1).map { remote ->
            if (remote.third.isNotEmpty()) {
                "${remote.first}:${remote.second}:${remote.third}"
            } else {
                "${remote.first}:${remote.second.takeIf { it > 0 } ?: defaultPort}"
            }
        }
        config.singBoxExtra = SingBoxFmt.ExtraBuilder()
            .putString("OvpnNetwork", first.third.nullIfEmpty() ?: proto)
            .putString(
                "OvpnServers",
                if (extraServers.isNotEmpty()) extraServers.joinToString(",") else null,
            )
            .putString("OvpnCa", block("ca"))
            .putString("OvpnCert", block("cert"))
            .putString("OvpnKey", block("key"))
            .putString("OvpnCipher", cipher)
            .putString("OvpnDataCiphers", dataCiphers)
            .putString("OvpnAuth", auth)
            .putString("OvpnTlsAuthKey", block("tls-auth"))
            .putString("OvpnTlsCryptKey", block("tls-crypt"))
            .putString("OvpnTlsCryptV2Key", block("tls-crypt-v2"))
            .putString("OvpnKeyDirection", keyDirection)
            .putString("OvpnRemoteCertTls", remoteCertTls)
            .putInt("OvpnMtu", mtu)
            .build()
        return config
    }

    internal fun normalizeNetwork(value: String?): String? {
        val network = value?.trim()?.lowercase()
        return if (!network.isNullOrEmpty() && network in networks) network else null
    }

    /**
     * A .ovpn key-direction (0/1) as the core names it: 0 is the
     * server direction, 1 the client direction.
     */
    internal fun normalizeKeyDirection(value: String?): String? =
        when (value?.trim()?.lowercase()) {
            "0", "server" -> "server"
            "1", "client" -> "client"
            else -> null
        }

    internal fun splitServers(servers: String?): List<Triple<String, Int, String>> {
        val result = mutableListOf<Triple<String, Int, String>>()
        if (servers.isNullOrEmpty()) return result
        for (entry in servers.split(',').filter { it.isNotEmpty() }) {
            val parts = entry.trim().split(':')
            val lastPort = parts.lastOrNull()?.toIntOrNull()?.takeIf { it > 0 }
            if (parts.size >= 2 && lastPort != null) {
                result.add(Triple(parts.dropLast(1).joinToString(":"), lastPort, ""))
            } else if (parts.size >= 3) {
                val portWithProto = parts[parts.size - 2].toIntOrNull()?.takeIf { it > 0 }
                if (portWithProto != null) {
                    result.add(
                        Triple(
                            parts.dropLast(2).joinToString(":"),
                            portWithProto,
                            normalizeNetwork(parts.last()) ?: "",
                        ),
                    )
                }
            }
        }
        return result
    }

    private fun addBlock(lines: MutableList<String>, tag: String, body: String?) {
        if (body.isNullOrEmpty()) return
        lines.add("<$tag>")
        lines.add(body.trim())
        lines.add("</$tag>")
    }
}
