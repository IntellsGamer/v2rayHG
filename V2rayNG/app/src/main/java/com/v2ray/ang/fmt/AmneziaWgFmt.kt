package com.v2ray.ang.fmt

import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.fmt.SingBoxFmt.nullIfEmpty

/**
 * AmneziaWG share links. The form this client writes mirrors its
 * WireGuard link, with the obfuscation values added:
 * awg://<private-key>@host:port?publickey=…&presharedkey=…
 * &address=10.8.0.2/32&allowedips=0.0.0.0/0,::/0&mtu=1280&jc=4
 * &jmin=40&jmax=70&s1=15&s2=18&h1=…&h2=…&h3=…&h4=…#name
 * On import the snake_case spellings other clients write
 * (private_key, public_key, local_address, preshared_key) are read
 * too, as is a whole wg-quick style .conf carried base64-encoded in
 * an amneziawg:// (or awg://) link, and the same .conf text pasted
 * directly when it carries AmneziaWG values.
 *
 * The private key is the profile password; the WireGuard fields
 * ride in singBoxExtra under their desktop Wg* names.
 */
object AmneziaWgFmt : FmtBase() {
    fun parse(str: String): ProfileItem? {
        val payload = linkPayload(str)
        if (payload.isNotEmpty()) {
            val conf = SingBoxFmt.base64Decode(payload)
            if (conf.contains("[Interface]", ignoreCase = true)) {
                val fromConf = parseConfig(conf)
                if (!fromConf.isNullOrEmpty()) {
                    val name = fragmentOf(str)
                    if (name.isNotEmpty()) {
                        fromConf[0].remarks = name
                    }
                    return fromConf[0]
                }
                return null
            }
        }

        val link = SingBoxFmt.parseLink(str) ?: return null
        if (link.host.isEmpty()) return null
        val config = ProfileItem.create(EConfigType.AMNEZIAWG)
        config.server = link.host
        config.serverPort = (link.port?.takeIf { it > 0 } ?: 51820).toString()
        config.remarks = link.remarks
        config.password = SingBoxFmt.decode(link.rawUserInfo)
        if (config.password.isNullOrEmpty()) {
            config.password =
                SingBoxFmt.firstQueryValue(link.query, "privatekey", "private_key")
        }
        config.singBoxExtra = SingBoxFmt.ExtraBuilder()
            .putString("WgPublicKey", SingBoxFmt.firstQueryValue(link.query, "publickey", "public_key").nullIfEmpty())
            .putString("WgPresharedKey", SingBoxFmt.firstQueryValue(link.query, "presharedkey", "preshared_key").nullIfEmpty())
            .putString("WgReserved", SingBoxFmt.queryValue(link.query, "reserved").nullIfEmpty())
            .putString("WgInterfaceAddress", SingBoxFmt.firstQueryValue(link.query, "address", "local_address", "ip").nullIfEmpty())
            .putInt("WgMtu", SingBoxFmt.queryInt(link.query, "mtu"))
            .putString("WgDns", SingBoxFmt.queryValue(link.query, "dns").nullIfEmpty())
            .putInt("AwgJc", SingBoxFmt.queryInt(link.query, "jc"))
            .putInt("AwgJmin", SingBoxFmt.queryInt(link.query, "jmin"))
            .putInt("AwgJmax", SingBoxFmt.queryInt(link.query, "jmax"))
            .putInt("AwgS1", SingBoxFmt.queryInt(link.query, "s1"))
            .putInt("AwgS2", SingBoxFmt.queryInt(link.query, "s2"))
            .putInt("AwgS3", SingBoxFmt.queryInt(link.query, "s3"))
            .putInt("AwgS4", SingBoxFmt.queryInt(link.query, "s4"))
            .putString("AwgH1", SingBoxFmt.queryValue(link.query, "h1").nullIfEmpty())
            .putString("AwgH2", SingBoxFmt.queryValue(link.query, "h2").nullIfEmpty())
            .putString("AwgH3", SingBoxFmt.queryValue(link.query, "h3").nullIfEmpty())
            .putString("AwgH4", SingBoxFmt.queryValue(link.query, "h4").nullIfEmpty())
            .putString("AwgI1", SingBoxFmt.queryValue(link.query, "i1").nullIfEmpty())
            .putString("AwgI2", SingBoxFmt.queryValue(link.query, "i2").nullIfEmpty())
            .putString("AwgI3", SingBoxFmt.queryValue(link.query, "i3").nullIfEmpty())
            .putString("AwgI4", SingBoxFmt.queryValue(link.query, "i4").nullIfEmpty())
            .putString("AwgI5", SingBoxFmt.queryValue(link.query, "i5").nullIfEmpty())
            .putString("AwgAllowedIps", SingBoxFmt.firstQueryValue(link.query, "allowedips", "allowed_ips").nullIfEmpty())
            .putInt("AwgKeepalive", SingBoxFmt.queryInt(link.query, "keepalive", "persistentkeepalive"))
            .build()
        return config
    }

    fun toUri(config: ProfileItem): String {
        val extra = SingBoxFmt.extraObject(config)
        val dicQuery = LinkedHashMap<String, String>()
        SingBoxFmt.addQuery(dicQuery, "publickey", SingBoxFmt.extraString(extra, "WgPublicKey"))
        SingBoxFmt.addQuery(dicQuery, "presharedkey", SingBoxFmt.extraString(extra, "WgPresharedKey"))
        SingBoxFmt.addQuery(dicQuery, "address", SingBoxFmt.extraString(extra, "WgInterfaceAddress"))
        SingBoxFmt.addQuery(dicQuery, "allowedips", SingBoxFmt.extraString(extra, "AwgAllowedIps"))
        SingBoxFmt.addQuery(dicQuery, "reserved", SingBoxFmt.extraString(extra, "WgReserved"))
        SingBoxFmt.extraInt(extra, "WgMtu")?.takeIf { it > 0 }?.let {
            dicQuery["mtu"] = it.toString()
        }
        SingBoxFmt.addQuery(dicQuery, "dns", SingBoxFmt.extraString(extra, "WgDns"))
        SingBoxFmt.extraInt(extra, "AwgKeepalive")?.takeIf { it > 0 }?.let {
            dicQuery["keepalive"] = it.toString()
        }
        for ((key, extraKey) in listOf(
            "jc" to "AwgJc", "jmin" to "AwgJmin", "jmax" to "AwgJmax",
            "s1" to "AwgS1", "s2" to "AwgS2", "s3" to "AwgS3", "s4" to "AwgS4",
        )) {
            SingBoxFmt.extraInt(extra, extraKey)?.takeIf { it > 0 }?.let {
                dicQuery[key] = it.toString()
            }
        }
        for (key in listOf("h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5")) {
            SingBoxFmt.addQuery(
                dicQuery, key,
                SingBoxFmt.extraString(extra, "Awg${key.uppercase()}"),
            )
        }
        val authority = "${SingBoxFmt.encode(config.password ?: "")}" +
            "@${SingBoxFmt.ipv6Host(config.server.orEmpty())}:${SingBoxFmt.portOf(config)}"
        return SingBoxFmt.buildUriPart(authority, dicQuery, config)
    }

    /**
     * A wg-quick style .conf with AmneziaWG values in [Interface]
     * (Jc, Jmin, Jmax, S1-S4, H1-H4, I1-I5), one profile per peer.
     */
    fun parseConfig(strData: String): List<ProfileItem>? {
        val interfaceDic = HashMap<String, String>()
        val peerDicList = mutableListOf<HashMap<String, String>>()
        var currentDic = interfaceDic
        for (rawLine in strData.split('\n')) {
            val line = rawLine.trim()
            if (line.isEmpty() || line.startsWith('#') || line.startsWith(';')) {
                continue
            }
            if (line.equals("[Interface]", ignoreCase = true)) {
                currentDic = interfaceDic
                continue
            }
            if (line.equals("[Peer]", ignoreCase = true)) {
                val peerDic = HashMap<String, String>()
                peerDicList.add(peerDic)
                currentDic = peerDic
                continue
            }
            if (line.startsWith('[')) {
                continue
            }
            val idx = line.indexOf('=')
            if (idx <= 0) {
                continue
            }
            val key = line.substring(0, idx).trim().lowercase()
            var value = line.substring(idx + 1).trim()
            if ((key == "address" || key == "dns")
                && !currentDic[key].isNullOrEmpty()
            ) {
                value = "${currentDic[key]}, $value"
            }
            currentDic[key] = value
        }

        val privateKey = interfaceDic["privatekey"]
        if (privateKey.isNullOrEmpty()) {
            return null
        }
        fun get(key: String): String? = interfaceDic[key.lowercase()].nullIfEmpty()
        fun getInt(key: String): Int? = get(key)?.toIntOrNull()?.takeIf { it > 0 }

        val resultList = mutableListOf<ProfileItem>()
        for (peerDic in peerDicList) {
            val endpoint = peerDic["endpoint"]
            if (endpoint.isNullOrEmpty()) continue
            val (peerAddress, peerPort) = parseEndpoint(endpoint) ?: continue
            fun peerGet(key: String): String? = peerDic[key.lowercase()].nullIfEmpty()

            val config = ProfileItem.create(EConfigType.AMNEZIAWG)
            config.remarks = "AmneziaWG Peer ${resultList.size + 1}"
            config.server = peerAddress
            config.serverPort = peerPort.toString()
            config.password = privateKey
            config.singBoxExtra = SingBoxFmt.ExtraBuilder()
                .putString("WgPublicKey", peerGet("PublicKey"))
                .putString("WgPresharedKey", peerGet("PresharedKey"))
                .putString("WgInterfaceAddress", get("Address"))
                .putString("WgReserved", peerGet("Reserved"))
                .putInt("WgMtu", getInt("MTU"))
                .putString("WgDns", get("DNS"))
                .putInt("AwgJc", getInt("Jc"))
                .putInt("AwgJmin", getInt("Jmin"))
                .putInt("AwgJmax", getInt("Jmax"))
                .putInt("AwgS1", getInt("S1"))
                .putInt("AwgS2", getInt("S2"))
                .putInt("AwgS3", getInt("S3"))
                .putInt("AwgS4", getInt("S4"))
                .putString("AwgH1", get("H1"))
                .putString("AwgH2", get("H2"))
                .putString("AwgH3", get("H3"))
                .putString("AwgH4", get("H4"))
                .putString("AwgI1", get("I1"))
                .putString("AwgI2", get("I2"))
                .putString("AwgI3", get("I3"))
                .putString("AwgI4", get("I4"))
                .putString("AwgI5", get("I5"))
                .putString("AwgAllowedIps", peerGet("AllowedIPs"))
                .putInt(
                    "AwgKeepalive",
                    peerGet("PersistentKeepalive")?.toIntOrNull()?.takeIf { it > 0 },
                )
                .build()
            resultList.add(config)
        }
        return resultList
    }

    /**
     * Whether a pasted .conf carries AmneziaWG values, so it imports
     * as AmneziaWG instead of plain WireGuard.
     */
    fun hasAmneziaValues(strData: String): Boolean {
        val keys = setOf("jc", "jmin", "jmax", "s1", "s2", "h1", "i1")
        for (rawLine in strData.split('\n')) {
            val line = rawLine.trim()
            val idx = line.indexOf('=')
            if (idx <= 0) continue
            if (line.substring(0, idx).trim().lowercase() in keys) {
                return true
            }
        }
        return false
    }

    private fun linkPayload(str: String): String {
        val schemeEnd = str.indexOf("://")
        if (schemeEnd < 0) return ""
        var rest = str.substring(schemeEnd + 3)
        val hash = rest.indexOf('#')
        if (hash >= 0) {
            rest = rest.substring(0, hash)
        }
        // A URL-form link has an authority and query; a config-file
        // link is one base64 block with neither '@' nor '?'.
        return if (rest.contains('@') || rest.contains('?')) "" else rest.trim()
    }

    private fun fragmentOf(str: String): String {
        val hash = str.indexOf('#')
        return if (hash >= 0) SingBoxFmt.decode(str.substring(hash + 1)) else ""
    }

    private fun parseEndpoint(endpoint: String): Pair<String, Int>? {
        val trimmed = endpoint.trim()
        if (trimmed.startsWith("[")) {
            val close = trimmed.indexOf(']')
            if (close <= 1) return null
            val address = trimmed.substring(1, close)
            var port = 51820
            val rest = trimmed.substring(close + 1)
            if (rest.startsWith(":")) {
                rest.substring(1).toIntOrNull()?.takeIf { it in 1..65535 }?.let { port = it }
            }
            return if (address.isNotEmpty()) address to port else null
        }
        val split = trimmed.lastIndexOf(':')
        if (split > 0) {
            trimmed.substring(split + 1).toIntOrNull()?.takeIf { it in 1..65535 }?.let { port ->
                val address = trimmed.substring(0, split)
                return if (address.isNotEmpty()) address to port else null
            }
        }
        return if (trimmed.isNotEmpty()) trimmed to 51820 else null
    }
}
