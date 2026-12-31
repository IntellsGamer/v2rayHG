package com.v2ray.ang.fmt

import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.fmt.SingBoxFmt.nullIfEmpty

/**
 * OpenConnect share links, in the form the Hiddify core's link
 * parser reads: openconnect://user:pass@server:port/path
 * ?flavor=anyconnect&group=name&sni=name&insecure=1&pin=pin-sha256:…
 * &no_udp=1&secret=…&bmtu=1300#name. The port is 443 when left out.
 * cookie, ca/cert/key (base64url PEM) and totp parameters are read
 * too. Interactive SSO/browser login cannot run inside a profile; a
 * cookie obtained elsewhere carries such a session.
 */
object OpenConnectFmt : FmtBase() {
    private val flavors = setOf("anyconnect", "gp", "fortinet", "f5", "pulse", "nc")

    fun parse(str: String): ProfileItem? {
        val (config, link) =
            SingBoxFmt.resolveUserPassLink(str, EConfigType.OPENCONNECT, 443) ?: return null
        val query = link.query
        config.singBoxExtra = SingBoxFmt.ExtraBuilder()
            .putString("OcFlavor", normalizeFlavor(SingBoxFmt.firstQueryValue(query, "flavor", "protocol")))
            .putString("OcAuthGroup", SingBoxFmt.firstQueryValue(query, "group", "auth_group").nullIfEmpty())
            .putString("OcCookie", SingBoxFmt.queryValue(query, "cookie").nullIfEmpty())
            .putString("OcCamouflageSecret", SingBoxFmt.firstQueryValue(query, "secret", "camouflage_secret").nullIfEmpty())
            .putString("OcPath", link.path.nullIfEmpty())
            .putBoolean(
                "OcNoUdp",
                if (SingBoxFmt.queryBool(query, "no_udp") == true) true else null,
            )
            .putString("OcPin", SingBoxFmt.queryValue(query, "pin").nullIfEmpty())
            .putString("OcCa", SingBoxFmt.decodeMaterial(SingBoxFmt.queryValue(query, "ca")))
            .putString("OcClientCert", SingBoxFmt.decodeMaterial(SingBoxFmt.queryValue(query, "cert")))
            .putString("OcClientKey", SingBoxFmt.decodeMaterial(SingBoxFmt.queryValue(query, "key")))
            .putInt("OcBaseMtu", SingBoxFmt.queryInt(query, "bmtu", "base_mtu"))
            .putString("OcTotpSecret", SingBoxFmt.firstQueryValue(query, "totp", "token_secret").nullIfEmpty())
            .build()
        return config
    }

    fun toUri(config: ProfileItem): String {
        val extra = SingBoxFmt.extraObject(config)
        val dicQuery = LinkedHashMap<String, String>()
        SingBoxFmt.addQuery(dicQuery, "flavor", normalizeFlavor(SingBoxFmt.extraString(extra, "OcFlavor")))
        SingBoxFmt.addQuery(dicQuery, "group", SingBoxFmt.extraString(extra, "OcAuthGroup"))
        SingBoxFmt.addTlsQuery(dicQuery, config)
        SingBoxFmt.addQuery(dicQuery, "pin", SingBoxFmt.extraString(extra, "OcPin"))
        SingBoxFmt.addBoolQuery(dicQuery, "no_udp", SingBoxFmt.extraBoolean(extra, "OcNoUdp"))
        SingBoxFmt.addQuery(dicQuery, "secret", SingBoxFmt.extraString(extra, "OcCamouflageSecret"))
        SingBoxFmt.extraInt(extra, "OcBaseMtu")?.takeIf { it > 0 }?.let {
            dicQuery["bmtu"] = it.toString()
        }
        SingBoxFmt.addQuery(dicQuery, "cookie", SingBoxFmt.extraString(extra, "OcCookie"))
        SingBoxFmt.addMaterialQuery(dicQuery, "ca", SingBoxFmt.extraString(extra, "OcCa"))
        SingBoxFmt.addMaterialQuery(dicQuery, "cert", SingBoxFmt.extraString(extra, "OcClientCert"))
        SingBoxFmt.addMaterialQuery(dicQuery, "key", SingBoxFmt.extraString(extra, "OcClientKey"))
        SingBoxFmt.addQuery(dicQuery, "totp", SingBoxFmt.extraString(extra, "OcTotpSecret"))
        return SingBoxFmt.buildUserPassUriPart(
            config,
            SingBoxFmt.encodePath(SingBoxFmt.extraString(extra, "OcPath")),
            dicQuery,
        )
    }

    internal fun normalizeFlavor(value: String?): String? {
        var flavor = value?.trim()?.lowercase()
        if (flavor == "ocserv") {
            flavor = "anyconnect"
        }
        return if (!flavor.isNullOrEmpty() && flavor in flavors) flavor else null
    }
}

/**
 * IKEv2 share links. There is no standard form, so this client
 * reads and writes ikev2://user:pass@server:500?psk=…&local_id=…
 * &remote_id=…&transport=udp&ca=<base64url PEM>&cert=…&key=…#name.
 * The port is 500 when left out. Username/password are the EAP
 * credentials; a pre-shared key or a client certificate can stand
 * in for them.
 */
object Ikev2Fmt : FmtBase() {
    private val transports = setOf("udp", "udp_encapsulation", "tcp")

    fun parse(str: String): ProfileItem? {
        val (config, link) =
            SingBoxFmt.resolveUserPassLink(str, EConfigType.IKEV2, 500) ?: return null
        val query = link.query
        config.singBoxExtra = SingBoxFmt.ExtraBuilder()
            .putString("IkePsk", SingBoxFmt.firstQueryValue(query, "psk", "pre_shared_key").nullIfEmpty())
            .putString("IkeLocalId", SingBoxFmt.queryValue(query, "local_id").nullIfEmpty())
            .putString("IkeRemoteId", SingBoxFmt.queryValue(query, "remote_id").nullIfEmpty())
            .putString("IkeCa", SingBoxFmt.decodeMaterial(SingBoxFmt.queryValue(query, "ca")))
            .putString("IkeClientCert", SingBoxFmt.decodeMaterial(SingBoxFmt.queryValue(query, "cert")))
            .putString("IkeClientKey", SingBoxFmt.decodeMaterial(SingBoxFmt.queryValue(query, "key")))
            .putString("IkeTransport", normalizeTransport(SingBoxFmt.queryValue(query, "transport")))
            .build()
        return config
    }

    fun toUri(config: ProfileItem): String {
        val extra = SingBoxFmt.extraObject(config)
        val dicQuery = LinkedHashMap<String, String>()
        SingBoxFmt.addQuery(dicQuery, "psk", SingBoxFmt.extraString(extra, "IkePsk"))
        SingBoxFmt.addQuery(dicQuery, "local_id", SingBoxFmt.extraString(extra, "IkeLocalId"))
        SingBoxFmt.addQuery(dicQuery, "remote_id", SingBoxFmt.extraString(extra, "IkeRemoteId"))
        SingBoxFmt.addQuery(
            dicQuery, "transport",
            normalizeTransport(SingBoxFmt.extraString(extra, "IkeTransport")),
        )
        SingBoxFmt.addMaterialQuery(dicQuery, "ca", SingBoxFmt.extraString(extra, "IkeCa"))
        SingBoxFmt.addMaterialQuery(dicQuery, "cert", SingBoxFmt.extraString(extra, "IkeClientCert"))
        SingBoxFmt.addMaterialQuery(dicQuery, "key", SingBoxFmt.extraString(extra, "IkeClientKey"))
        return SingBoxFmt.buildUserPassUriPart(config, "", dicQuery)
    }

    internal fun normalizeTransport(value: String?): String? {
        val transport = value?.trim()?.lowercase()
        return if (!transport.isNullOrEmpty() && transport in transports) transport else null
    }
}

/**
 * SSTP share links, in the form the Hiddify core's link parser
 * reads: sstp://user:pass@server:port?sni=name&insecure=1
 * &auth=mschapv2,mschap&mppe=1&host=name&identity=name#name. The
 * port is 443 when left out. A path and ca/cert/key (base64url
 * PEM) parameters are read too.
 */
object SstpFmt : FmtBase() {
    private val authMethods = setOf(
        "mschapv2", "eap-mschapv2", "peap", "mschap", "chap", "pap", "eap-tls", "eap-md5",
    )

    fun parse(str: String): ProfileItem? {
        val (config, link) =
            SingBoxFmt.resolveUserPassLink(str, EConfigType.SSTP, 443) ?: return null
        val query = link.query
        config.singBoxExtra = SingBoxFmt.ExtraBuilder()
            .putString(
                "SstpAuthMethods",
                normalizeAuthMethods(SingBoxFmt.firstQueryValue(query, "auth", "auth_methods")),
            )
            .putBoolean(
                "SstpMppe",
                if (SingBoxFmt.queryBool(query, "mppe") == true) true else null,
            )
            .putString("SstpHost", SingBoxFmt.queryValue(query, "host").nullIfEmpty())
            .putString("SstpPath", link.path.nullIfEmpty())
            .putString("SstpIdentity", SingBoxFmt.queryValue(query, "identity").nullIfEmpty())
            .putString("SstpCa", SingBoxFmt.decodeMaterial(SingBoxFmt.queryValue(query, "ca")))
            .putString("SstpClientCert", SingBoxFmt.decodeMaterial(SingBoxFmt.queryValue(query, "cert")))
            .putString("SstpClientKey", SingBoxFmt.decodeMaterial(SingBoxFmt.queryValue(query, "key")))
            .build()
        return config
    }

    fun toUri(config: ProfileItem): String {
        val extra = SingBoxFmt.extraObject(config)
        val dicQuery = LinkedHashMap<String, String>()
        SingBoxFmt.addTlsQuery(dicQuery, config)
        SingBoxFmt.addQuery(
            dicQuery, "auth",
            normalizeAuthMethods(SingBoxFmt.extraString(extra, "SstpAuthMethods")),
        )
        SingBoxFmt.addBoolQuery(dicQuery, "mppe", SingBoxFmt.extraBoolean(extra, "SstpMppe"))
        SingBoxFmt.addQuery(dicQuery, "host", SingBoxFmt.extraString(extra, "SstpHost"))
        SingBoxFmt.addQuery(dicQuery, "identity", SingBoxFmt.extraString(extra, "SstpIdentity"))
        SingBoxFmt.addMaterialQuery(dicQuery, "ca", SingBoxFmt.extraString(extra, "SstpCa"))
        SingBoxFmt.addMaterialQuery(dicQuery, "cert", SingBoxFmt.extraString(extra, "SstpClientCert"))
        SingBoxFmt.addMaterialQuery(dicQuery, "key", SingBoxFmt.extraString(extra, "SstpClientKey"))
        return SingBoxFmt.buildUserPassUriPart(
            config,
            SingBoxFmt.encodePath(SingBoxFmt.extraString(extra, "SstpPath")),
            dicQuery,
        )
    }

    internal fun normalizeAuthMethods(value: String?): String? {
        if (value.isNullOrEmpty()) return null
        val methods = value.split(',')
            .map { it.trim().lowercase() }
            .filter { it in authMethods }
            .distinct()
        return if (methods.isNotEmpty()) methods.joinToString(",") else null
    }
}

/**
 * Tailscale share links. There is no standard form, so this client
 * reads and writes tailscale://<auth-key>@?control_url=https://…
 * &hostname=name&exit_node=name&accept_routes=1&ephemeral=1#name.
 * The auth key may also ride in an auth_key parameter, and the
 * hostname as the link host. Without an auth key the core can only
 * reuse a login state it already has.
 */
object TailscaleFmt : FmtBase() {
    fun parse(str: String): ProfileItem? {
        val link = SingBoxFmt.parseLink(str) ?: return null
        val query = link.query
        val config = ProfileItem.create(EConfigType.TAILSCALE)
        config.server = ""
        config.serverPort = "0"
        config.remarks = SingBoxFmt.serverlessRemarks(link)
        config.singBoxExtra = SingBoxFmt.ExtraBuilder()
            .putString(
                "TsAuthKey",
                SingBoxFmt.decode(link.rawUserInfo).nullIfEmpty()
                    ?: SingBoxFmt.queryValue(query, "auth_key").nullIfEmpty(),
            )
            .putString("TsControlUrl", SingBoxFmt.queryValue(query, "control_url").nullIfEmpty())
            .putString(
                "TsHostname",
                SingBoxFmt.queryValue(query, "hostname").nullIfEmpty() ?: link.host.nullIfEmpty(),
            )
            .putString("TsExitNode", SingBoxFmt.queryValue(query, "exit_node").nullIfEmpty())
            .putBoolean(
                "TsExitNodeAllowLan",
                if (SingBoxFmt.queryBool(query, "exit_node_allow_lan") == true) true else null,
            )
            .putBoolean(
                "TsAcceptRoutes",
                if (SingBoxFmt.queryBool(query, "accept_routes") == true) true else null,
            )
            .putBoolean(
                "TsEphemeral",
                if (SingBoxFmt.queryBool(query, "ephemeral") == true) true else null,
            )
            .putString("TsAdvertiseRoutes", SingBoxFmt.queryValue(query, "advertise_routes").nullIfEmpty())
            .putString("TsAdvertiseTags", SingBoxFmt.queryValue(query, "advertise_tags").nullIfEmpty())
            .putBoolean(
                "TsAdvertiseExitNode",
                if (SingBoxFmt.queryBool(query, "advertise_exit_node") == true) true else null,
            )
            .build()
        return config
    }

    fun toUri(config: ProfileItem): String {
        val extra = SingBoxFmt.extraObject(config)
        val dicQuery = LinkedHashMap<String, String>()
        SingBoxFmt.addQuery(dicQuery, "control_url", SingBoxFmt.extraString(extra, "TsControlUrl"))
        SingBoxFmt.addQuery(dicQuery, "hostname", SingBoxFmt.extraString(extra, "TsHostname"))
        SingBoxFmt.addQuery(dicQuery, "exit_node", SingBoxFmt.extraString(extra, "TsExitNode"))
        SingBoxFmt.addBoolQuery(dicQuery, "exit_node_allow_lan", SingBoxFmt.extraBoolean(extra, "TsExitNodeAllowLan"))
        SingBoxFmt.addBoolQuery(dicQuery, "accept_routes", SingBoxFmt.extraBoolean(extra, "TsAcceptRoutes"))
        SingBoxFmt.addBoolQuery(dicQuery, "ephemeral", SingBoxFmt.extraBoolean(extra, "TsEphemeral"))
        SingBoxFmt.addQuery(dicQuery, "advertise_routes", SingBoxFmt.extraString(extra, "TsAdvertiseRoutes"))
        SingBoxFmt.addQuery(dicQuery, "advertise_tags", SingBoxFmt.extraString(extra, "TsAdvertiseTags"))
        SingBoxFmt.addBoolQuery(dicQuery, "advertise_exit_node", SingBoxFmt.extraBoolean(extra, "TsAdvertiseExitNode"))
        val authKey = SingBoxFmt.extraString(extra, "TsAuthKey")
        val authority = if (!authKey.isNullOrEmpty()) "${SingBoxFmt.encode(authKey)}@" else ""
        return SingBoxFmt.buildUriPart(authority, dicQuery, config)
    }
}
