package com.v2ray.ang.fmt

import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType

/**
 * SSH share links: ssh://user:pass@host:22#name. The port defaults
 * to 22; the password may be empty when a private key is set on the
 * profile, as keys are not carried in share links.
 */
object SshFmt : FmtBase() {
    fun parse(str: String): ProfileItem? {
        val link = SingBoxFmt.parseLink(str) ?: return null
        if (link.host.isEmpty()) return null
        val config = ProfileItem.create(EConfigType.SSH)
        config.remarks = link.remarks
        config.server = link.host
        config.serverPort = (link.port ?: 22).toString()
        SingBoxFmt.parseUserInfo(link, config)
        return config
    }

    fun toUri(config: ProfileItem): String =
        SingBoxFmt.buildUriPart(
            SingBoxFmt.authority(SingBoxFmt.buildUserInfo(config), config),
            LinkedHashMap(), config,
        )
}
