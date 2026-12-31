package com.v2ray.ang.fmt

import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.fmt.SingBoxFmt.nullIfEmpty

/**
 * Sudoku share links: sudoku://<key>@host:port?aead-method=chacha20
 * &table-type=prefer_ascii&padding-min=5&padding-max=15#name.
 */
object SudokuFmt : FmtBase() {
    fun parse(str: String): ProfileItem? {
        val link = SingBoxFmt.parseLink(str) ?: return null
        if (link.host.isEmpty()) return null
        val config = ProfileItem.create(EConfigType.SUDOKU)
        config.remarks = link.remarks
        config.server = link.host
        config.serverPort = (link.port ?: -1).toString()
        // The key is the whole userinfo.
        config.password = SingBoxFmt.decode(link.rawUserInfo)
        config.singBoxExtra = SingBoxFmt.ExtraBuilder()
            .putString("SudokuAeadMethod", SingBoxFmt.firstQueryValue(link.query, "aead-method", "aead_method").nullIfEmpty())
            .putString("SudokuTableType", SingBoxFmt.firstQueryValue(link.query, "table-type", "table_type").nullIfEmpty())
            .putInt("SudokuPaddingMin", SingBoxFmt.firstQueryValue(link.query, "padding-min", "padding_min").toIntOrNull())
            .putInt("SudokuPaddingMax", SingBoxFmt.firstQueryValue(link.query, "padding-max", "padding_max").toIntOrNull())
            .build()
        return config
    }

    fun toUri(config: ProfileItem): String {
        val extra = SingBoxFmt.extraObject(config)
        val dicQuery = LinkedHashMap<String, String>()
        SingBoxFmt.addQuery(dicQuery, "aead-method", SingBoxFmt.extraString(extra, "SudokuAeadMethod"))
        SingBoxFmt.addQuery(dicQuery, "table-type", SingBoxFmt.extraString(extra, "SudokuTableType"))
        SingBoxFmt.extraInt(extra, "SudokuPaddingMin")?.let { dicQuery["padding-min"] = it.toString() }
        SingBoxFmt.extraInt(extra, "SudokuPaddingMax")?.let { dicQuery["padding-max"] = it.toString() }
        return SingBoxFmt.buildUriPart(
            SingBoxFmt.authority(SingBoxFmt.encode(config.password ?: ""), config),
            dicQuery, config,
        )
    }
}
