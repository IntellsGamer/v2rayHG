package com.v2ray.ang.util

import com.v2ray.ang.AppConfig
import java.util.Base64

object Base64Util {

    /**
     * Decode a base64 encoded string, accepting the standard and
     * URL-safe alphabets with optional padding.
     *
     * @param text The base64 encoded string.
     * @return The decoded string, or an empty string if decoding fails.
     */
    fun decode(text: String?): String {
        if (text.isNullOrBlank()) return ""
        val cleaned = text.trimStart('\uFEFF').filterNot { it.isWhitespace() }
        return tryDecodeBase64(cleaned)
            ?: cleaned.trimEnd('=').takeIf { it != cleaned }?.let(::tryDecodeBase64)
            ?: ""
    }

    private fun tryDecodeBase64(text: String): String? {
        if (text.isEmpty()) return null
        return decodeWith(Base64.getDecoder(), text)
            ?: decodeWith(Base64.getUrlDecoder(), text)
    }

    private fun decodeWith(decoder: Base64.Decoder, text: String): String? {
        // java.util.Base64 requires padding; share links often omit it.
        val padded = text.padEnd((text.length + 3) / 4 * 4, '=')
        return try {
            decoder.decode(padded).decodeToString()
        } catch (_: IllegalArgumentException) {
            null
        }
    }

    /**
     * Encode a string to base64.
     *
     * @param text The string to encode.
     * @param removePadding Whether to omit trailing `=` padding characters.
     * @return The base64 encoded string, or an empty string if encoding fails.
     */
    fun encode(text: String, removePadding: Boolean = false): String {
        return try {
            val encoder = if (removePadding) {
                Base64.getEncoder().withoutPadding()
            } else {
                Base64.getEncoder()
            }
            encoder.encodeToString(text.encodeToByteArray())
        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "Failed to encode text to base64", e)
            ""
        }
    }
}
