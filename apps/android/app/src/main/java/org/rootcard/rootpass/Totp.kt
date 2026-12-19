package org.rootcard.rootpass

import org.json.JSONObject
import org.rootcard.rootpass.core.totpCode
import org.rootcard.rootpass.core.totpCounter
import org.rootcard.rootpass.core.totpParse
import org.rootcard.rootpass.core.totpSecret
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * One-time codes ([TOT-1]–[TOT-3]): the core parses the URI, builds the counter and truncates; the HMAC is the
 * platform's `javax.crypto.Mac`, as SPEC [TOT-2] says. Codes are secret values ([FLD-4]).
 */
object Totp {
    data class Code(val code: String, val remaining: Long, val period: Long)

    /** The normalized URI for a typed URI or bare base32 secret. → `bad_totp` */
    fun normalize(text: String): String = JSONObject(totpParse(text.trim())).getString("uri")

    fun code(uri: String, now: Long = now()): Code {
        val info = JSONObject(totpParse(uri))
        val alg = when (info.getString("algorithm")) {
            "SHA256" -> "HmacSHA256"
            "SHA512" -> "HmacSHA512"
            else -> "HmacSHA1"
        }
        val secret = totpSecret(uri)
        try {
            val mac = Mac.getInstance(alg)
            mac.init(SecretKeySpec(secret, alg))
            val m = mac.doFinal(totpCounter(uri, now))
            val period = info.getLong("period")
            return Code(totpCode(uri, m), period - (now % period), period)
        } finally {
            secret.wipe()
        }
    }

    /** The current code of a login, or null if it has none or an invalid one. */
    fun of(item: JSONObject): String? {
        val uri = Items.fields(item).optString("totp")
        if (uri.isEmpty()) return null
        return try {
            code(uri).code
        } catch (_: Exception) {
            null
        }
    }
}
