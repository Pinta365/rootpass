package guru.k56.rootpass

import org.json.JSONArray
import org.json.JSONObject
import guru.k56.rootpass.core.canonicalJson

/** base64url without padding, as rootcard and rootpass write bytes. */
fun b64(bytes: ByteArray): String = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

fun unb64(s: String): ByteArray = java.util.Base64.getUrlDecoder().decode(s)

/** The canonical JSON form (rootcard [CNV-1]), through the core. Heads are compared in this form. */
fun canon(text: String): String = canonicalJson(text)

fun canon(o: JSONObject): String = canonicalJson(o.toString())

fun canon(a: JSONArray): String = canonicalJson(a.toString())

fun now(): Long = System.currentTimeMillis() / 1000

/** Erase a secret byte array. */
fun ByteArray.wipe() = fill(0)

/**
 * The bytes of a file the user picked, read piece by piece and refused past `max` (`too_large`), so that no file,
 * whatever its size, is held in memory whole.
 */
fun readCapped(input: java.io.InputStream, max: Int): ByteArray {
    val out = java.io.ByteArrayOutputStream()
    val buf = ByteArray(64 * 1024)
    while (true) {
        val n = input.read(buf)
        if (n < 0) break
        out.write(buf, 0, n)
        if (out.size() > max) throw IllegalStateException("too_large")
    }
    return out.toByteArray()
}

fun JSONObject.keyList(): List<String> = keys().asSequence().toList()

/** A user-facing message for a failure: the stable code, or the exception's message. */
fun Throwable.code(): String = message ?: javaClass.simpleName

/** "within the hour", "5 hours ago", "3 days ago" for a time in seconds rounded to the hour ([SRV-24]). */
fun ago(t: Long, at: Long = now()): String {
    val hours = (at - t) / 3600
    return when {
        hours < 1 -> "within the hour"
        hours == 1L -> "1 hour ago"
        hours < 48 -> "$hours hours ago"
        else -> "${hours / 24} days ago"
    }
}
