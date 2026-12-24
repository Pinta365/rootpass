package guru.k56.rootpass

import java.net.HttpURLConnection
import java.net.URI
import java.net.URL

/** An HTTP failure: `code` is the server's error code (rootcard `error`, rootpassd `code`) or `fetch_failed`. */
class HttpError(val code: String, val status: Int, val body: String? = null) : Exception(code) {
    /** The server refused the sign-in itself (not a session that ended): signing in again would not help ([CLI-13]). */
    @Volatile
    var refused = false
}

/**
 * A minimal JSON-over-HTTPS client on the platform's `HttpURLConnection`: no cookies, no caches, request bodies in
 * canonical JSON. Only `https` is allowed (the manifest forbids cleartext too).
 */
object Http {
    /** JVM tests only: also allow `http://127.0.0.1` (a local rootpassd). Never set in the app. */
    @Volatile
    internal var loopbackForTests = false

    private fun loopback(u: URL) = loopbackForTests && u.protocol == "http" && u.host == "127.0.0.1"

    /** The most a response may hold ([LIM-1]); a larger one is `too_large`, never read whole into memory. */
    const val RESPONSE_LIMIT = 64 * 1024 * 1024

    fun call(
        url: String,
        method: String,
        body: String? = null,
        token: String? = null,
        limit: Int = RESPONSE_LIMIT,
        headers: Map<String, String> = emptyMap(),
    ): String {
        val u = URL(url)
        if (u.protocol != "https" && !loopback(u)) throw HttpError("bad_url", 0)
        val c = u.openConnection() as HttpURLConnection
        try {
            c.requestMethod = method
            c.useCaches = false
            c.instanceFollowRedirects = false
            c.connectTimeout = 15_000
            c.readTimeout = 30_000
            c.setRequestProperty("Accept", "application/json")
            if (token != null) c.setRequestProperty("Authorization", "Bearer $token")
            for ((k, v) in headers) c.setRequestProperty(k, v)
            if (body != null) {
                c.doOutput = true
                c.setRequestProperty("Content-Type", "application/json")
                c.outputStream.use { it.write(canon(body).toByteArray(Charsets.UTF_8)) }
            }
            val status = c.responseCode
            val stream = if (status in 200..299) c.inputStream else c.errorStream
            val text = stream?.use { read(it, limit) } ?: ""
            if (status !in 200..299) {
                val code = try {
                    val o = org.json.JSONObject(text)
                    o.optString("code").ifEmpty { o.optString("error") }.ifEmpty { "fetch_failed" }
                } catch (_: Exception) {
                    "fetch_failed"
                }
                throw HttpError(code, status, text)
            }
            return text
        } catch (e: HttpError) {
            throw e
        } catch (e: java.io.IOException) {
            throw HttpError("fetch_failed", 0, e.message)
        } finally {
            c.disconnect()
        }
    }

    internal fun read(stream: java.io.InputStream, limit: Int): String {
        val out = java.io.ByteArrayOutputStream()
        val buf = ByteArray(8192)
        while (true) {
            val n = stream.read(buf)
            if (n < 0) break
            if (out.size() + n > limit) throw HttpError("too_large", 0)
            out.write(buf, 0, n)
        }
        return out.toString(Charsets.UTF_8.name())
    }

    /** The origin of an https URL (`https://host[:port]`), or null. */
    fun origin(url: String): String? = try {
        val u = URI(url.trim())
        val test = loopbackForTests && u.scheme == "http" && u.host == "127.0.0.1"
        if ((u.scheme != "https" && !test) || u.host.isNullOrEmpty() || u.userInfo != null) {
            null
        } else {
            val port = if (u.port == -1 || u.port == 443) "" else ":${u.port}"
            "${u.scheme}://${u.host.lowercase()}$port"
        }
    } catch (_: Exception) {
        null
    }
}
