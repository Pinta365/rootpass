package guru.k56.rootpass

import guru.k56.rootpass.core.breachCount
import guru.k56.rootpass.core.breachSplit
import org.json.JSONObject
import java.security.MessageDigest

/**
 * Breach check ([BRE-1]–[BRE-3]): only when the user starts it in Password health. For each distinct password of a
 * login, the SHA-1 (`MessageDigest`; this hash serves the other service's protocol only, never rootpass's keys) gives a
 * five-character prefix; the Pwned Passwords range of that prefix comes back padded, and the core reads the count of
 * the rest of the hash. Only the prefixes leave the phone. The same as the extension's breach.js.
 */
object Breach {
    /** Where the ranges come from ([BRE-2]). */
    const val RANGE_URL = "https://api.pwnedpasswords.com/range/"

    /** The most a range response may hold, in bytes ([BRE-2]). */
    const val RANGE_MAX = 2 * 1024 * 1024

    /** What leaves the phone, said next to the action ([BRE-1]). */
    const val NOTE = "Checks your passwords against Have I Been Pwned. Only the first 5 characters of a SHA-1 hash of " +
        "each password, and this phone's network address, are sent to api.pwnedpasswords.com; no name, address or " +
        "username. The result stays on this phone until it locks."

    /** One padded range: no cookies, no redirects, at most [RANGE_MAX] bytes ([BRE-2]). */
    fun fetchRange(prefix: String): String =
        Http.call(RANGE_URL + prefix, "GET", limit = RANGE_MAX, headers = mapOf("Add-Padding" to "true", "Accept" to "text/plain"))

    /**
     * Check the passwords of the logins in `items`. → item id to how often its password appears in breaches (0: not
     * listed). One request per distinct prefix, one at a time; any failure throws, so a failed check is never taken
     * for "not breached" ([BRE-3]). `range` fetches a range (tests pass their own).
     */
    fun check(items: Map<String, JSONObject>, range: (String) -> String = ::fetchRange): Map<String, Long> {
        val byPassword = LinkedHashMap<String, MutableList<String>>()
        for ((id, item) in items) {
            if (item.optString("type") != "login") continue
            val pw = item.optJSONObject("fields")?.opt("password") as? String ?: continue
            if (pw.isEmpty()) continue
            byPassword.getOrPut(pw) { mutableListOf() }.add(id)
        }
        val byPrefix = LinkedHashMap<String, MutableList<Pair<String, List<String>>>>()
        for ((pw, ids) in byPassword) {
            val bytes = pw.toByteArray(Charsets.UTF_8)
            val digest = MessageDigest.getInstance("SHA-1").digest(bytes)
            bytes.fill(0)
            val (prefix, suffix) = breachSplit(digest)
            digest.fill(0)
            byPrefix.getOrPut(prefix) { mutableListOf() }.add(suffix to ids)
        }
        val out = LinkedHashMap<String, Long>()
        for ((prefix, list) in byPrefix) {
            val body = range(prefix)
            for ((suffix, ids) in list) {
                val n = breachCount(body, suffix).toLong()
                for (id in ids) out[id] = n
            }
        }
        return out
    }
}
