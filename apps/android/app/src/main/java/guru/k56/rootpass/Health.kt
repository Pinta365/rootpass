package guru.k56.rootpass

import org.json.JSONObject
import kotlin.math.abs
import kotlin.math.ln

/**
 * Password health ([FLD-9]): weak, reused and old passwords of logins, computed on this phone only from the decrypted
 * items it already holds; nothing is sent anywhere. Breached passwords come from [Breach], and only when the user starts
 * that check ([BRE-1]). A port of the extension's health.js, with the same results.
 */
object Health {
    /** A password with fewer estimated bits than this is weak. A generated 16-character password has about 100. */
    const val WEAK_BITS = 60.0

    /** A password not changed for this many days is old. */
    const val OLD_DAYS = 365

    data class Status(val weak: Boolean, val reused: Int, val old: Boolean, val breached: Long = 0)

    private val COMMON = """password passw0rd p@ssw0rd p@ssword qwerty qwertyuiop asdf asdfgh asdfghjkl zxcvbn zxcvbnm
  letmein welcome admin administrator login root master secret iloveyou monkey dragon football baseball sunshine
  princess shadow superman batman trustno1 starwars whatever freedom hello abc abcdef abcdefg qazwsx changeme default
  summer winter spring autumn lösenord losenord hejsan sommar vinter""".split(Regex("\\s+")).filter { it.isNotEmpty() }.toSet()

    private fun classOf(cp: Int): Pair<String, Int> = when (cp) {
        in 'a'.code..'z'.code -> "lower" to 26
        in 'A'.code..'Z'.code -> "upper" to 26
        in '0'.code..'9'.code -> "digit" to 10
        in 0x20..0x7e -> "symbol" to 33
        else -> "other" to 100
    }

    private fun log2(x: Double) = ln(x) / ln(2.0)

    /**
     * Estimated strength in bits: each character adds log2 of the size of the character classes the password uses, a
     * character that repeats or continues a sequence adds 1 bit, and a common password with digits or symbols around it
     * counts as 10 bits. A rough, conservative estimate, not a guarantee.
     */
    fun strengthBits(password: String): Double {
        val cps = password.codePoints().toArray()
        if (cps.isEmpty()) return 0.0
        val lower = password.lowercase()
        val core = lower.replace(Regex("^[^a-zåäö]+|[^a-zåäö]+$"), "")
        if (core in COMMON || lower in COMMON) return 10.0
        val classes = cps.map(::classOf).toMap()
        val per = log2(classes.values.sum().toDouble())
        var bits = per
        for (i in 1 until cps.size) bits += if (abs(cps[i] - cps[i - 1]) <= 1) 1.0 else per
        return bits
    }

    /** When a login's password was last changed, in seconds: `password_changed`, else `created`. */
    fun passwordChanged(item: JSONObject): Long {
        val v = item.optJSONObject("fields")?.opt("password_changed")
        return if (v is Number && v.toDouble() == v.toLong().toDouble()) v.toLong() else item.optLong("created")
    }

    /**
     * The health of every login with a password; logins without problems are left out. `now` is in seconds;
     * `breaches` holds the counts of the last breach check ([BRE-3]).
     */
    fun of(items: Map<String, JSONObject>, now: Long, breaches: Map<String, Long> = emptyMap()): Map<String, Status> {
        val byPassword = LinkedHashMap<String, MutableList<String>>()
        for ((id, item) in items) {
            if (item.optString("type") != "login") continue
            val pw = item.optJSONObject("fields")?.opt("password") as? String ?: continue
            if (pw.isEmpty()) continue
            byPassword.getOrPut(pw) { mutableListOf() }.add(id)
        }
        val out = HashMap<String, Status>()
        for ((pw, ids) in byPassword) {
            val weak = strengthBits(pw) < WEAK_BITS
            for (id in ids) {
                val old = now - passwordChanged(items.getValue(id)) > OLD_DAYS * 86400L
                val reused = ids.size - 1
                val breached = breaches[id] ?: 0
                if (weak || reused > 0 || old || breached > 0) out[id] = Status(weak, reused, old, breached)
            }
        }
        return out
    }

    /** The problems of one login as short labels. */
    fun labels(h: Status?): List<String> {
        if (h == null) return emptyList()
        return listOfNotNull(
            when {
                h.breached == 1L -> "Found in a data breach"
                h.breached > 1 -> "Found ${java.text.NumberFormat.getIntegerInstance(java.util.Locale.ENGLISH).format(h.breached)} times in data breaches"
                else -> null
            },
            if (h.weak) "Weak password" else null,
            if (h.reused > 0) "Reused in ${h.reused} other login${if (h.reused == 1) "" else "s"}" else null,
            if (h.old) "Not changed for over a year" else null,
        )
    }
}
