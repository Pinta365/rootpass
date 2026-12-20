package guru.k56.rootpass

import org.json.JSONObject

/** When an unlock needs the rootcard password although `R` is cached ([RC-6], [UNL-3]); like the extension's instance.js. */
object Instance {
    /** Days between rootcard password entries in everyday mode ([UNL-3]); a provisional default (SPEC §17 question 2). */
    const val REENTRY_DAYS = 30

    /**
     * Why the rootcard password is needed, or null. `confirmed` is what this device last confirmed with the password
     * (`{events, instance, at}`); `relation` how the freshly fetched log relates to the stored one (`same`, `newer`,
     * `older`, `fork`, or null when offline); `instance` the fetched log's current instance hash.
     */
    fun reason(confirmed: JSONObject?, relation: String?, instance: String?, now: Long, days: Int = REENTRY_DAYS): String? {
        val c = confirmed ?: return "unconfirmed"
        val confirmedInstance = c.optString("instance")
        if (confirmedInstance.isEmpty()) return "unconfirmed"
        if (relation == "fork") return "fork"
        if ((relation == "newer" || relation == "same") && instance != confirmedInstance) return "instance"
        if (now - c.optLong("at") > days * 86400L) return "interval"
        return null
    }

    /** The message that asks for the password, by reason. */
    fun message(reason: String, password: Boolean = false): String = when {
        // [PW-6]: a password identity has no instance; only the interval asks.
        password -> "Enter your master password (asked every $REENTRY_DAYS days)."
        else -> rootcardMessage(reason)
    }

    private fun rootcardMessage(reason: String): String = when (reason) {
        "unconfirmed" -> "Enter your rootcard password once to confirm this phone."
        "fork" -> "Your rootcard identity has two different histories. Enter your rootcard password, and check your identity at its home."
        "instance" -> "Your rootcard identity has a new instance (a new home, a restore or a fresh start). Enter your rootcard password to confirm it."
        "interval" -> "Enter your rootcard password (asked every $REENTRY_DAYS days)."
        else -> "Enter your rootcard password."
    }
}

/** Thrown by an unlock that needs the rootcard or master password first ([RC-6], [UNL-3]); `reason` is one of [Instance.reason]'s. */
class PasswordNeeded(val reason: String, val master: Boolean = false) : Exception(Instance.message(reason, master))

/**
 * The rootcard identity's current instance has no rootpass seed ([RC-5]). `canRestore`: this phone holds `R` and can
 * write it back (the user declined); false: it cannot (strict mode), and the stores stay closed (AR-P5).
 */
class SeedMissing(val canRestore: Boolean) : Exception(
    if (canRestore) {
        "Your rootcard identity no longer holds the Rootpass key (a fresh instance). Unlock again and allow this phone to write it back."
    } else {
        "Your rootcard identity no longer holds the Rootpass key, and this phone keeps no copy (strict mode). Rootpass cannot be opened here."
    },
)
