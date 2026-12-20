package guru.k56.rootpass

import org.json.JSONObject
import guru.k56.rootpass.core.Store
import guru.k56.rootpass.core.accountSource
import guru.k56.rootpass.core.seedCheckPin
import guru.k56.rootpass.core.seedFromPassword

/**
 * The source of the first half `R` ([S1-1], [S1-2]): a rootcard identity or a master password (SPEC §3.1); like the
 * extension's s1.js. Every screen decides it from the account id through the core and applies only that source's rules.
 */
object S1 {
    /** Whether `account` is a password identity ([S1-2]). */
    fun isPassword(account: String?): Boolean = try {
        !account.isNullOrEmpty() && accountSource(account) == "password"
    } catch (_: Exception) {
        false
    }

    /** What the secret behind `R` is called, for labels and messages. */
    fun secretName(password: Boolean) = if (password) "master password" else "rootcard password"

    /** What a password identity's kit says under the code ([KIT-2], THREAT_MODEL AR-P1). */
    const val KIT_NOTE = "This kit and your master password together open everything. Keep the kit apart from anything " +
        "that holds the password, and never write the password on it."

    /** A password identity's kit as it is written down: the code and the account id ([PW-1]). */
    fun kitSheet(kit: String, account: String) = "$kit\n\nAccount id: $account"

    /**
     * `R` of an unlocked password identity from the typed master password ([PW-2]), checked against the open store's
     * `pin(R)` ([HED-6], [PW-4]): the pin lives only in the encrypted body. The caller erases the result.
     */
    fun typedR(password: String, account: String, store: Store): ByteArray {
        val r = seedFromPassword(password, account)
        try {
            seedCheckPin(r, unb64(JSONObject(store.body()).getString("seed")))
        } catch (_: Exception) {
            r.wipe()
            throw IllegalStateException("wrong_password")
        }
        return r
    }
}
