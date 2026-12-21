package guru.k56.rootpass.autofill

import android.app.assist.AssistStructure
import android.view.autofill.AutofillId
import org.json.JSONObject
import guru.k56.rootpass.Items
import java.security.SecureRandom
import java.util.Base64

/**
 * A login typed into a form that the user may save in rootpass ([CLI-9]). `origin` is set only for a trusted
 * browser's page (as for filling); in another app it is null and the item gets no address.
 */
class Captured(val packageName: String, val origin: String?, val username: String, val password: String) {
    override fun toString() = "Captured($packageName, $origin)" // never the values
}

/** What saving a captured login does to the store. */
sealed interface SavePlan {
    /** The store already has this login with this password: nothing to ask. */
    data class Same(val id: String) : SavePlan

    /** A login for this origin and username exists with another password: offer to update it. */
    data class Update(val id: String) : SavePlan

    data object New : SavePlan
}

object Save {
    /**
     * Compare with the store: a login matches when it fills `origin` ([ITM-4]) and has the same username. Without an
     * origin (an app), nothing matches by address, so the login is always new.
     */
    fun plan(items: Map<String, JSONObject>, c: Captured): SavePlan {
        if (c.origin == null) return SavePlan.New
        val same = items.entries
            .filter { Items.fillsOrigin(it.value, c.origin, exact = true) && Items.fields(it.value).optString("username") == c.username }
            .sortedWith { a, b -> Items.order.compare(a.value, b.value) }
        same.firstOrNull { Items.fields(it.value).optString("password") == c.password }?.let { return SavePlan.Same(it.key) }
        return same.firstOrNull()?.let { SavePlan.Update(it.key) } ?: SavePlan.New
    }

    /** A title for a new login: the page's host without "www.", or the app's name. */
    fun title(c: Captured, appLabel: String?): String =
        c.origin?.substringAfter("://")?.substringBefore(':')?.removePrefix("www.") ?: appLabel ?: c.packageName

    /** The form values of a new login, or of `previous` with the new password. */
    fun values(c: Captured, title: String, previous: JSONObject?): Map<String, String> {
        if (previous != null) {
            val f = Items.fields(previous)
            return mapOf(
                "title" to f.optString("title"),
                "username" to f.optString("username"),
                "password" to c.password,
                "url" to Items.addressLines(f).joinToString("\n"),
                "totp" to f.optString("totp"),
                "note" to f.optString("note"),
            )
        }
        return mapOf("title" to title, "username" to c.username, "password" to c.password, "url" to (c.origin ?: ""))
    }

    /**
     * The username and password typed into the forms of a save request, newest screen first, so that a login split
     * over two pages (username, then password) is caught whole. Null when no password was typed.
     */
    fun capture(structures: List<AssistStructure>, signers: (String) -> List<ByteArray>): Captured? {
        var username: String? = null
        var password: String? = null
        var target: Target? = null
        for (s in structures.asReversed()) {
            val t = parse(s, signers) ?: continue
            if (target == null) target = t
            if (t.packageName != target.packageName || t.webOrigin != target.webOrigin) continue
            if (password == null) t.fields[Kind.PASSWORD]?.let { id -> password = text(s, id) }
            if (username == null) t.fields[Kind.USERNAME]?.let { id -> username = text(s, id) }
        }
        val pw = password?.takeIf { it.isNotEmpty() } ?: return null
        val tg = target ?: return null
        return Captured(tg.packageName, tg.webOrigin, username.orEmpty().trim(), pw)
    }

    private fun text(s: AssistStructure, id: AutofillId): String? {
        fun walk(n: AssistStructure.ViewNode): String? {
            if (n.autofillId == id) return n.autofillValue?.takeIf { it.isText }?.textValue?.toString()
            for (i in 0 until n.childCount) walk(n.getChildAt(i))?.let { return it }
            return null
        }
        for (i in 0 until s.windowNodeCount) walk(s.getWindowNodeAt(i).rootViewNode)?.let { return it }
        return null
    }

    // Captured logins wait here, in this process's memory, for the save screen; never in an Intent, a file or a log.
    private val pending = HashMap<String, Captured>()
    private val random = SecureRandom()

    @Synchronized
    fun hold(c: Captured): String {
        val token = ByteArray(16).also(random::nextBytes).let { Base64.getUrlEncoder().withoutPadding().encodeToString(it) }
        pending.clear() // one at a time: a new form replaces an unanswered one
        pending[token] = c
        return token
    }

    @Synchronized
    fun take(token: String?): Captured? = token?.let { pending.remove(it) }
}
