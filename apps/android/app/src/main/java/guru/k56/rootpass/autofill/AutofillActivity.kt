package guru.k56.rootpass.autofill

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.service.autofill.Dataset
import android.view.WindowManager
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import org.json.JSONObject
import guru.k56.rootpass.Tone
import guru.k56.rootpass.Header
import guru.k56.rootpass.Banner
import kotlinx.coroutines.withContext
import kotlinx.coroutines.Dispatchers
import androidx.compose.ui.platform.LocalContext
import guru.k56.rootpass.Clip
import guru.k56.rootpass.Overlays
import guru.k56.rootpass.Field
import guru.k56.rootpass.Items
import guru.k56.rootpass.R
import guru.k56.rootpass.Theme
import guru.k56.rootpass.Totp
import guru.k56.rootpass.UnlockScreen
import guru.k56.rootpass.Vault

/**
 * Runs when the user taps a rootpass suggestion ([CLI-5], [CLI-9]): unlocks if needed, then returns the dataset for
 * one login. On a trusted browser's page only logins that match its origin can be chosen; in another app the user
 * picks any login, and the screen names the app that will receive it.
 */
class AutofillActivity : ComponentActivity() {
    companion object {
        const val EXTRA_TARGET_PACKAGE = "guru.k56.rootpass.target_package"
        const val EXTRA_ORIGIN = "guru.k56.rootpass.origin"
        const val EXTRA_BROWSER = "guru.k56.rootpass.browser"
        const val EXTRA_KINDS = "guru.k56.rootpass.kinds"
        const val EXTRA_IDS = "guru.k56.rootpass.ids"
        const val EXTRA_ITEM = "guru.k56.rootpass.item"

        /** The second line of a suggestion: never a secret ([FLD-4]). */
        fun subtitle(item: JSONObject): String {
            val f = Items.fields(item)
            return when (item.optString("type")) {
                "login" -> f.optString("username")
                "card" -> f.optString("holder").ifEmpty { "Card" }
                "identity" -> f.optString("name").ifEmpty { f.optString("email") }
                else -> ""
            }
        }

        /** The value of each field kind from an item (docs/ITEMS.md); null where the item has none. */
        fun value(item: JSONObject, kind: Kind): String? {
            val f = Items.fields(item)
            val expiry = f.optString("expiry") // MM/YY ([FLD-2])
            val v = when (kind) {
                Kind.USERNAME -> f.optString("username")
                Kind.PASSWORD -> f.optString("password")
                Kind.OTP -> Totp.of(item) ?: "" // [TOT-2]
                Kind.CC_NAME -> f.optString("holder")
                Kind.CC_NUMBER -> f.optString("number")
                Kind.CC_EXP -> expiry
                Kind.CC_EXP_MONTH -> expiry.substringBefore('/', "")
                Kind.CC_EXP_YEAR -> expiry.substringAfter('/', "").let { if (it.length == 2) "20$it" else it }
                Kind.CC_CSC -> f.optString("cvc")
                Kind.NAME -> f.optString("name")
                Kind.EMAIL -> f.optString("email")
                Kind.PHONE -> f.optString("phone")
                Kind.ADDRESS -> f.optString("address")
                Kind.BIRTHDATE -> f.optString("birthdate")
            }
            return v.ifEmpty { null }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        Overlays.guard(this)
        Vault.init(this)
        Vault.lockIfIdle()
        val pkg = intent.getStringExtra(EXTRA_TARGET_PACKAGE) ?: return finish()
        val origin = intent.getStringExtra(EXTRA_ORIGIN)
        val browser = intent.getBooleanExtra(EXTRA_BROWSER, false)
        val kinds = intent.getStringArrayExtra(EXTRA_KINDS)?.map { Kind.valueOf(it) } ?: return finish()
        @Suppress("DEPRECATION") // the typed overload is API 33
        val ids = intent.getParcelableArrayListExtra<AutofillId>(EXTRA_IDS) ?: return finish()
        if (kinds.size != ids.size) return finish()
        val fields = kinds.zip(ids).toMap()
        val types = Kind.entries.filter { it in fields }.map { it.type }.distinct()
        val item = intent.getStringExtra(EXTRA_ITEM)
        setResult(RESULT_CANCELED)
        setContent {
            Theme {
                Column(Modifier.safeDrawingPadding()) {
                    if (!Vault.unlocked) {
                        UnlockScreen(this@AutofillActivity)
                    } else {
                        Picker(pkg, origin, browser, types, item) { id -> fill(id, origin, fields) }
                    }
                }
            }
        }
    }

    override fun onUserInteraction() {
        super.onUserInteraction()
        Vault.touch()
    }

    /**
     * Return the dataset for item `id`, after checking it once more ([CLI-5], [CLI-9]): a login only for its own
     * origin on a trusted browser's page; a card or identity into the fields of its type.
     */
    @Suppress("DEPRECATION")
    private fun fill(id: String, origin: String?, fields: Map<Kind, AutofillId>) {
        val item = Vault.allItems[id] ?: return // `id` names the store and the item ([CLI-15] 1)
        val type = item.optString("type")
        if (type == "login" && origin != null && !Items.fillsOrigin(item, origin)) return
        val view = RemoteViews(packageName, R.layout.autofill_item).apply {
            setTextViewText(R.id.title, Items.title(item))
            setTextViewText(R.id.sub, subtitle(item))
        }
        val b = Dataset.Builder(view)
        var any = false
        for ((kind, aid) in fields) {
            if (kind.type != type) continue
            val v = value(item, kind) ?: continue
            b.setValue(aid, AutofillValue.forText(v))
            any = true
        }
        if (!any) return
        // [CLI-9]: a login with a one-time code and no code field on this screen puts the current code on the
        // clipboard (cleared after 30 seconds), ready for the next page of the sign-in.
        if (type == "login" && Kind.OTP !in fields) {
            Totp.of(item)?.let { code ->
                Clip.copy(this, code)
                Toast.makeText(this, "One-time code copied", Toast.LENGTH_SHORT).show()
            }
        }
        setResult(Activity.RESULT_OK, Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, b.build()))
        finish()
    }
}

@Composable
private fun Picker(pkg: String, origin: String?, browser: Boolean, types: List<String>, item: String?, choose: (String) -> Unit) {
    // A tapped suggestion for one login fills at once once unlocked.
    LaunchedEffect(item) { if (item != null) choose(item) }
    val context = LocalContext.current
    var q by remember { mutableStateOf("") }
    // In an app: the websites bound to it by Digital Asset Links ([CLI-9], AR-P15), checked once if not cached. Never
    // for a browser: its own bindings say nothing about the page it shows (review A9).
    var verified by remember { mutableStateOf<List<String>?>(if (origin != null || browser) emptyList() else null) }
    LaunchedEffect(pkg) {
        if (origin == null && !browser) {
            verified = withContext(Dispatchers.IO) { AssetLinks.cached(Vault.db, context, pkg) ?: AssetLinks.verify(Vault.db, context, pkg) }
        }
    }
    val bound = verified.orEmpty()
    fun forApp(it: JSONObject) = it.optString("type") == "login" && bound.any { o -> Items.fillsOrigin(it, o) }
    val shown = Vault.allItems.entries
        .filter { it.value.optString("type") in types }
        .filter { it.value.optString("type") != "login" || origin == null || Items.fillsOrigin(it.value, origin) }
        .filter { Items.matches(it.value, q) }
        .sortedWith(compareBy<Map.Entry<String, JSONObject>> { if (forApp(it.value)) 0 else 1 }.thenComparator { a, b -> Items.order.compare(a.value, b.value) })
    Column(Modifier.padding(16.dp)) {
        Header("Fill from Rootpass")
        when {
            origin != null -> Banner("On $origin")
            browser -> Banner("$pkg did not tell which page this is, or the page holds frames of other sites. No login is verified for it: check the address bar before you pick one.", Tone.WARNING)
            verified == null -> Banner("Checking which websites $pkg belongs to…")
            bound.isNotEmpty() -> Banner("The app $pkg is verified for ${bound.joinToString { it.removePrefix("https://") }}. Logins for that site are listed first.")
            else -> Banner("Into the app $pkg, which is not verified for any website. Check that this is the app you expect before you pick an item.", Tone.WARNING)
        }
        Field("Search", q, { q = it }, last = true)
        LazyColumn {
            if (shown.isEmpty()) item { Text(if (origin != null) "Nothing to fill on $origin." else "Nothing to fill.", Modifier.padding(8.dp)) }
            items(shown, key = { it.key }) { (id, it: JSONObject) ->
                Column(Modifier.fillMaxWidth().clickable { choose(id) }.padding(vertical = 10.dp)) {
                    Text(Items.title(it), style = MaterialTheme.typography.bodyLarge)
                    val sub = AutofillActivity.subtitle(it)
                    Text(if (origin == null && it.optString("type") == "login" && !forApp(it)) "$sub · not verified for this ${if (browser) "page" else "app"}".trimStart(' ', '·') else sub,
                        style = MaterialTheme.typography.bodySmall)
                }
                HorizontalDivider()
            }
        }
        TextButton(onClick = { Vault.lock() }) { Text("Lock") }
    }
}
