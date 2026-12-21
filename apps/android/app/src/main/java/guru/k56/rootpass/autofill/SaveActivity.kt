package guru.k56.rootpass.autofill

import android.os.Bundle
import android.view.WindowManager
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import guru.k56.rootpass.Banner
import guru.k56.rootpass.Field
import guru.k56.rootpass.Header
import guru.k56.rootpass.Items
import guru.k56.rootpass.Overlays
import guru.k56.rootpass.PrimaryButton
import guru.k56.rootpass.SectionCard
import guru.k56.rootpass.Theme
import guru.k56.rootpass.Tone
import guru.k56.rootpass.UnlockScreen
import guru.k56.rootpass.unref
import guru.k56.rootpass.Vault
import guru.k56.rootpass.code
import guru.k56.rootpass.friendly
import guru.k56.rootpass.now

/**
 * The save screen after the system's "Save to Rootpass?" ([CLI-9]): unlocks if needed, then shows what will be saved
 * (a new login, or a new password for the login with this address and username) and saves only when the user confirms.
 */
class SaveActivity : ComponentActivity() {
    companion object {
        const val EXTRA_TOKEN = "guru.k56.rootpass.save_token"
    }

    private var captured: Captured? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        Overlays.guard(this)
        Vault.init(this)
        Vault.lockIfIdle()
        val c = Save.take(intent.getStringExtra(EXTRA_TOKEN)) ?: return finish()
        captured = c
        val appLabel = try {
            packageManager.getApplicationLabel(packageManager.getApplicationInfo(c.packageName, 0)).toString()
        } catch (_: Exception) {
            null
        }
        setContent {
            Theme {
                Column(Modifier.safeDrawingPadding()) {
                    if (!Vault.unlocked) {
                        UnlockScreen(this@SaveActivity)
                    } else {
                        SaveForm(c, appLabel, done = { msg ->
                            if (msg != null) Toast.makeText(this@SaveActivity, msg, Toast.LENGTH_SHORT).show()
                            finish()
                        })
                    }
                }
            }
        }
    }

    override fun onUserInteraction() {
        super.onUserInteraction()
        Vault.touch()
    }

    override fun onDestroy() {
        captured = null
        super.onDestroy()
    }
}

@Composable
private fun SaveForm(c: Captured, appLabel: String?, done: (String?) -> Unit) {
    val scope = rememberCoroutineScope()
    // [CLI-15] 1, 2: a login of any open store is updated in its store; a new one goes to the selected store.
    val plan = remember { Save.plan(Vault.allItems, c) }
    if (plan is SavePlan.Same) {
        LaunchedEffect(Unit) { done("Already saved in Rootpass.") }
        return
    }
    val previous = (plan as? SavePlan.Update)?.let { Vault.allItems[it.id] }
    var title by remember { mutableStateOf(previous?.let(Items::title) ?: Save.title(c, appLabel)) }
    var username by remember { mutableStateOf(c.username) }
    var reveal by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }

    Column(Modifier.verticalScroll(rememberScrollState()).padding(horizontal = 16.dp, vertical = 12.dp)) {
        Header(if (previous != null) "Update password?" else "Save login?")
        when {
            previous != null -> Banner("“${Items.title(previous)}” gets the password you just typed. Its other fields stay as they are.")
            c.origin != null -> Banner("For ${c.origin}")
            else -> Banner("Typed into the app ${appLabel?.let { "$it (${c.packageName})" } ?: c.packageName}. The login gets no web address.", Tone.WARNING)
        }
        SectionCard("") {
            if (previous == null) {
                Field("Title", title, { title = it.take(Items.TITLE_MAX) })
                Field("Username", username, { username = it })
            } else {
                Text(username.ifEmpty { "(no username)" }, style = MaterialTheme.typography.bodyLarge)
            }
            Field("Password", c.password, {}, secret = true, reveal = reveal, onReveal = { reveal = !reveal })
        }
        Banner(error, Tone.ERROR)
        PrimaryButton(if (previous != null) "Update" else "Save", busy = busy, onClick = {
            busy = true
            scope.launch {
                try {
                    val edited = Captured(c.packageName, c.origin, username.trim(), c.password)
                    val values = Save.values(edited, title.trim(), previous)
                    val at = (plan as? SavePlan.Update)?.id?.let(::unref)
                    Vault.put(at?.second, Items.build("login", values, now(), previous), at?.first)
                    done(if (previous != null) "Password updated." else "Saved in Rootpass.")
                } catch (e: Exception) {
                    error = if (e is Items.Invalid) e.code() else "Could not save: ${friendly(e)}"
                    busy = false
                }
            }
        })
        Row(Modifier.fillMaxWidth().padding(top = 8.dp), horizontalArrangement = Arrangement.End) {
            OutlinedButton(onClick = { done(null) }) { Text("Not now") }
        }
    }
}
