package guru.k56.rootpass

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import android.view.WindowManager
import android.view.autofill.AutofillManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExtendedFloatingActionButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import guru.k56.rootpass.core.totpGenerate

/**
 * rootpass's own screens: setup, unlock, the item list and editor, and settings (sync, devices, export). Every screen
 * sets FLAG_SECURE unless the user allowed screenshots ([CLI-4]); values are shown as text only ([ITM-5]).
 */
class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        Vault.init(this)
        Screenshots.apply(this)
        Overlays.guard(this)
        setContent { Theme { Root(this) } }
    }

    override fun onResume() {
        super.onResume()
        // The idle timer may not have run while the process was frozen (review A8).
        Vault.lockIfIdle()
    }

    override fun onStart() {
        super.onStart()
        // Coming back to the app asks for the fingerprint at once, unless the user just pressed Lock here.
        autoUnlock = true
    }

    override fun onUserInteraction() {
        super.onUserInteraction()
        Vault.touch()
    }
}

/** Whether the unlock screen opens the system prompt by itself; false right after the user pressed Lock. */
internal var autoUnlock by mutableStateOf(true)

@Composable
private fun Root(activity: MainActivity) {
    @Suppress("UNUSED_VARIABLE")
    val version = Vault.setUpVersion
    var setUp by remember(version) { mutableStateOf(Vault.isSetUp()) }
    Column(Modifier.safeDrawingPadding().imePadding()) {
        when {
            !setUp -> SetupScreen(activity) { setUp = true }
            !Vault.unlocked -> UnlockScreen(activity)
            else -> OpenScreen(activity)
        }
    }
}

// -- Setup --------------------------------------------------------------------------------------------------------

private const val DEFAULT_HOST = "https://rootcard.org"

@Composable
private fun SetupScreen(activity: MainActivity, done: () -> Unit) {
    val scope = rememberCoroutineScope()
    var base by remember { mutableStateOf(DEFAULT_HOST) }
    var handle by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var showPassword by remember { mutableStateOf(false) }
    // [S1-1]: where the first half comes from; chosen when a Rootpass is made and fixed after that.
    var master by remember { mutableStateOf(true) }
    var confirm by remember { mutableStateOf("") }
    var accountId by remember { mutableStateOf("") }
    var label by remember { mutableStateOf(android.os.Build.MODEL ?: "Phone") }
    var mode by remember { mutableStateOf(SetupMode.NEW) }
    var strict by remember { mutableStateOf(false) }
    var server by remember { mutableStateOf("") }
    var kit by remember { mutableStateOf("") }
    var file by remember { mutableStateOf<ByteArray?>(null) }
    var status by remember { mutableStateOf("") }
    var error by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var more by remember { mutableStateOf(false) }
    var code by remember { mutableStateOf<String?>(null) }
    var kitStep by remember { mutableStateOf<KitStep?>(null) }
    // [CLI-13]: a new Rootpass stays on this phone unless the user chooses a server.
    var wantSync by remember { mutableStateOf(false) }
    var finished by remember { mutableStateOf<String?>(null) }
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) scope.launch {
            // Off the main thread and with the export file's limit ([LIM-1]): the file is whatever the user picked.
            try {
                file = withContext(Dispatchers.IO) {
                    activity.contentResolver.openInputStream(uri)?.use { readCapped(it, Vault.IMPORT_MAX_BYTES) }
                }
            } catch (e: Exception) {
                file = null
                error = if (e.code() == "too_large") "That file is too large to be a Rootpass export file." else "Could not read the file."
            }
        }
    }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 20.dp, vertical = 16.dp)) {
        Column(Modifier.fillMaxWidth().padding(top = 24.dp, bottom = 16.dp), horizontalAlignment = Alignment.CenterHorizontally) {
            BrandMark(64.dp)
            Spacer(Modifier.height(12.dp))
            Text("Rootpass", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.SemiBold)
            Text(
                "Your passwords, opened by you and this phone together.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
            )
        }
        Banner(NOT_REVIEWED, Tone.WARNING)
        val k = kitStep
        when {
            finished != null -> {
                SectionCard("Done") {
                    Text(finished!!)
                    // Filling in apps needs Rootpass as the system's autofill service ([CLI-9]); offer it once here.
                    val afm = activity.getSystemService(AutofillManager::class.java)
                    if (afm?.hasEnabledAutofillServices() != true) {
                        Text("To fill logins in apps and browsers, choose Rootpass as the autofill service.",
                            modifier = Modifier.padding(top = 8.dp))
                        OutlinedButton(onClick = {
                            activity.startActivity(Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE, Uri.fromParts("package", activity.packageName, null)))
                        }, modifier = Modifier.fillMaxWidth()) { Text("Turn on autofill") }
                    }
                    PrimaryButton("Open Rootpass", done)
                }
            }
            code != null -> {
                SectionCard("Approve on your other device") {
                    Text("On a device that already has Rootpass, turn on sync with the same server if it is off. Then open Add a device " +
                        "(in the app under Settings, in the browser under Settings → Sync) and scan this QR code or type the code under it:")
                    QrCode(code!!, Modifier.padding(top = 12.dp).align(Alignment.CenterHorizontally))
                    Text(
                        code!!,
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.headlineSmall,
                        textAlign = TextAlign.Center,
                        modifier = Modifier.fillMaxWidth().padding(vertical = 12.dp),
                    )
                    Text("The code works once and for 10 minutes. Use it only on your own device and let nobody else see it.", style = MaterialTheme.typography.bodySmall)
                    StatusText(status)
                }
            }
            k != null -> KitConfirm(k) {
                Setup(Vault.db).finish(k)
                kitStep = null
                finished = if (k.sync) "Rootpass is set up and sync is on: your stores are sent to the server, encrypted, when you open Rootpass. " +
                    "To use them on another device, set Rootpass up there with the same server and choose to add it."
                else "Rootpass is set up. Your passwords are only on this phone for now: to use them on another device, turn on sync under Settings → Sync."
            }
            else -> {
                SectionCard("What do you want to do?") {
                    for ((m, title, sub) in listOf(
                        Triple(SetupMode.NEW, "Start a new Rootpass", "First device. You get an emergency kit to write down."),
                        Triple(SetupMode.JOIN, "Add this phone", "You already use Rootpass on another device."),
                        Triple(SetupMode.RECOVER, "Recover with the emergency kit", "Every device with Rootpass is lost."),
                    )) {
                        Row(
                            Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).selectable(mode == m) { mode = m }.padding(vertical = 6.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            RadioButton(mode == m, { mode = m })
                            Column {
                                Text(title, style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.Medium)
                                Text(sub, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                    }
                }
                SectionCard(if (mode == SetupMode.NEW) "What opens it, together with this phone?" else "What opens that Rootpass?") {
                    for ((m, title, sub) in listOf(
                        Triple(true, "Master password", "A password only you know. No account is needed."),
                        Triple(false, "rootcard", "Your rootcard account holds the first half of the key."),
                    )) {
                        Row(
                            Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).selectable(master == m) { master = m; password = ""; error = "" }
                                .padding(vertical = 6.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            RadioButton(master == m, { master = m; password = ""; error = "" })
                            Column {
                                Text(title, style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.Medium)
                                Text(sub, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                    }
                    if (mode == SetupMode.NEW) {
                        Text("This cannot be changed later for this Rootpass.", style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
                if (master) {
                    SectionCard("Master password") {
                        if (mode != SetupMode.NEW) {
                            Field("Account id", accountId, { accountId = it; error = "" }, placeholder = "U…",
                                hint = "On your emergency kit, and under Settings on a device that has Rootpass")
                        }
                        Field("Master password", password, { password = it; error = "" }, secret = true, reveal = showPassword,
                            onReveal = { showPassword = !showPassword }, last = mode != SetupMode.NEW,
                            hint = if (mode == SetupMode.NEW) "At least 12 characters" else "")
                        if (mode == SetupMode.NEW) {
                            // [PW-3]: typed twice before anything is created.
                            Field("Master password again", confirm, { confirm = it; error = "" }, secret = true, reveal = showPassword,
                                onReveal = { showPassword = !showPassword }, last = true)
                            Banner("Nobody can reset a master password. If you forget it, your items are lost, also with the emergency kit.", Tone.WARNING)
                        }
                    }
                } else {
                    SectionCard("Sign in with rootcard") {
                        Field("Handle", handle, { handle = it; error = "" }, placeholder = "Name#ABCD")
                        Field("rootcard password", password, { password = it; error = "" }, secret = true, reveal = showPassword,
                            onReveal = { showPassword = !showPassword }, last = true)
                        Field("rootcard host", base, { base = it; error = "" }, keyboard = KeyboardType.Uri, placeholder = DEFAULT_HOST,
                            hint = "Where your rootcard account lives")
                    }
                }
                if (mode == SetupMode.NEW) {
                    // [CLI-13]: one switch, off: the server's field and what a sync server is show only with it on.
                    SectionCard("") {
                        Row(
                            Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).toggleable(wantSync) { wantSync = it; error = "" },
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(Modifier.weight(1f)) {
                                Text("Sync with a server", style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.Medium)
                                Text("For several devices. You can also turn it on later.", style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                            Switch(wantSync, null)
                        }
                        if (wantSync) {
                            Field("Sync server", server, { server = it; error = "" }, keyboard = KeyboardType.Uri, placeholder = "https://", last = true,
                                hint = "Your own server, or one you choose. It only gets an encrypted copy.")
                        }
                    }
                }
                if (mode == SetupMode.RECOVER) {
                    SectionCard("Emergency kit") {
                        // A password keyboard type (shown in the clear) so the keyboard neither suggests nor learns it (review A9).
                        Field("Kit code", kit, { kit = it }, keyboard = KeyboardType.Password, placeholder = "RP1-…")
                        // The copy comes from the server or from an export file: only the chosen one is asked for.
                        if (file == null) {
                            OutlinedButton(onClick = { pick.launch(arrayOf("application/json", "*/*")) }, modifier = Modifier.fillMaxWidth()) {
                                Text("Use an export file instead of the server")
                            }
                        } else {
                            Text("Export file chosen (${file!!.size} bytes)")
                            OutlinedButton(onClick = { file = null }, modifier = Modifier.fillMaxWidth()) { Text("Use the server instead") }
                        }
                    }
                }
                TextButton(onClick = { more = !more }) { Text(if (more) "Fewer options" else "More options") }
                if (more || mode != SetupMode.NEW) {
                    SectionCard("Options") {
                        Field("Name of this device", label, { label = it })
                        if (mode == SetupMode.JOIN || (mode == SetupMode.RECOVER && file == null)) Field("Sync server", server, { server = it }, keyboard = KeyboardType.Uri, placeholder = "https://", hint = "The one your other devices use")
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Column(Modifier.weight(1f)) {
                                Text("Strict mode")
                                Text("Ask for the ${S1.secretName(master)} at every unlock", style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                            Switch(strict, { strict = it })
                        }
                    }
                }
                Banner(error, Tone.ERROR)
                StatusText(status)
                PrimaryButton(
                    when (mode) {
                        SetupMode.NEW -> "Create Rootpass"
                        SetupMode.JOIN -> "Continue"
                        SetupMode.RECOVER -> "Recover"
                    },
                    busy = busy,
                    enabled = password.isNotEmpty() && label.isNotBlank() &&
                        (if (master) (mode == SetupMode.NEW && confirm.isNotEmpty()) || (mode != SetupMode.NEW && accountId.isNotBlank())
                        else base.isNotBlank() && handle.isNotBlank()) &&
                        (mode != SetupMode.RECOVER || (kit.isNotBlank() && (file != null || server.isNotBlank()))) &&
                        (mode != SetupMode.JOIN || server.isNotBlank()) &&
                        (mode != SetupMode.NEW || !wantSync || server.isNotBlank()),
                    onClick = {
                        busy = true
                        error = ""
                        val at = if (mode == SetupMode.NEW && !wantSync) "" else hostUrl(server)
                        val form = SetupForm(hostUrl(base), handle, password, label, mode, strict, at, kit, file, master, confirm, accountId)
                        scope.launch {
                            try {
                                when (val r = Setup(Vault.db).run(activity, form, { status = it }, { code = it })) {
                                    is KitStep -> kitStep = r
                                    is String -> finished = r
                                }
                                password = ""
                                confirm = ""
                                status = ""
                            } catch (e: Exception) {
                                status = ""
                                error = if (master && e.code() == "weak_password") "The master password needs at least 12 characters." else friendly(e)
                            } finally {
                                kit = ""
                                busy = false
                            }
                        }
                    },
                )
                PrivacyLink(activity)
                Spacer(Modifier.height(24.dp))
            }
        }
    }
}

/** The same notice as in the extension (docs/DECISIONS.md, review and guarantees). */
private const val NOT_REVIEWED =
    "Rootpass is not externally reviewed, and there is no guarantee that everything works. Keep a separate backup of your passwords."

/** The privacy policy, opened in the browser: the app itself loads no web page. */
@Composable
private fun PrivacyLink(activity: MainActivity) {
    TextButton(onClick = {
        // A phone without a browser has nothing to open it with.
        runCatching { activity.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("https://rootpass.56k.guru/privacy/"))) }
    }, modifier = Modifier.fillMaxWidth()) { Text("Privacy policy") }
}

/** The licenses of the app and of what it contains, from the package itself (scripts/licenses.py). */
@Composable
private fun LicensesLink(activity: MainActivity) {
    var shown by remember { mutableStateOf(false) }
    TextButton(onClick = { shown = true }, modifier = Modifier.fillMaxWidth()) { Text("Licenses") }
    if (!shown) return
    // By paragraph, so that only what is on screen is laid out.
    val parts = remember { activity.assets.open("licenses.txt").bufferedReader().use { it.readText() }.split("\n\n") }
    Dialog(onDismissRequest = { shown = false }, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        Surface(Modifier.fillMaxSize()) {
            Column(Modifier.safeDrawingPadding().padding(16.dp)) {
                TextButton(onClick = { shown = false }) { Text("Close") }
                LazyColumn { items(parts) { Text(it, Modifier.padding(bottom = 12.dp), style = MaterialTheme.typography.bodySmall) } }
            }
        }
    }
}

@Composable
private fun KitConfirm(
    k: KitCode,
    title: String = "Your emergency kit",
    failed: String = "Could not create the store",
    cancel: (() -> Unit)? = null,
    confirmed: () -> Unit,
) {
    var a by remember { mutableStateOf("") }
    var b by remember { mutableStateOf("") }
    var error by remember { mutableStateOf("") }
    SectionCard(title) {
        Text("Write it down on paper and keep it safe. With your ${if (k.check) "rootcard" else "master password"} it opens Rootpass " +
            "if every device is lost. It is shown only once.")
        Surface(
            color = MaterialTheme.colorScheme.primaryContainer,
            contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
            shape = RoundedCornerShape(12.dp),
            modifier = Modifier.fillMaxWidth().padding(vertical = 12.dp),
        ) {
            Text(k.text, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.titleMedium, textAlign = TextAlign.Center,
                modifier = Modifier.padding(16.dp))
        }
        if (k.check) {
            Text("Check what you wrote:", fontWeight = FontWeight.Medium)
            // Parts of the kit code: a password keyboard, so that the keyboard does not learn or suggest them.
            Field("Group ${k.first}", a, { a = it; error = "" }, keyboard = KeyboardType.Password)
            Field("Group ${k.second}", b, { b = it; error = "" }, keyboard = KeyboardType.Password, last = true)
        } else {
            // THREAT_MODEL AR-P1: the kit and the master password are the two halves; they must not be kept together.
            Banner(S1.KIT_NOTE, Tone.WARNING)
        }
        Banner(error, Tone.ERROR)
        PrimaryButton("I wrote it down", onClick = {
            if (k.matches(a, b)) {
                try {
                    confirmed()
                } catch (e: Exception) {
                    error = "$failed: ${friendly(e)}"
                }
            } else {
                error = "Those groups do not match. Check what you wrote down."
            }
        })
        if (cancel != null) TextButton(onClick = cancel, modifier = Modifier.fillMaxWidth()) { Text("Cancel") }
    }
}

// -- Unlock -------------------------------------------------------------------------------------------------------

@Composable
fun UnlockScreen(activity: android.app.Activity, onUnlocked: () -> Unit = {}) {
    val scope = rememberCoroutineScope()
    val strictMode = remember { Vault.meta()?.optBoolean("strict") == true }
    val master = remember { Vault.isPassword() }
    val secret = S1.secretName(master)
    // [RC-6], [UNL-3]: set when this unlock needs the rootcard password although the phone is in everyday mode.
    var needed by remember { mutableStateOf<String?>(null) }
    val strict = strictMode || needed != null
    var password by remember { mutableStateOf("") }
    var showPassword by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf("") }
    var info by remember { mutableStateOf("") }
    var restoreAsk by remember { mutableStateOf<kotlinx.coroutines.CompletableDeferred<Boolean>?>(null) }
    var lost by remember { mutableStateOf(false) }
    var confirmReset by remember { mutableStateOf(false) }
    val unlock = {
        busy = true
        error = ""
        info = ""
        scope.launch {
            try {
                Vault.unlock(activity, password.ifEmpty { null }) {
                    // [RC-5]: ask before writing R back to the rootcard identity.
                    val answer = kotlinx.coroutines.CompletableDeferred<Boolean>()
                    restoreAsk = answer
                    try {
                        answer.await()
                    } finally {
                        restoreAsk = null
                    }
                }
                Vault.status = ""
                onUnlocked()
            } catch (e: DeviceHalfLost) {
                lost = true
                error = "This phone's key was invalidated (new fingerprints or face, or the screen lock was removed). " +
                    "Set up Rootpass again: join from another device or recover with the kit."
            } catch (e: SeedMissing) {
                Vault.lock()
                error = e.code()
            } catch (e: PasswordNeeded) {
                needed = e.reason
            } catch (e: AuthCancelled) {
                // A cancelled system prompt is not an error worth a red box; its own words say why it closed.
                Vault.lock()
                info = e.code()
            } catch (e: kotlinx.coroutines.CancellationException) {
                // The unlock screen left the composition (most often because the unlock succeeded): not a failure.
                throw e
            } catch (e: Exception) {
                Vault.lock("Unlock stopped: ${e.javaClass.simpleName}: ${e.code()}")
                error = friendly(e)
            } finally {
                password = ""
                busy = false
            }
        }
    }
    LaunchedEffect(Unit) {
        if (autoUnlock && !strict) unlock()
    }
    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        BrandMark(88.dp)
        Spacer(Modifier.height(20.dp))
        Text("Rootpass is locked", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.SemiBold)
        Text(
            needed?.let { Instance.message(it, master) } ?: if (strict) "Type your $secret, then confirm with your fingerprint, face or screen lock."
            else "Unlock with your fingerprint, face or screen lock.",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center,
            modifier = Modifier.padding(top = 4.dp, bottom = 20.dp),
        )
        if (strict) {
            Field(secret, password, { password = it; error = "" }, secret = true, reveal = showPassword,
                onReveal = { showPassword = !showPassword }, last = true)
        }
        Banner(error, Tone.ERROR)
        StatusText(info)
        // Why it last locked by itself (a lock message or a crash), so a lock that comes back can be explained.
        val lastLock = remember(Vault.unlocked) { Vault.db.get("meta", "lastLock") }
        if (lastLock != null && error.isEmpty()) {
            Text("Last locked $lastLock", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center, modifier = Modifier.padding(bottom = 8.dp))
        }
        restoreAsk?.let { ask ->
            SectionCard("Write the Rootpass key back?") {
                Text("Your rootcard identity has a new instance that no longer holds the Rootpass key. This phone has it " +
                    "and can store it in your rootcard identity again, so that your other devices and the emergency kit keep working.")
                Banner("Only do this if you created the new instance yourself (for example after resetting your rootcard). " +
                    "If you did not, someone else may control your rootcard identity: choose Not now and check it at your rootcard home.", Tone.WARNING)
                PrimaryButton("Write it back", { ask.complete(true) })
                OutlinedButton(onClick = { ask.complete(false) }, modifier = Modifier.fillMaxWidth()) { Text("Not now") }
            }
        }
        if (!lost && restoreAsk == null) PrimaryButton("Unlock", { unlock() }, enabled = !strict || password.isNotEmpty(), busy = busy)
        if (lost) {
            OutlinedButton(onClick = { if (confirmReset) Vault.reset() else confirmReset = true }, modifier = Modifier.fillMaxWidth()) {
                Text(if (confirmReset) "Tap again to erase Rootpass on this phone" else "Set up this phone again")
            }
        }
    }
}

// -- Open store ---------------------------------------------------------------------------------------------------

private sealed interface Page {
    data object List : Page
    data class Edit(val id: String?, val type: String) : Page
    data object Settings : Page
    data object Codes : Page
}

@Composable
private fun OpenScreen(activity: MainActivity) {
    var page by remember { mutableStateOf<Page>(Page.List) }
    BackHandler(enabled = page != Page.List) { page = Page.List }
    when (val p = page) {
        Page.List -> ItemList(
            activity = activity,
            onOpen = { page = Page.Edit(it, Vault.items[it]?.optString("type") ?: "login") },
            onNew = { page = Page.Edit(null, it) },
            onSettings = { page = Page.Settings },
            onCodes = { page = Page.Codes },
        )
        Page.Codes -> CodesScreen(onOpen = { page = Page.Edit(it, "login") }) { page = Page.List }
        is Page.Edit -> Editor(p.id, p.type) { page = Page.List }
        Page.Settings -> SettingsScreen(activity) { page = Page.List }
    }
}

/**
 * [PW-11]: the master password was changed on another device. This phone keeps opening with its old keys until the
 * user types the new password here; it can wait.
 */
@Composable
private fun RekeyCard(activity: MainActivity) {
    val scope = rememberCoroutineScope()
    var pw by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf("") }
    SectionCard("The master password was changed") {
        Text("It was changed on another device. Enter the new master password once to move this phone to it. Until then it keeps working as before.")
        Field("New master password", pw, { pw = it; error = "" }, secret = true, last = true)
        Banner(error, Tone.ERROR)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(enabled = pw.isNotEmpty() && !busy, onClick = {
                val typed = pw
                pw = ""
                busy = true
                scope.launch {
                    try {
                        Vault.rekey(activity, typed)
                    } catch (e: Exception) {
                        error = friendly(e)
                    } finally {
                        busy = false
                    }
                }
            }) { Text("Use the new password") }
            OutlinedButton(onClick = { Vault.rekeyLater() }) { Text("Later") }
        }
    }
}

/** The selected store's name, which opens the list of every store to show another ([CLI-15] 2). */
@Composable
private fun StoreSelector() {
    val scope = rememberCoroutineScope()
    var open by remember { mutableStateOf(false) }
    Box {
        TextButton(onClick = { open = true }) {
            Text("${Vault.storeName} ▾", style = MaterialTheme.typography.titleMedium, maxLines = 1)
        }
        androidx.compose.material3.DropdownMenu(open, { open = false }) {
            for ((sid, name) in Vault.stores) {
                androidx.compose.material3.DropdownMenuItem(
                    { Text(if (sid == Vault.storeId) "✓ $name" else name) },
                    {
                        open = false
                        scope.launch { Vault.select(sid) }
                    },
                )
            }
        }
    }
}

/**
 * A store that sync found and this phone does not hold yet ([CLI-15] 5): kept only when the user adds it, with its
 * name and the device that created it ([HED-12]).
 */
@Composable
private fun OfferCard(o: Vault.Offer) {
    val scope = rememberCoroutineScope()
    Card(
        Modifier.fillMaxWidth().padding(bottom = 8.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.tertiaryContainer),
    ) {
        Column(Modifier.padding(12.dp)) {
            Text(
                "A store you do not have here yet: ${o.name}" + (o.creator?.let { ", created on $it." } ?: ".") +
                    " Add it only if you or your other devices made it.",
                color = MaterialTheme.colorScheme.onTertiaryContainer,
            )
            Row {
                TextButton(onClick = {
                    scope.launch {
                        Vault.status = try {
                            "${Vault.acceptOffer(o.store)} was added. Choose it in the store list at the top."
                        } catch (_: Vault.AddedLocked) {
                            "${o.name} was added and opens at the next unlock."
                        } catch (e: Exception) {
                            "Could not add the store: ${friendly(e)}"
                        }
                    }
                }) { Text("Add store") }
                TextButton(onClick = { scope.launch { Vault.dismissOffer(o.store) } }) { Text("Not now") }
            }
        }
    }
}

/** A coloured disc with the item's first letter, so the list can be scanned by eye. */
@Composable
private fun Avatar(title: String) {
    val c = MaterialTheme.colorScheme
    Box(Modifier.size(40.dp).clip(CircleShape).background(c.primaryContainer), contentAlignment = Alignment.Center) {
        Text(title.trim().take(1).uppercase().ifEmpty { "?" }, color = c.onPrimaryContainer, fontWeight = FontWeight.SemiBold)
    }
}

@OptIn(androidx.compose.foundation.ExperimentalFoundationApi::class)
@Composable
private fun ItemList(activity: MainActivity, onOpen: (String) -> Unit, onNew: (String) -> Unit, onSettings: () -> Unit, onCodes: () -> Unit) {
    val context = LocalContext.current
    var q by remember { mutableStateOf("") }
    var newType by remember { mutableStateOf(false) }
    var type by remember { mutableStateOf<String?>(null) }
    var place by remember { mutableStateOf<String?>(null) } // [FLD-8]: "health" or a folder id
    // [FLD-10]: selection mode. Kept only while this list is on screen, so it goes when an item opens or the app locks.
    var selecting by remember { mutableStateOf(false) }
    var selected by remember { mutableStateOf<Set<String>>(emptySet()) }
    var confirmDelete by remember { mutableStateOf(false) }
    var moveMenu by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    fun endSelection() { selecting = false; selected = emptySet(); confirmDelete = false; moveMenu = false }
    fun toggle(id: String) { selected = if (id in selected) selected - id else selected + id; confirmDelete = false }
    BackHandler(enabled = selecting) { endSelection() }
    // A folder removed elsewhere reads as no filter.
    val active = place?.takeIf { p -> p == "health" || Vault.folders.any { it.first == p } }
    // [FLD-9]: weak, reused and old passwords, computed here from the items on this phone.
    val health = remember(Vault.items, Vault.breaches) { Health.of(Vault.items, now(), Vault.breachCounts()) }
    // [BRE-1]: the breach check is offered with password health whenever there is a login with a password.
    val anyPassword = Vault.items.values.any { it.optString("type") == "login" && Items.fields(it).optString("password").isNotEmpty() }
    val shown = Vault.items.entries
        .filter { Items.TYPES.containsKey(it.value.optString("type")) && Items.matches(it.value, q) }
        .filter { type == null || it.value.optString("type") == type }
        .filter { if (active == "health") health.containsKey(it.key) else Items.inFilter(it.value, active) }
        .sortedWith { a, b -> Items.order.compare(a.value, b.value) }
    // Items deleted elsewhere leave the selection.
    LaunchedEffect(Vault.items) { selected = selected.filter { it in Vault.items }.toSet() }
    Box(Modifier.fillMaxSize()) {
        Column(Modifier.padding(horizontal = 16.dp, vertical = 12.dp)) {
            if (selecting) SelectionBar(
                count = selected.size,
                allShown = shown.isNotEmpty() && shown.all { it.key in selected },
                onAll = {
                    val ids = shown.map { it.key }.toSet()
                    selected = if (ids.all { it in selected }) selected - ids else selected + ids
                    confirmDelete = false
                },
                moveMenu = moveMenu,
                onMoveMenu = { moveMenu = it },
                onMove = { folder, name ->
                    moveMenu = false
                    val ids = selected.toList()
                    scope.launch {
                        Vault.status = try {
                            val n = Vault.moveItems(ids, folder)
                            selected = emptySet()
                            "${if (n == 1) "1 item" else "$n items"} moved ${if (name != null) "to $name" else "out of their folders"}."
                        } catch (e: Exception) {
                            "Could not move: ${if (e is Items.Invalid) e.message else friendly(e)}"
                        }
                    }
                },
                confirmDelete = confirmDelete,
                onDelete = {
                    // Two taps instead of a modal dialog; the second names how many go.
                    if (!confirmDelete) {
                        confirmDelete = true
                    } else {
                        confirmDelete = false
                        val ids = selected.toList()
                        scope.launch {
                            Vault.status = try {
                                val n = Vault.deleteItems(ids)
                                selected = emptySet()
                                if (n == 1) "1 item deleted." else "$n items deleted."
                            } catch (e: Exception) {
                                "Could not delete: ${friendly(e)}"
                            }
                        }
                    }
                },
                onDone = { endSelection() },
            ) else Row(Modifier.fillMaxWidth().padding(bottom = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                // The logo while there is one store; with several, the store selector in its place ([CLI-15] 2).
                if (Vault.stores.size < 2) BrandMark(36.dp) else StoreSelector()
                Spacer(Modifier.weight(1f))
                if (Vault.items.values.any { it.optString("type") == "login" && Items.fields(it).optString("totp").isNotEmpty() }) {
                    TextButton(onClick = onCodes) { Text("OTP") }
                }
                // Settings and Lock behind a gear, which leaves room for the store's name.
                var menu by remember { mutableStateOf(false) }
                Box {
                    androidx.compose.material3.IconButton(onClick = { menu = true }) {
                        androidx.compose.material3.Icon(GearIcon, contentDescription = "Menu", tint = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    androidx.compose.material3.DropdownMenu(menu, { menu = false }) {
                        androidx.compose.material3.DropdownMenuItem({ Text("Settings") }, { menu = false; onSettings() })
                        androidx.compose.material3.DropdownMenuItem({ Text("Lock") }, { menu = false; autoUnlock = false; Vault.lock() })
                    }
                }
            }
            for (o in Vault.offers) OfferCard(o)
            // [FLD-8], [FLD-9]: folders and password health sit behind a filter button in the search field.
            val activeName = when (active) {
                null -> null
                "health" -> "Password health"
                else -> Vault.folders.firstOrNull { it.first == active }?.second
            }
            var filterMenu by remember { mutableStateOf(false) }
            val filter: (@Composable () -> Unit)? = if (Vault.folders.isEmpty() && health.isEmpty() && !anyPassword && active == null) null else ({
                Box {
                    androidx.compose.material3.IconButton(onClick = { filterMenu = true }) {
                        androidx.compose.material3.Icon(
                            FilterIcon,
                            contentDescription = "Filter",
                            tint = if (active != null) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    androidx.compose.material3.DropdownMenu(filterMenu, { filterMenu = false }) {
                        fun pick(p: String?) { place = p; filterMenu = false }
                        androidx.compose.material3.DropdownMenuItem({ Text(if (active == null) "✓ All" else "All") }, { pick(null) })
                        for ((fid, name) in Vault.folders) {
                            androidx.compose.material3.DropdownMenuItem({ Text(if (active == fid) "✓ $name" else name) }, { pick(fid) })
                        }
                        if (health.isNotEmpty() || anyPassword) {
                            val label = "Password health (${health.size})"
                            androidx.compose.material3.DropdownMenuItem({ Text(if (active == "health") "✓ $label" else label) }, { pick("health") })
                        }
                    }
                }
            })
            Field(if (activeName != null) "Search in $activeName" else "Search", q, { q = it }, last = true, trailing = filter)
            Row(Modifier.horizontalScroll(rememberScrollState()).padding(vertical = 4.dp), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                FilterChip(type == null, { type = null }, label = { Text("All") })
                for ((t, def) in Items.TYPES) FilterChip(type == t, { type = if (type == t) null else t }, label = { Text(def.label) })
            }
            // The list's notice goes when tapped or after ten seconds; a new notice starts the clock again.
            LaunchedEffect(Vault.status) {
                if (Vault.status.isNotEmpty()) {
                    delay(STATUS_MS)
                    Vault.status = ""
                }
            }
            Banner(Vault.status, dismiss = { Vault.status = "" })
            if (Vault.rekeyAsked) RekeyCard(activity)
            if (active == "health") BreachCheck()
            LazyColumn(Modifier.fillMaxWidth()) {
                if (shown.isEmpty()) {
                    item {
                        Text(
                            if (Vault.items.isEmpty()) "No items yet. Tap New to add your first login." else "Nothing matches.",
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.fillMaxWidth().padding(vertical = 32.dp),
                            textAlign = TextAlign.Center,
                        )
                    }
                }
                items(shown, key = { it.key }) { (id, item) ->
                    val f = Items.fields(item)
                    val isSelected = selecting && id in selected
                    Row(
                        Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp))
                            .background(if (isSelected) MaterialTheme.colorScheme.secondaryContainer else androidx.compose.ui.graphics.Color.Transparent)
                            .combinedClickable(
                                onClick = { if (selecting) toggle(id) else onOpen(id) },
                                // [FLD-10]: a long press starts selecting with this item; there is no separate Select button.
                                onLongClick = { if (!selecting) { selecting = true; selected = setOf(id) } else toggle(id) },
                            )
                            .padding(vertical = 8.dp, horizontal = 4.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        if (selecting) {
                            androidx.compose.material3.Checkbox(id in selected, { toggle(id) })
                        } else {
                            Avatar(Items.title(item))
                        }
                        Spacer(Modifier.width(12.dp))
                        Column(Modifier.weight(1f)) {
                            if (Items.isConflict(item)) {
                                // [FLD-6]: a conflict copy carries a visible mark until it is deleted or edited.
                                Text("Conflict copy", color = MaterialTheme.colorScheme.error, fontWeight = FontWeight.Bold, style = MaterialTheme.typography.labelMedium)
                            }
                            Text(Items.title(item), style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.Medium, maxLines = 1)
                            val sub = f.optString("username").ifEmpty { f.optString("fingerprint") }.ifEmpty { Items.TYPES[item.optString("type")]?.label ?: "" }
                            Text(sub, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1)
                            if (active == "health") {
                                Text(Health.labels(health[id]).joinToString(" · "), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error, maxLines = 1)
                            }
                        }
                        if (!selecting && item.optString("type") == "login" && f.optString("username").isNotEmpty()) {
                            TextButton(onClick = {
                                Clip.copy(context, f.optString("username"))
                                Vault.status = "Username copied. The clipboard is cleared in 30 seconds."
                            }, contentPadding = androidx.compose.foundation.layout.PaddingValues(horizontal = 6.dp)) { Text("User") }
                        }
                        if (!selecting && item.optString("type") == "login" && f.optString("totp").isNotEmpty()) {
                            TextButton(onClick = {
                                val c = Totp.of(item)
                                if (c != null) {
                                    Clip.copy(context, c)
                                    Vault.status = "Code copied. The clipboard is cleared in 30 seconds."
                                }
                            }) { Text("Code") }
                        }
                        if (!selecting && item.optString("type") == "login" && f.optString("password").isNotEmpty()) {
                            TextButton(onClick = {
                                Clip.copy(context, f.optString("password"))
                                Vault.status = "Password copied. The clipboard is cleared in 30 seconds."
                            }) { Text("Copy") }
                        }
                    }
                }
                item { Spacer(Modifier.height(88.dp)) }
            }
        }
        if (!selecting) Column(Modifier.align(Alignment.BottomEnd).padding(20.dp), horizontalAlignment = Alignment.End) {
            if (newType) {
                Card(shape = RoundedCornerShape(16.dp), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerHigh)) {
                    Column(Modifier.padding(vertical = 6.dp)) {
                        for ((t, def) in Items.TYPES) {
                            Text(def.label, Modifier.clickable { newType = false; onNew(t) }.padding(horizontal = 24.dp, vertical = 12.dp))
                        }
                    }
                }
                Spacer(Modifier.height(8.dp))
            }
            ExtendedFloatingActionButton(onClick = { newType = !newType }) { Text(if (newType) "Close" else "New") }
        }
    }
}

/** How long a notice stays above the item list. */
private const val STATUS_MS = 10_000L

/** [FLD-10]: the list's header while items are selected: how many, select all shown, move, delete and done. */
@Composable
private fun SelectionBar(
    count: Int,
    allShown: Boolean,
    onAll: () -> Unit,
    moveMenu: Boolean,
    onMoveMenu: (Boolean) -> Unit,
    onMove: (folder: String, name: String?) -> Unit,
    confirmDelete: Boolean,
    onDelete: () -> Unit,
    onDone: () -> Unit,
) {
    Column(Modifier.fillMaxWidth().padding(bottom = 8.dp)) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Text(
                if (count == 1) "1 selected" else "$count selected",
                style = MaterialTheme.typography.headlineSmall,
                fontWeight = FontWeight.SemiBold,
                modifier = Modifier.weight(1f),
            )
            TextButton(onClick = onDone) { Text("Done") }
        }
        Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = onAll) { Text(if (allShown) "Clear shown" else "Select all shown") }
            Box {
                OutlinedButton(onClick = { onMoveMenu(true) }, enabled = count > 0) { Text("Move to…") }
                androidx.compose.material3.DropdownMenu(moveMenu, { onMoveMenu(false) }) {
                    androidx.compose.material3.DropdownMenuItem({ Text("No folder") }, { onMove("", null) })
                    for ((fid, name) in Vault.folders) {
                        androidx.compose.material3.DropdownMenuItem({ Text(name) }, { onMove(fid, name) })
                    }
                }
            }
            OutlinedButton(onClick = onDelete, enabled = count > 0) {
                Text(
                    if (confirmDelete) "Tap again to delete ${if (count == 1) "1 item" else "$count items"}" else "Delete",
                    color = MaterialTheme.colorScheme.error,
                )
            }
        }
    }
}

@Composable
private fun Editor(id: String?, type: String, close: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val item = id?.let { Vault.items[it] }
    val def = Items.TYPES[type] ?: return
    val fields = Items.fields(item)
    val values = remember(id) {
        val m = mutableMapOf("title" to fields.optString("title"), "note" to fields.optString("note"))
        for (f in def.fields) m[f.name] = if (f.url) Items.addressLines(fields).joinToString("\n") else fields.optString(f.name)
        androidx.compose.runtime.mutableStateMapOf<String, String>().apply { putAll(m) }
    }
    val revealed = remember(id) { androidx.compose.runtime.mutableStateMapOf<String, Boolean>() }
    // [FLD-3]: custom fields; [FLD-8]: folder (a folder no longer in the body reads as none).
    val custom = remember(id) { androidx.compose.runtime.mutableStateListOf<Items.Custom>().apply { addAll(Items.customFields(item)) } }
    var folder by remember(id) { mutableStateOf(item?.optString("folder")?.takeIf { f -> Vault.folders.any { it.first == f } } ?: "") }
    var status by remember { mutableStateOf("") }
    var error by remember { mutableStateOf("") }
    var urlError by remember { mutableStateOf("") }
    var urlBad by remember { mutableStateOf(-1) }
    val scroll = rememberScrollState()
    val save = {
        scope.launch {
            try {
                val v = values.toMutableMap()
                // [TOT-1]: store the normalized URI the core gives.
                val t = v["totp"]?.trim().orEmpty()
                if (t.isNotEmpty()) {
                    v["totp"] = try {
                        Totp.normalize(t)
                    } catch (_: Exception) {
                        throw Items.Invalid("One-time code: not an otpauth://totp URI or a base32 secret.")
                    }
                }
                urlError = ""
                urlBad = -1
                val lines = v["url"].orEmpty().split('\n')
                lines.forEachIndexed { i, u ->
                    if (u.isNotBlank()) {
                        try {
                            Items.parseAddress(u)
                        } catch (e: Items.Invalid) {
                            urlError = e.code()
                            urlBad = i
                            throw e
                        }
                    }
                }
                val built = Items.build(type, v, now(), item, custom.toList(), Items.Place(folder))
                Vault.put(id, built)
                Vault.status = "Saved."
                close()
            } catch (e: Exception) {
                status = ""
                error = if (e is Items.Invalid) e.code() else "Could not save: ${friendly(e)}"
                scroll.animateScrollTo(0)
            }
        }
    }
    var confirmDelete by remember { mutableStateOf(false) }

    Column(Modifier.verticalScroll(scroll).padding(horizontal = 16.dp, vertical = 12.dp)) {
        Header(if (item != null) "Edit ${def.label.lowercase()}" else "New ${def.label.lowercase()}") {
            TextButton(onClick = close) { Text("Cancel") }
            Button(onClick = { save() }, shape = RoundedCornerShape(12.dp)) { Text("Save") }
        }
        Banner(error, Tone.ERROR)
        if (id != null && item?.optString("type") == "login") {
            val problems = Health.labels(Health.of(Vault.items, now(), Vault.breachCounts())[id])
            if (problems.isNotEmpty()) Banner(problems.joinToString(" · ") + ". Change it on the site, then here.", Tone.WARNING)
        }
        if (item != null && Items.isConflict(item)) {
            Banner("Conflict copy: another device changed this item at the same time. This is the version that was replaced. Saving it removes the mark.", Tone.WARNING)
        }
        if (item != null) {
            Text(
                "Created ${dateTime(item.optLong("created"))} · Changed ${dateTime(item.optLong("modified"))}",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(bottom = 4.dp),
            )
        }
        Field("Title", values["title"] ?: "", { values["title"] = it.take(Items.TITLE_MAX); error = "" })
        for (f in def.fields) {
            if (f.url) {
                // [ITM-4]: a login can have several addresses, such as example.com and www.example.com.
                val lines = (values[f.name] ?: "").split('\n')
                lines.forEachIndexed { i, line ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(Modifier.weight(1f)) {
                            Field(if (i == 0) f.label else "${f.label} ${i + 1}", line, { new ->
                                values[f.name] = lines.toMutableList().also { it[i] = new.replace("\n", "") }.joinToString("\n")
                                error = ""
                                urlError = ""
                            }, keyboard = KeyboardType.Uri, placeholder = "example.com", error = if (i == urlBad) urlError else "")
                        }
                        if (lines.size > 1) {
                            TextButton(onClick = {
                                values[f.name] = lines.toMutableList().also { it.removeAt(i) }.joinToString("\n")
                                urlBad = -1
                            }) { Text("Remove") }
                        }
                    }
                }
                if (lines.size < Items.URLS_MAX) {
                    TextButton(onClick = { values[f.name] = (values[f.name] ?: "") + "\n" }) { Text("Add address") }
                }
                Text(
                    "*.example.com fills on every page of example.com and its subdomains, over https.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                continue
            }
            Field(f.label, values[f.name] ?: "", { values[f.name] = it; error = ""; if (f.url) urlError = "" }, secret = f.secret, reveal = revealed[f.name] == true, singleLine = !f.multiline,
                keyboard = if (f.url) KeyboardType.Uri else KeyboardType.Text,
                placeholder = if (f.url) "example.com" else "", error = if (f.url) urlError else "",
                onReveal = if (f.secret) ({ revealed[f.name] = revealed[f.name] != true }) else null)
            Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                if (f.generate) TextButton(onClick = { values[f.name] = Generator.password() }) { Text("Generate") }
                if (f.totp && values[f.name].isNullOrBlank()) {
                    // [TOT-3]: a new secret, for a service that lets the user choose one; only while there is none.
                    TextButton(onClick = {
                        try {
                            values[f.name] = totpGenerate(values["title"] ?: "", values["username"] ?: "")
                            revealed[f.name] = true
                            status = "New one-time code secret. Copy it into the service's two-factor setup."
                        } catch (e: Exception) {
                            status = e.code()
                        }
                    }) { Text("Generate") }
                }
                TextButton(onClick = {
                    Clip.copy(context, values[f.name] ?: "")
                    status = "Copied. The clipboard is cleared in 30 seconds."
                }) { Text("Copy") }
            }
            if (f.totp && !values[f.name].isNullOrBlank()) TotpLive(values[f.name] ?: "")
        }
        val noteSecret = Items.noteIsSecret(type)
        Field("Note", values["note"] ?: "", { values["note"] = it }, secret = noteSecret, reveal = revealed["note"] == true || !noteSecret, singleLine = false,
            onReveal = if (noteSecret) ({ revealed["note"] = revealed["note"] != true }) else null)
        Text("Custom fields", style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(top = 12.dp))
        custom.forEachIndexed { i, c ->
            Field("Name", c.name, { custom[i] = c.copy(name = it.take(Items.CUSTOM_NAME_MAX)); error = "" })
            Field("Value", c.value, { custom[i] = c.copy(value = it); error = "" }, secret = c.secret, reveal = revealed["custom$i"] == true,
                singleLine = false, onReveal = if (c.secret) ({ revealed["custom$i"] = revealed["custom$i"] != true }) else null)
            Row(verticalAlignment = Alignment.CenterVertically) {
                Switch(c.secret, { custom[i] = c.copy(secret = it) })
                Text("Secret", Modifier.padding(start = 8.dp).weight(1f))
                TextButton(onClick = {
                    Clip.copy(context, c.value)
                    status = "Copied. The clipboard is cleared in 30 seconds."
                }) { Text("Copy") }
                TextButton(onClick = { custom.removeAt(i); revealed.clear() }) { Text("Remove") }
            }
        }
        if (custom.size < Items.CUSTOM_MAX) {
            TextButton(onClick = { custom.add(Items.Custom("", "")) }) { Text("Add field") }
        }
        if (Vault.folders.isNotEmpty()) {
            Text("Folder", style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(top = 8.dp))
            Row(Modifier.horizontalScroll(rememberScrollState()).padding(vertical = 4.dp), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                FilterChip(folder.isEmpty(), { folder = "" }, label = { Text("No folder") })
                for ((fid, name) in Vault.folders) FilterChip(folder == fid, { folder = fid }, label = { Text(name) })
            }
        }
        PrimaryButton("Save", { save() })
        Row(Modifier.padding(top = 8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            if (id != null) {
                OutlinedButton(onClick = {
                    // Two taps instead of a modal dialog.
                    if (!confirmDelete) {
                        confirmDelete = true
                    } else {
                        scope.launch {
                            try {
                                Vault.delete(id)
                                Vault.status = "Deleted."
                                close()
                            } catch (e: Exception) {
                                error = "Could not delete: ${friendly(e)}"
                            }
                        }
                    }
                }) { Text(if (confirmDelete) "Tap again to delete" else "Delete", color = MaterialTheme.colorScheme.error) }
            }
        }
        StatusText(status)
    }
}

/** A date and time in the phone's locale, from Unix seconds ([ITM-3]); "unknown" for 0. */
private fun dateTime(t: Long): String =
    if (t <= 0) "unknown" else java.text.DateFormat.getDateTimeInstance(java.text.DateFormat.MEDIUM, java.text.DateFormat.SHORT).format(java.util.Date(t * 1000))

// -- One-time codes -----------------------------------------------------------------------------------------------

/** Every login with a one-time code ([TOT-2]), its current code and time left; a tap copies the code. */
@Composable
private fun CodesScreen(onOpen: (String) -> Unit, close: () -> Unit) {
    val context = LocalContext.current
    var q by remember { mutableStateOf("") }
    var t by remember { mutableStateOf(now()) }
    var copied by remember { mutableStateOf("") }
    LaunchedEffect(Unit) {
        while (true) {
            kotlinx.coroutines.delay(1000L - System.currentTimeMillis() % 1000L)
            t = now()
        }
    }
    val shown = Vault.items.entries
        .filter { it.value.optString("type") == "login" && Items.fields(it.value).optString("totp").isNotEmpty() && Items.matches(it.value, q) }
        .sortedWith { a, b -> Items.order.compare(a.value, b.value) }
    Column(Modifier.padding(horizontal = 16.dp, vertical = 12.dp)) {
        Header("OTP") { TextButton(onClick = close) { Text("Done") } }
        Field("Search", q, { q = it }, last = true)
        StatusText(copied)
        LazyColumn(Modifier.fillMaxWidth()) {
            if (shown.isEmpty()) {
                item {
                    Text("No logins with a one-time code.", color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.fillMaxWidth().padding(vertical = 32.dp), textAlign = TextAlign.Center)
                }
            }
            items(shown, key = { it.key }) { (id, item) ->
                val code = try {
                    Totp.code(Items.fields(item).optString("totp"), t)
                } catch (_: Exception) {
                    null
                }
                Row(
                    Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).clickable {
                        if (code != null) {
                            Clip.copy(context, code.code)
                            copied = "Code for ${Items.title(item)} copied. The clipboard is cleared in 30 seconds."
                        }
                    }.padding(vertical = 10.dp, horizontal = 4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Avatar(Items.title(item))
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text(Items.title(item), style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.Medium, maxLines = 1)
                        Text(Items.fields(item).optString("username"), style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1)
                    }
                    if (code == null) {
                        TextButton(onClick = { onOpen(id) }) { Text("Fix setup", color = MaterialTheme.colorScheme.error) }
                    } else {
                        Column(horizontalAlignment = Alignment.End) {
                            Text(code.code.chunked(3).joinToString(" "), fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.headlineSmall, color = MaterialTheme.colorScheme.primary)
                            LinearProgressIndicator(
                                progress = { code.remaining.toFloat() / code.period },
                                modifier = Modifier.width(72.dp).padding(top = 4.dp),
                                color = if (code.remaining <= 5) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary,
                            )
                        }
                    }
                }
            }
        }
    }
}

/** The current one-time code of a TOTP URI, refreshed every second; tap to copy. */
@Composable
private fun TotpLive(uri: String) {
    val context = LocalContext.current
    var code by remember(uri) { mutableStateOf<Totp.Code?>(null) }
    LaunchedEffect(uri) {
        while (true) {
            code = try {
                Totp.code(uri)
            } catch (_: Exception) {
                null
            }
            kotlinx.coroutines.delay(1000)
        }
    }
    val c = code
    if (c == null) {
        Text("Not a valid one-time code setup.", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
    } else {
        TextButton(onClick = { Clip.copy(context, c.code) }) {
            Text("${c.code.chunked(3).joinToString(" ")}  (${c.remaining} s) · Copy", fontFamily = FontFamily.Monospace)
        }
    }
}

private val IMPORT_FORMATS = mapOf(
    "bitwarden-json" to "Bitwarden", "bitwarden-csv" to "Bitwarden", "proton-json" to "Proton Pass", "proton-csv" to "Proton Pass",
    "keepassxc-csv" to "KeePassXC", "keepass2-csv" to "KeePass", "chrome-csv" to "Chrome or Edge", "firefox-csv" to "Firefox",
    "1password-1pux" to "1Password", "1password-csv" to "1Password", "apple-csv" to "Apple Passwords",
)

/** [BRE-1]–[BRE-3]: the breach check, started here only, with what leaves the phone said next to it. */
@Composable
private fun BreachCheck() {
    val scope = rememberCoroutineScope()
    var busy by remember { mutableStateOf(false) }
    var state by remember { mutableStateOf("") }
    Column(Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
        Text(Breach.NOTE, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Row(verticalAlignment = Alignment.CenterVertically) {
            OutlinedButton(enabled = !busy, onClick = {
                busy = true
                state = "Checking…"
                scope.launch {
                    state = try {
                        val (checked, hit) = Vault.checkBreaches()
                        "Checked $checked login${if (checked == 1) "" else "s"}: " +
                            if (hit == 0) "none found in known breaches." else "$hit found in breaches, change ${if (hit == 1) "it" else "them"}."
                    } catch (e: Exception) {
                        "The check failed (${friendly(e)}); nothing was marked. Try again later."
                    }
                    busy = false
                }
            }) { Text("Check for breached passwords") }
        }
        if (state.isNotEmpty()) Text(state, style = MaterialTheme.typography.bodySmall)
    }
}

// -- Settings -----------------------------------------------------------------------------------------------------

@Composable
private fun SettingsScreen(activity: MainActivity, close: () -> Unit) {
    val scope = rememberCoroutineScope()
    var status by remember { mutableStateOf("") }
    var error by remember { mutableStateOf("") }
    var cfg by remember { mutableStateOf(Vault.syncConfig()) }
    var url by remember { mutableStateOf(cfg?.optString("url")?.ifEmpty { null } ?: "") }
    var password by remember { mutableStateOf("") }
    var code by remember { mutableStateOf("") }
    var pending by remember { mutableStateOf<Vault.Pending?>(null) }
    var advanced by remember { mutableStateOf(false) }
    var screenshots by remember { mutableStateOf(Screenshots.allowed()) }
    var scanning by remember { mutableStateOf(false) }
    var confirmRemove by remember { mutableStateOf<String?>(null) }
    var backup by remember { mutableStateOf(Vault.backupState()) }
    var kitPassword by remember { mutableStateOf("") }
    // [S1-2]: the kind of identity decides what the secret is called and what sync asks for.
    val master = remember { Vault.isPassword() }
    val secret = S1.secretName(master)
    var kitBusy by remember { mutableStateOf(false) }
    var newKit by remember { mutableStateOf<Vault.NewKit?>(null) }
    // [PW-8]: a master password change while its new kit is shown.
    var pwCurrent by remember { mutableStateOf("") }
    var pwNext by remember { mutableStateOf("") }
    var pwAgain by remember { mutableStateOf("") }
    var pwBusy by remember { mutableStateOf(false) }
    var pwChange by remember { mutableStateOf<Vault.PasswordChange?>(null) }
    var confirmKey by remember { mutableStateOf(false) }
    var importPlan by remember { mutableStateOf<Vault.ImportPlan?>(null) }
    var newFolder by remember { mutableStateOf("") }
    var newStore by remember { mutableStateOf("") }
    var storeRename by remember { mutableStateOf<String?>(null) }
    var exportPlan by remember { mutableStateOf<Vault.ExportPlan?>(null) }
    // [EXP-3]: a plaintext export only after the rootcard password and an explicit warning.
    var plainFormat by remember { mutableStateOf("bitwarden-json") }
    var plainPassword by remember { mutableStateOf("") }
    var plainUnderstood by remember { mutableStateOf(false) }
    var plainBusy by remember { mutableStateOf(false) }
    val savePlain = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri: Uri? ->
        val pw = plainPassword
        plainPassword = ""
        if (uri == null) return@rememberLauncherForActivityResult
        plainBusy = true
        error = ""
        scope.launch {
            try {
                val out = Vault.exportPlain(pw, plainFormat)
                try {
                    withContext(Dispatchers.IO) { activity.contentResolver.openOutputStream(uri)?.use { it.write(out.bytes) } }
                } finally {
                    out.bytes.wipe()
                }
                val left = if (out.skipped > 0u) " ${out.skipped} left out (this format has no place for them)." else ""
                status = "Exported ${out.items} items.$left The file is not encrypted: import it, then delete it."
                plainUnderstood = false
            } catch (e: Exception) {
                error = "Could not export: ${friendly(e)}"
            } finally {
                plainBusy = false
            }
        }
    }
    var confirmFolder by remember { mutableStateOf<String?>(null) }
    var renaming by remember { mutableStateOf<String?>(null) }
    var renameTo by remember { mutableStateOf("") }
    var importing by remember { mutableStateOf(false) }
    val pickImport = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        importPlan = null
        exportPlan = null
        error = ""
        scope.launch {
            try {
                val bytes = withContext(Dispatchers.IO) {
                    activity.contentResolver.openInputStream(uri)?.use { readCapped(it, Vault.IMPORT_MAX_BYTES) }
                        ?: throw IllegalStateException("bad_import")
                }
                if (Vault.isOwnExport(bytes)) {
                    exportPlan = try {
                        Vault.readExport(bytes) // [EXP-6]
                    } finally {
                        bytes.wipe()
                    }
                } else {
                    importPlan = Vault.parseImport(bytes)
                }
            } catch (e: Exception) {
                error = "Import failed: " + when (e.code()) {
                    "bad_import" -> "This is not an export Rootpass can read, or it is encrypted. Export again without a password."
                    "too_large" -> "The file is too large, or has more items than a store holds. For a 1Password .1pux file, unzip it and pick the export.data inside."
                    else -> friendly(e)
                }
            }
        }
    }
    DisposableEffect(Unit) { onDispose { newKit?.wipe(); pwChange?.wipe() } }
    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/json")) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            try {
                val bytes = Vault.export()
                withContext(Dispatchers.IO) { activity.contentResolver.openOutputStream(uri)?.use { it.write(bytes) } }
                backup = Vault.backupState()
                status = "Export file saved. Keep it with your other backups; it is encrypted."
            } catch (e: Exception) {
                error = "Could not export: ${friendly(e)}"
            }
        }
    }
    LaunchedEffect(Unit) { Vault.runSync(); cfg = Vault.syncConfig() }
    val registered = cfg?.optBoolean("registered") == true

    Column(Modifier.verticalScroll(rememberScrollState()).padding(horizontal = 16.dp, vertical = 12.dp)) {
        Header("Settings") { TextButton(onClick = close) { Text("Done") } }
        Banner(error, Tone.ERROR)
        StatusText(status)

        SectionCard("Autofill") {
            val afm = activity.getSystemService(AutofillManager::class.java)
            Text(if (afm?.hasEnabledAutofillServices() == true) "Rootpass is the autofill service." else "Choose Rootpass as the autofill service to fill logins in apps and browsers.")
            if (afm?.hasEnabledAutofillServices() != true) {
                OutlinedButton(onClick = {
                    activity.startActivity(Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE, Uri.fromParts("package", activity.packageName, null)))
                }) { Text("Turn on autofill") }
            }
        }

        // [CLI-13]: two modes, the server copy as a checkbox, and turning sync off as a choice.
        SectionCard("Sync") {
            var wantSync by remember(registered) { mutableStateOf(registered) }
            var needPassword by remember(registered) { mutableStateOf(false) }
            var forget by remember(registered) { mutableStateOf(false) }
            var sure by remember(registered) { mutableStateOf(false) }
            var busy by remember { mutableStateOf(false) }
            for ((on, title) in listOf(false to "Only on this phone", true to "Sync with a server")) {
                Row(
                    Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).selectable(wantSync == on) { wantSync = on; forget = false; sure = false },
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    RadioButton(wantSync == on, { wantSync = on; forget = false; sure = false })
                    Text(title)
                }
            }
            val host = cfg?.optString("url")?.removePrefix("https://")
            if (registered && wantSync) {
                val direct = cfg?.optString("mode") == "direct"
                if (direct) {
                    Text("On, directly between your devices while they are unlocked. $host only introduces them and keeps no copy.")
                } else {
                    Text("On. Your devices keep each other up to date through $host, which only sees encrypted data.")
                }
                if (Vault.syncState.isNotEmpty()) {
                    Text(Vault.syncState, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                OutlinedButton(onClick = { scope.launch { Vault.runSync() } }) { Text("Sync now") }
                // [SRV-16]: another device may have changed it; the last known mode is shown.
                val toggle = {
                    if (!busy) {
                        val m = if (direct) "copy" else "direct"
                        busy = true
                        status = "Changing where your stores are kept…"
                        error = ""
                        scope.launch {
                            try {
                                Vault.setMode(m)
                                status = if (m == "direct") {
                                    "The server no longer keeps a copy. Your devices sync with each other while unlocked."
                                } else {
                                    "The server keeps an encrypted copy again."
                                }
                            } catch (e: Exception) {
                                status = ""
                                error = "Could not change where your stores are kept: ${friendly(e)}"
                            }
                            cfg = Vault.syncConfig()
                            backup = Vault.backupState()
                            busy = false
                        }
                    }
                }
                Row(
                    Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).toggleable(!direct, enabled = !busy) { toggle() },
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Checkbox(!direct, null)
                    Text("Keep an encrypted copy of the stores on the server")
                }
                // Review E5: another device (or the server) asked for a copy again; nothing is uploaded until the box is ticked.
                if (direct && cfg?.optString("offered") == "copy") {
                    Banner(
                        "Another device asked the server to keep an encrypted copy again. This phone keeps syncing directly and " +
                            "uploads nothing until you tick the box above.",
                        Tone.WARNING,
                    )
                    OutlinedButton(enabled = !busy, onClick = {
                        busy = true
                        status = "Telling the server to keep no copy…"
                        error = ""
                        scope.launch {
                            try {
                                Vault.setMode("direct")
                                status = "The server keeps no copy."
                            } catch (e: Exception) {
                                status = ""
                                error = "Could not tell the server: ${friendly(e)}"
                            }
                            cfg = Vault.syncConfig()
                            busy = false
                        }
                    }) { Text("Keep no copy on the server") }
                }
                Text(
                    "This applies to every device of this Rootpass." + if (direct) {
                        " Devices sync only while both are unlocked, and the server cannot restore your stores. If you lose " +
                            "every device, an export file is your only way back, so export regularly."
                    } else {
                        ""
                    },
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                // [CLI-14]: nothing changes on this phone until the new server holds the same stores.
                var moving by remember { mutableStateOf(false) }
                var moveTo by remember { mutableStateOf("") }
                var moveLast by remember { mutableStateOf(false) }
                if (!moving) {
                    TextButton(onClick = { moving = true }) { Text("Move to another server") }
                } else {
                    Text("Move to another server", fontWeight = FontWeight.Medium, modifier = Modifier.padding(top = 12.dp))
                    Text(
                        "This phone moves its sync to the new server and keeps the choice above. Each of your other devices " +
                            "moves by itself, the same way.",
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Field("New server", moveTo, { moveTo = it }, keyboard = KeyboardType.Uri)
                    if (!master) {
                        Field(
                            "rootcard password", password, { password = it }, secret = true, last = true,
                            hint = "Only if the new server does not know this phone yet, or to delete on the old server",
                        )
                    }
                    Row(
                        Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).toggleable(moveLast) { moveLast = it },
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Checkbox(moveLast, null)
                        Text("This is my last device: delete everything on the old server")
                    }
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Button(enabled = !busy && moveTo.isNotBlank(), onClick = {
                            val pw = password
                            password = ""
                            busy = true
                            status = "Moving to another server…"
                            error = ""
                            scope.launch {
                                try {
                                    status = Vault.moveServer(hostUrl(moveTo), pw, moveLast)
                                    moving = false
                                    moveTo = ""
                                    moveLast = false
                                } catch (e: Exception) {
                                    status = ""
                                    error = "Could not move: " + when (e.code()) {
                                        "same_server" -> "that is the server this phone already syncs with."
                                        "stale" -> "the servers do not hold the same stores yet. Sync now and try again."
                                        "unopened" -> "a store did not open on this phone, so it cannot be moved. Unlock again once it opens."
                                        else -> friendly(e)
                                    } + " Sync stays with $host."
                                }
                                cfg = Vault.syncConfig()
                                backup = Vault.backupState()
                                busy = false
                            }
                        }) { Text("Move") }
                        TextButton(onClick = { moving = false; moveLast = false }) { Text("Cancel") }
                    }
                }
            } else if (registered) {
                Text("Turn sync off on this phone", fontWeight = FontWeight.Medium, modifier = Modifier.padding(top = 12.dp))
                for ((f, title, more) in listOf(
                    Triple(false, "Keep it for my other devices", "This phone stops syncing. Nothing changes on $host, and you can turn sync on again here."),
                    Triple(true, "Delete everything on the server", "$host deletes the stores, the devices and the registration of this Rootpass. Your other devices stop syncing too and keep what they hold."),
                )) {
                    Row(
                        Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).selectable(forget == f) { forget = f; sure = false },
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        RadioButton(forget == f, { forget = f; sure = false })
                        Column {
                            Text(title)
                            Text(more, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
                if (forget) {
                    Text(
                        "Export your stores first if the server holds your only other copy.",
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    if (!master) {
                        Field("rootcard password", password, { password = it }, secret = true, last = true, hint = "Proves to the server that this Rootpass is yours")
                    }
                    Row(
                        Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).toggleable(sure) { sure = it },
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Checkbox(sure, null)
                        Text("Yes, delete everything this server holds")
                    }
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Button(enabled = !busy && (!forget || (sure && (master || password.isNotEmpty()))), onClick = {
                        val pw = password
                        val f = forget
                        password = ""
                        busy = true
                        status = "Turning sync off…"
                        error = ""
                        scope.launch {
                            try {
                                Vault.turnOffSync(f, pw)
                                status = if (f) {
                                    "Sync is off and the server has deleted everything it held for this Rootpass. Your stores are only on your devices now."
                                } else {
                                    "Sync is off on this phone. Nothing changed on the server."
                                }
                            } catch (e: Exception) {
                                status = ""
                                error = "Could not turn sync off: ${friendly(e)}"
                            }
                            cfg = Vault.syncConfig()
                            backup = Vault.backupState()
                            busy = false
                        }
                    }) { Text("Turn sync off") }
                    TextButton(onClick = { wantSync = true; forget = false; sure = false; password = "" }) { Text("Cancel") }
                }
            } else if (wantSync) {
                Field(
                    "Sync server", url, { url = it }, keyboard = KeyboardType.Uri, placeholder = "https://",
                    hint = "Your own server, or one you choose", last = !needPassword,
                )
                // A known device only signs in. The rootcard password is asked for when the server has to register it;
                // a password identity registers with this phone's own key ([SRV-21]).
                if (needPassword) {
                    Field("rootcard password", password, { password = it }, secret = true, last = true, hint = "Proves to the server that this phone is yours")
                }
                Button(enabled = !busy && url.isNotBlank() && (!needPassword || password.isNotEmpty()), onClick = {
                    val pw = password
                    password = ""
                    busy = true
                    status = "Turning sync on…"
                    error = ""
                    scope.launch {
                        try {
                            Vault.connect(hostUrl(url), pw)
                            status = ""
                        } catch (_: Vault.RegistrationNeedsPassword) {
                            needPassword = true
                            status = "This server does not know this phone yet. Enter your rootcard password to register it."
                        } catch (e: Exception) {
                            status = ""
                            error = "Could not connect: ${friendly(e)}"
                        }
                        cfg = Vault.syncConfig()
                        busy = false
                    }
                }) { Text("Turn on sync") }
            } else {
                val why = cfg?.optString("why").orEmpty()
                if (why.isNotEmpty()) Text(why)
                Text("Off. Your passwords are only on this phone. Turn sync on to use them on your other devices and to keep an encrypted copy on a server.")
            }
        }

        SectionCard("Devices") {
            if (!registered) {
                Text("To add another device, turn on sync above first.", style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(bottom = 6.dp))
            }
            for (d in Vault.devices) {
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(d.label + (if (d.self) " · this phone" else ""), fontWeight = FontWeight.Medium)
                        val last = Vault.seen[d.id]?.takeIf { !d.self }?.let { " · last seen ${ago(it)}" } ?: ""
                        Text("added ${java.text.DateFormat.getDateInstance().format(java.util.Date(d.added * 1000))}" + last + (if (d.weak) " · weaker (no user verification)" else ""), style = MaterialTheme.typography.bodySmall)
                    }
                    if (!d.self) {
                        TextButton(onClick = {
                            // Two taps instead of a modal dialog.
                            if (confirmRemove != d.id) {
                                confirmRemove = d.id
                            } else {
                                confirmRemove = null
                                scope.launch {
                                    try {
                                        Vault.revoke(d.id)
                                        status = "${d.label} was removed and the store has a new key."
                                    } catch (e: Exception) {
                                        error = "Could not remove the device: ${friendly(e)}"
                                    }
                                }
                            }
                        }) { Text(if (confirmRemove == d.id) "Tap again to remove" else "Remove", color = MaterialTheme.colorScheme.error) }
                    }
                }
            }
        }

        if (registered) {
            SectionCard("Add a device") {
                if (master) {
                    // [PW-1]: the new device asks for the account id, with the master password.
                    Text("The new device asks for this account id and your master password:")
                    Text(Vault.account() ?: "", fontFamily = FontFamily.Monospace, modifier = Modifier.padding(vertical = 6.dp))
                }
                val p = pending
                fun lookUp() {
                    scope.launch {
                        try {
                            pending = Vault.readEnrollment(code)
                        } catch (e: Exception) {
                            error = "Could not read the request: ${friendly(e)}"
                        }
                    }
                }
                if (p == null && scanning) {
                    // [ENR-2]: a scanned code is the typed code; the request is still shown for approval.
                    QrScanner(onCode = { scanning = false; code = it; lookUp() }, onCancel = { scanning = false })
                } else if (p == null) {
                    Field("Code shown on the new device", code, { code = it })
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(enabled = code.isNotBlank(), onClick = { lookUp() }) { Text("Look up") }
                        OutlinedButton(onClick = { error = ""; scanning = true }) { Text("Scan QR code") }
                    }
                } else {
                    Text("Add the device “${p.label}”? Approve only if this is the device you are setting up.")
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(onClick = {
                            pending = null
                            code = ""
                            scope.launch {
                                try {
                                    status = "${Vault.approveEnrollment(p)} was added."
                                } catch (e: Exception) {
                                    error = "Could not add the device: ${friendly(e)}"
                                }
                            }
                        }) { Text("Approve") }
                        OutlinedButton(onClick = { p.t.wipe(); pending = null }) { Text("Cancel") }
                    }
                }
            }
        }

        SectionCard("Stores") {
            // [CLI-15] 2, 3: the selected store's name, and a new store with every device and the kit.
            Text(
                if (Vault.stores.size == 1) "One store. Add another to keep items apart, for example for work; your devices and kit open it too."
                else "${Vault.stores.size} stores. The one chosen at the top of the list is shown, and new items go to it.",
            )
            Field("Name of ${Vault.storeName}", storeRename ?: Vault.storeName, { storeRename = it.take(Items.FOLDER_NAME_MAX) })
            OutlinedButton(enabled = !storeRename.isNullOrBlank() && storeRename?.trim() != Vault.storeName, onClick = {
                val n = storeRename ?: ""
                scope.launch {
                    try {
                        Vault.rename(n)
                        storeRename = null
                        status = "Store renamed."
                    } catch (e: Exception) {
                        error = "Could not rename the store: ${if (e is Items.Invalid) e.code() else friendly(e)}"
                    }
                }
            }) { Text("Rename store") }
            Field("New store", newStore, { newStore = it.take(Items.FOLDER_NAME_MAX) }, last = true)
            OutlinedButton(enabled = newStore.isNotBlank(), onClick = {
                val n = newStore
                scope.launch {
                    try {
                        Vault.addStore(n)
                        newStore = ""
                        storeRename = null
                        status = "Store ${n.trim()} added. New items go to the store chosen at the top."
                    } catch (_: Vault.AddedLocked) {
                        Vault.status = "Store ${n.trim()} was added and opens at the next unlock."
                    } catch (e: Exception) {
                        error = "Could not add the store: ${if (e is Items.Invalid) e.code() else friendly(e)}"
                    }
                }
            }) { Text("Add store") }
        }

        SectionCard("Folders") {
            if (Vault.folders.isEmpty()) Text("Group items in folders. Removing a folder keeps its items.")
            for ((fid, name) in Vault.folders) {
                if (renaming == fid) {
                    // [FLD-8]: a new name for the folder; its items follow by its id.
                    Field("New name for $name", renameTo, { renameTo = it.take(Items.FOLDER_NAME_MAX) }, last = true)
                    Row {
                        TextButton(enabled = renameTo.isNotBlank() && renameTo.trim() != name, onClick = {
                            val n = renameTo
                            renaming = null
                            scope.launch {
                                try {
                                    Vault.setFolder(fid, n)
                                } catch (e: Exception) {
                                    error = "Could not rename the folder: ${if (e is Items.Invalid) e.code() else friendly(e)}"
                                }
                            }
                        }) { Text("Save name") }
                        TextButton(onClick = { renaming = null }) { Text("Cancel") }
                    }
                } else Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Text(name, Modifier.weight(1f))
                    TextButton(onClick = { renaming = fid; renameTo = name; confirmFolder = null }) { Text("Rename") }
                    TextButton(onClick = {
                        // Two taps instead of a modal dialog. The items stay, without a folder.
                        if (confirmFolder != fid) {
                            confirmFolder = fid
                        } else {
                            confirmFolder = null
                            scope.launch {
                                try {
                                    Vault.removeFolder(fid)
                                } catch (e: Exception) {
                                    error = "Could not remove the folder: ${friendly(e)}"
                                }
                            }
                        }
                    }) { Text(if (confirmFolder == fid) "Tap again to remove" else "Remove", color = MaterialTheme.colorScheme.error) }
                }
            }
            Field("New folder", newFolder, { newFolder = it.take(Items.FOLDER_NAME_MAX) }, last = true)
            OutlinedButton(enabled = newFolder.isNotBlank(), onClick = {
                val n = newFolder
                newFolder = ""
                scope.launch {
                    try {
                        Vault.setFolder(null, n)
                    } catch (e: Exception) {
                        error = "Could not add the folder: ${if (e is Items.Invalid) e.code() else friendly(e)}"
                    }
                }
            }) { Text("Add folder") }
        }

        SectionCard("Backup") {
            Text(backup)
            OutlinedButton(onClick = { save.launch("rootpass-export-${java.time.LocalDate.now()}.json") }) { Text("Export file") }
        }

        // Rarely used settings, folded away ([CLI-4] screenshots, import, plaintext export, kit).
        TextButton(onClick = { advanced = !advanced }, modifier = Modifier.fillMaxWidth()) {
            Text(if (advanced) "Hide advanced settings" else "Advanced settings")
        }
        if (advanced || newKit != null || pwChange != null) {
            SectionCard("Import") {
                val plan = importPlan
                val own = exportPlan
                if (own != null) {
                    Text(own.text)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        val run = own.run
                        if (own.go != null && run != null) {
                            Button(enabled = !importing, onClick = {
                                importing = true
                                scope.launch {
                                    try {
                                        run()
                                        status = "Done."
                                    } catch (e: Exception) {
                                        error = "Could not use the export: ${friendly(e)}"
                                    } finally {
                                        exportPlan = null
                                        importing = false
                                    }
                                }
                            }) { Text(own.go) }
                        }
                        OutlinedButton(onClick = { exportPlan = null }) { Text(if (own.go != null) "Cancel" else "OK") }
                    }
                } else if (plan == null) {
                    Text("Bring in logins and more from Bitwarden, Proton Pass, 1Password, Apple Passwords, KeePassXC, KeePass, Chrome, Edge or Firefox (their unencrypted export), or restore items from a Rootpass export file. Passkeys are in none of these exports, 1Password's included.")
                    OutlinedButton(onClick = { pickImport.launch(arrayOf("*/*")) }) { Text("Choose export file") }
                } else {
                    val name = IMPORT_FORMATS[plan.format] ?: plan.format
                    val left = if (plan.skipped > 0) ", ${plan.skipped} left out (trash, aliases or empty entries)" else ""
                    Text("$name: ${plan.items.length()} items$left.")
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(enabled = plan.items.length() > 0 && !importing, onClick = {
                            importing = true
                            scope.launch {
                                try {
                                    val n = Vault.importItems(plan)
                                    status = "Imported $n items. Delete the export file now: it holds your passwords unencrypted."
                                } catch (e: Exception) {
                                    error = "Import failed: ${friendly(e)}"
                                } finally {
                                    importPlan = null
                                    importing = false
                                }
                            }
                        }) { Text("Import") }
                        OutlinedButton(onClick = { importPlan = null }) { Text("Cancel") }
                    }
                }
            }

            SectionCard("Move to another password manager") {
                Text("Writes every item unencrypted, in Bitwarden's format, which most managers read. Anyone who gets the file can read all your passwords.")
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    FilterChip(plainFormat == "bitwarden-json", { plainFormat = "bitwarden-json" }, label = { Text("JSON (all items)") })
                    FilterChip(plainFormat == "bitwarden-csv", { plainFormat = "bitwarden-csv" }, label = { Text("CSV (logins, notes)") })
                }
                Field(secret, plainPassword, { plainPassword = it }, secret = true, last = true)
                Row(verticalAlignment = Alignment.CenterVertically) {
                    androidx.compose.material3.Checkbox(plainUnderstood, { plainUnderstood = it })
                    Text("I understand the file is not encrypted")
                }
                PrimaryButton("Export unencrypted", enabled = plainUnderstood && plainPassword.isNotEmpty(), busy = plainBusy, onClick = {
                    val ext = if (plainFormat == "bitwarden-csv") "csv" else "json"
                    savePlain.launch("rootpass-unencrypted-${java.time.LocalDate.now()}.$ext")
                })
            }

            // SPEC §3.2: only a password identity has a master password to change.
            val changing = pwChange
            if (master && changing != null) {
                KitConfirm(changing, title = "Your new emergency kit", failed = "Could not change the master password", cancel = {
                    changing.wipe()
                    pwChange = null
                    status = "Nothing was changed."
                }) {
                    pwChange = null
                    status = "Changing the master password…"
                    error = ""
                    scope.launch {
                        try {
                            Vault.changePassword(activity, changing)
                            status = ""
                        } catch (e: Exception) {
                            status = ""
                            error = "The master password change could not finish now (${friendly(e)}). It continues at the next unlock."
                        }
                    }
                }
            } else if (master) {
                SectionCard("Change the master password") {
                    Text("Your other devices keep working and ask for the new password the next time you open them. You get a new emergency kit; the old kit stops working.")
                    Field("Current master password", pwCurrent, { pwCurrent = it }, secret = true)
                    Field("New master password", pwNext, { pwNext = it }, secret = true)
                    Field("New master password again", pwAgain, { pwAgain = it }, secret = true, last = true)
                    PrimaryButton(
                        "Change the master password",
                        enabled = pwCurrent.isNotEmpty() && pwNext.isNotEmpty() && pwAgain.isNotEmpty(),
                        busy = pwBusy,
                        onClick = {
                            val (c, n, a) = Triple(pwCurrent, pwNext, pwAgain)
                            pwCurrent = ""
                            pwNext = ""
                            pwAgain = ""
                            pwBusy = true
                            error = ""
                            scope.launch {
                                try {
                                    pwChange = Vault.preparePasswordChange(c, n, a)
                                } catch (e: Exception) {
                                    error = "Could not change the master password: ${friendly(e)}"
                                } finally {
                                    pwBusy = false
                                }
                            }
                        },
                    )
                }
            }

            val shown = newKit
            if (shown != null) {
                KitConfirm(shown, title = "Your new emergency kit", failed = "Could not replace the kit", cancel = {
                    shown.wipe()
                    newKit = null
                }) {
                    newKit = null
                    status = "Putting the new kit in place…"
                    error = ""
                    scope.launch {
                        try {
                            Vault.replaceKit(shown)
                            status = "The new kit is in place and every store has a new key. Destroy the old kit."
                        } catch (e: Exception) {
                            status = ""
                            error = "Could not replace the kit: ${friendly(e)}"
                        }
                    }
                }
            } else {
                SectionCard("Emergency kit") {
                    Text("Lost or exposed your kit? Make a new one. Every store gets a new key, so the old kit opens nothing saved from now on.")
                    Field(secret, kitPassword, { kitPassword = it }, secret = true, last = true)
                    PrimaryButton("Make a new kit", enabled = kitPassword.isNotEmpty(), busy = kitBusy, onClick = {
                        val pw = kitPassword
                        kitPassword = ""
                        kitBusy = true
                        error = ""
                        scope.launch {
                            try {
                                newKit = Vault.newKit(pw)
                            } catch (e: Exception) {
                                error = "Could not make a new kit: ${friendly(e)}"
                            } finally {
                                kitBusy = false
                            }
                        }
                    })
                    TextButton(onClick = {
                        // Two taps instead of a modal dialog.
                        if (!confirmKey) {
                            confirmKey = true
                            return@TextButton
                        }
                        confirmKey = false
                        scope.launch {
                            try {
                                Vault.newStoreKey()
                                status = "The key of ${Vault.storeName} was changed."
                            } catch (e: Exception) {
                                error = "Could not change the key: ${friendly(e)}"
                            }
                        }
                    }) { Text(if (confirmKey) "Tap again for a new store key" else "New store key") }
                }
            }

            SectionCard("Screenshots") {
                Text("Rootpass blocks screenshots and screen recording, and hides its screens in the recent apps list, so passwords do not end up in pictures. Allow them only for a moment, for example to show someone a screen, and turn this off again.")
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Allow screenshots", Modifier.weight(1f))
                    Switch(screenshots, { on ->
                        screenshots = on
                        Screenshots.set(activity, on)
                    })
                }
                if (screenshots) Text("Screenshots are on. Anything on screen, passwords included, can be captured by apps that record the screen.", color = MaterialTheme.colorScheme.error)
            }
        }

        Spacer(Modifier.height(24.dp))
        Text(NOT_REVIEWED, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        PrivacyLink(activity)
        LicensesLink(activity)
        Text("Rootpass ${BuildConfig.VERSION_NAME}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.fillMaxWidth(), textAlign = TextAlign.Center)
    }
}

/**
 * Other apps' overlays (review A5): an app with the overlay permission could cover the banner that names the
 * requesting app, or put a decoy over a confirming button. Every rootpass screen hides non-system overlays (API 31+,
 * `HIDE_OVERLAY_WINDOWS`) and ignores touches that pass through a window covering it.
 */
object Overlays {
    fun guard(activity: android.app.Activity) {
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.S) activity.window.setHideOverlayWindows(true)
        activity.window.decorView.filterTouchesWhenObscured = true
    }
}

/**
 * [CLI-4]: the app's screens set FLAG_SECURE unless the user allowed screenshots under Advanced settings (off by
 * default, AR-P25). The autofill screens, shown over other apps, always keep it.
 */
object Screenshots {
    fun allowed(): Boolean = Vault.db.get("meta", "screenshots") == "1"

    fun apply(activity: android.app.Activity) {
        if (allowed()) activity.window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        else activity.window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
    }

    fun set(activity: android.app.Activity, on: Boolean) {
        if (on) Vault.db.put("meta", "screenshots", "1") else Vault.db.del("meta", "screenshots")
        apply(activity)
    }
}
