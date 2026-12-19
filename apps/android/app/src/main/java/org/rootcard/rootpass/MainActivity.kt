package org.rootcard.rootpass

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
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.rootcard.rootpass.core.totpGenerate

/**
 * rootpass's own screens: setup, unlock, the item list and editor, and settings (sync, devices, export). Every screen
 * sets FLAG_SECURE ([CLI-4]); values are shown as text only ([ITM-5]).
 */
class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        Vault.init(this)
        setContent { Theme { Root(this) } }
    }

    override fun onUserInteraction() {
        super.onUserInteraction()
        Vault.touch()
    }
}

@Composable
fun Theme(content: @Composable () -> Unit) {
    MaterialTheme(colorScheme = if (isSystemInDarkTheme()) darkColorScheme() else lightColorScheme()) {
        Surface(Modifier.fillMaxSize()) { content() }
    }
}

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

@Composable
fun StatusText(text: String) {
    if (text.isNotEmpty()) Text(text, Modifier.padding(vertical = 8.dp), style = MaterialTheme.typography.bodyMedium)
}

@Composable
fun Field(
    label: String,
    value: String,
    onChange: (String) -> Unit,
    secret: Boolean = false,
    reveal: Boolean = false,
    singleLine: Boolean = true,
    keyboard: KeyboardType = KeyboardType.Text,
    placeholder: String = "",
) {
    OutlinedTextField(
        value = value,
        onValueChange = onChange,
        label = { Text(label) },
        placeholder = { if (placeholder.isNotEmpty()) Text(placeholder) },
        singleLine = singleLine,
        visualTransformation = if (secret && !reveal) PasswordVisualTransformation() else VisualTransformation.None,
        keyboardOptions = KeyboardOptions(keyboardType = if (secret) KeyboardType.Password else keyboard, autoCorrectEnabled = false),
        modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
    )
}

// -- Setup --------------------------------------------------------------------------------------------------------

@Composable
private fun SetupScreen(activity: MainActivity, done: () -> Unit) {
    val scope = rememberCoroutineScope()
    var base by remember { mutableStateOf("") }
    var handle by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var label by remember { mutableStateOf(android.os.Build.MODEL ?: "Phone") }
    var mode by remember { mutableStateOf(SetupMode.NEW) }
    var strict by remember { mutableStateOf(false) }
    var server by remember { mutableStateOf(Vault.DEFAULT_SERVER) }
    var kit by remember { mutableStateOf("") }
    var file by remember { mutableStateOf<ByteArray?>(null) }
    var status by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var code by remember { mutableStateOf<String?>(null) }
    var kitStep by remember { mutableStateOf<KitStep?>(null) }
    var finished by remember { mutableStateOf<String?>(null) }
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) file = activity.contentResolver.openInputStream(uri)?.use { it.readBytes() }
    }

    Column(Modifier.padding(16.dp).verticalScroll(rememberScrollState())) {
        Text("Set up rootpass", style = MaterialTheme.typography.headlineSmall)
        Text("Test build. Do not store real passwords until the external review is done.", color = MaterialTheme.colorScheme.error)
        val k = kitStep
        when {
            finished != null -> {
                StatusText(finished!!)
                Button(onClick = done) { Text("Open rootpass") }
            }
            code != null -> {
                Text("Type this code on a device that already has rootpass, under Settings → Add a device:")
                Text(code!!, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.titleLarge, modifier = Modifier.padding(vertical = 12.dp))
                StatusText(status)
            }
            k != null -> KitConfirm(k) {
                Setup(Vault.db).finish(k)
                kitStep = null
                finished = "rootpass is set up."
            }
            else -> {
                Field("rootcard host", base, { base = it }, keyboard = KeyboardType.Uri, placeholder = "https://id.example.com")
                Field("Handle", handle, { handle = it }, placeholder = "Astra#3F9C")
                Field("rootcard password", password, { password = it }, secret = true)
                Field("Name of this device", label, { label = it })
                for ((m, text) in listOf(
                    SetupMode.NEW to "Start a new rootpass",
                    SetupMode.JOIN to "Add this phone to my rootpass on another device",
                    SetupMode.RECOVER to "Recover with my emergency kit (every device is lost)",
                )) {
                    Row(Modifier.fillMaxWidth().selectable(mode == m) { mode = m }, verticalAlignment = Alignment.CenterVertically) {
                        RadioButton(mode == m, { mode = m })
                        Text(text)
                    }
                }
                if (mode != SetupMode.NEW) Field("Sync server", server, { server = it }, keyboard = KeyboardType.Uri)
                if (mode == SetupMode.RECOVER) {
                    Field("Emergency kit", kit, { kit = it }, placeholder = "RP1-…")
                    OutlinedButton(onClick = { pick.launch(arrayOf("application/json", "*/*")) }) {
                        Text(if (file == null) "Use an export file instead of the server" else "Export file chosen (${file!!.size} bytes)")
                    }
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(strict, { strict = it })
                    Text("Strict mode: ask for the rootcard password at every unlock")
                }
                Button(
                    enabled = !busy && base.isNotBlank() && handle.isNotBlank() && password.isNotEmpty() && label.isNotBlank() &&
                        (mode != SetupMode.RECOVER || kit.isNotBlank()) && (mode != SetupMode.JOIN || server.isNotBlank()),
                    onClick = {
                        busy = true
                        val form = SetupForm(base, handle, password, label, mode, strict, server, kit, file)
                        password = ""
                        scope.launch {
                            try {
                                when (val r = Setup(Vault.db).run(activity, form, { status = it }, { code = it })) {
                                    is KitStep -> kitStep = r
                                    is String -> finished = r
                                }
                                status = ""
                            } catch (e: Exception) {
                                status = "Setup failed: ${e.code()}"
                            } finally {
                                kit = ""
                                busy = false
                            }
                        }
                    },
                ) { Text("Continue") }
                StatusText(status)
            }
        }
    }
}

@Composable
private fun KitConfirm(k: KitStep, confirmed: () -> Unit) {
    var a by remember { mutableStateOf("") }
    var b by remember { mutableStateOf("") }
    var status by remember { mutableStateOf("") }
    Text("Your emergency kit", style = MaterialTheme.typography.titleMedium, modifier = Modifier.padding(top = 12.dp))
    Text("Write it down on paper and keep it safe. With your rootcard it opens rootpass if every device is lost. It is shown once.")
    Text(k.kit, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.titleMedium, modifier = Modifier.padding(vertical = 12.dp))
    Field("Type group ${k.first}", a, { a = it })
    Field("Type group ${k.second}", b, { b = it })
    Button(onClick = {
        if (k.matches(a, b)) {
            try {
                confirmed()
            } catch (e: Exception) {
                status = "Could not create the store: ${e.code()}"
            }
        } else {
            status = "Those groups do not match. Check what you wrote down."
        }
    }) { Text("I wrote it down") }
    StatusText(status)
}

// -- Unlock -------------------------------------------------------------------------------------------------------

@Composable
fun UnlockScreen(activity: android.app.Activity, onUnlocked: () -> Unit = {}) {
    val scope = rememberCoroutineScope()
    val strict = remember { Vault.meta()?.optBoolean("strict") == true }
    var password by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var lost by remember { mutableStateOf(false) }
    var confirmReset by remember { mutableStateOf(false) }
    Column(Modifier.padding(16.dp)) {
        Text("rootpass is locked", style = MaterialTheme.typography.headlineSmall)
        if (strict) Field("rootcard password", password, { password = it }, secret = true)
        Button(enabled = !busy && (!strict || password.isNotEmpty()), onClick = {
            busy = true
            Vault.status = "Unlocking…"
            scope.launch {
                try {
                    Vault.unlock(activity, password.ifEmpty { null })
                    Vault.status = ""
                    onUnlocked()
                } catch (e: DeviceHalfLost) {
                    lost = true
                    Vault.status = "This phone's key was invalidated (new fingerprints or face, or the screen lock was removed). " +
                        "Set up rootpass again: join from another device or recover with the kit."
                } catch (e: Exception) {
                    Vault.lock()
                    Vault.status = "Unlock failed: ${e.code()}"
                } finally {
                    password = ""
                    busy = false
                }
            }
        }) { Text("Unlock") }
        StatusText(Vault.status)
        if (lost) {
            OutlinedButton(onClick = { if (confirmReset) Vault.reset() else confirmReset = true }) {
                Text(if (confirmReset) "Tap again to erase rootpass on this phone" else "Set up this phone again")
            }
        }
    }
}

// -- Open store ---------------------------------------------------------------------------------------------------

private sealed interface Page {
    data object List : Page
    data class Edit(val id: String?, val type: String) : Page
    data object Settings : Page
}

@Composable
private fun OpenScreen(activity: MainActivity) {
    var page by remember { mutableStateOf<Page>(Page.List) }
    BackHandler(enabled = page != Page.List) { page = Page.List }
    when (val p = page) {
        Page.List -> ItemList(onOpen = { page = Page.Edit(it, Vault.items[it]?.optString("type") ?: "login") }, onNew = { page = Page.Edit(null, it) }, onSettings = { page = Page.Settings })
        is Page.Edit -> Editor(p.id, p.type) { page = Page.List }
        Page.Settings -> SettingsScreen(activity) { page = Page.List }
    }
}

@Composable
private fun ItemList(onOpen: (String) -> Unit, onNew: (String) -> Unit, onSettings: () -> Unit) {
    val context = LocalContext.current
    var q by remember { mutableStateOf("") }
    var newType by remember { mutableStateOf(false) }
    val shown = Vault.items.entries
        .filter { Items.TYPES.containsKey(it.value.optString("type")) && Items.matches(it.value, q) }
        .sortedWith { a, b -> Items.order.compare(a.value, b.value) }
    Column(Modifier.padding(16.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(Vault.storeName.ifEmpty { "rootpass" }, style = MaterialTheme.typography.headlineSmall, modifier = Modifier.weight(1f))
            TextButton(onClick = onSettings) { Text("Settings") }
            TextButton(onClick = { Vault.lock() }) { Text("Lock") }
        }
        Field("Search", q, { q = it })
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            if (!newType) {
                Button(onClick = { newType = true }) { Text("New item") }
            } else {
                for ((type, def) in Items.TYPES) AssistChip(onClick = { newType = false; onNew(type) }, label = { Text(def.label) })
            }
        }
        StatusText(Vault.status)
        LazyColumn(Modifier.fillMaxWidth()) {
            if (shown.isEmpty()) item { Text(if (Vault.items.isEmpty()) "No items yet." else "Nothing matches.", Modifier.padding(8.dp)) }
            items(shown, key = { it.key }) { (id, item) ->
                val f = Items.fields(item)
                Row(Modifier.fillMaxWidth().clickable { onOpen(id) }.padding(vertical = 10.dp), verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        if (Items.isConflict(item)) {
                            // [FLD-6]: a conflict copy carries a visible mark until it is deleted or edited.
                            Text("Conflict copy", color = MaterialTheme.colorScheme.error, fontWeight = FontWeight.Bold, style = MaterialTheme.typography.labelMedium)
                        }
                        Text(Items.title(item), style = MaterialTheme.typography.bodyLarge)
                        val sub = Items.TYPES[item.optString("type")]?.label + (f.optString("username").takeIf { it.isNotEmpty() }?.let { " · $it" } ?: "")
                        Text(sub, style = MaterialTheme.typography.bodySmall)
                    }
                    if (item.optString("type") == "login" && f.optString("totp").isNotEmpty()) {
                        TextButton(onClick = {
                            val c = Totp.of(item)
                            if (c != null) {
                                Clip.copy(context, c)
                                Vault.status = "Code copied. The clipboard is cleared in 30 seconds."
                            }
                        }) { Text("Code") }
                    }
                    if (item.optString("type") == "login" && f.optString("password").isNotEmpty()) {
                        TextButton(onClick = {
                            Clip.copy(context, f.optString("password"))
                            Vault.status = "Copied. The clipboard is cleared in 30 seconds."
                        }) { Text("Copy password") }
                    }
                }
                HorizontalDivider()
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
        for (f in def.fields) m[f.name] = if (f.url) Items.firstUrl(fields) else fields.optString(f.name)
        androidx.compose.runtime.mutableStateMapOf<String, String>().apply { putAll(m) }
    }
    val revealed = remember(id) { androidx.compose.runtime.mutableStateMapOf<String, Boolean>() }
    var status by remember { mutableStateOf("") }
    var confirmDelete by remember { mutableStateOf(false) }

    Column(Modifier.padding(16.dp).verticalScroll(rememberScrollState())) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(if (item != null) "Edit ${def.label.lowercase()}" else "New ${def.label.lowercase()}", style = MaterialTheme.typography.headlineSmall, modifier = Modifier.weight(1f))
            TextButton(onClick = close) { Text("Cancel") }
        }
        if (item != null && Items.isConflict(item)) {
            Text("Conflict copy: another device changed this item at the same time. This is the version that was replaced. Saving it removes the mark.", color = MaterialTheme.colorScheme.error)
        }
        Field("Title", values["title"] ?: "", { values["title"] = it.take(Items.TITLE_MAX) })
        for (f in def.fields) {
            Field(f.label, values[f.name] ?: "", { values[f.name] = it }, secret = f.secret, reveal = revealed[f.name] == true, singleLine = !f.multiline,
                keyboard = if (f.url) KeyboardType.Uri else KeyboardType.Text)
            Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                if (f.secret) TextButton(onClick = { revealed[f.name] = revealed[f.name] != true }) { Text(if (revealed[f.name] == true) "Hide" else "Show") }
                if (f.generate) TextButton(onClick = { values[f.name] = Generator.password() }) { Text("Generate") }
                if (f.totp) {
                    // [TOT-3]: a new secret, for a service that lets the user choose one.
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
        Field("Note", values["note"] ?: "", { values["note"] = it }, secret = noteSecret, reveal = revealed["note"] == true || !noteSecret, singleLine = false)
        if (noteSecret) TextButton(onClick = { revealed["note"] = revealed["note"] != true }) { Text(if (revealed["note"] == true) "Hide" else "Show") }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = {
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
                        val built = Items.build(type, v, now(), item)
                        Vault.put(id, built)
                        Vault.status = "Saved."
                        close()
                    } catch (e: Exception) {
                        status = e.code()
                    }
                }
            }) { Text("Save") }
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
                                status = "Delete failed: ${e.code()}"
                            }
                        }
                    }
                }) { Text(if (confirmDelete) "Tap again to delete" else "Delete", color = MaterialTheme.colorScheme.error) }
            }
        }
        StatusText(status)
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
        Text("Not a valid one-time code setup.", color = MaterialTheme.colorScheme.error)
    } else {
        TextButton(onClick = { Clip.copy(context, c.code) }) {
            Text("${c.code.chunked(3).joinToString(" ")}  (${c.remaining} s) · Copy", fontFamily = FontFamily.Monospace)
        }
    }
}

// -- Settings -----------------------------------------------------------------------------------------------------

@Composable
private fun SettingsScreen(activity: MainActivity, close: () -> Unit) {
    val scope = rememberCoroutineScope()
    var status by remember { mutableStateOf("") }
    var cfg by remember { mutableStateOf(Vault.syncConfig()) }
    var url by remember { mutableStateOf(cfg?.optString("url")?.ifEmpty { null } ?: Vault.DEFAULT_SERVER) }
    var password by remember { mutableStateOf("") }
    var code by remember { mutableStateOf("") }
    var pending by remember { mutableStateOf<Vault.Pending?>(null) }
    var confirmRemove by remember { mutableStateOf<String?>(null) }
    var backup by remember { mutableStateOf(Vault.backupState()) }
    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/json")) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            try {
                val bytes = Vault.export()
                withContext(Dispatchers.IO) { activity.contentResolver.openOutputStream(uri)?.use { it.write(bytes) } }
                backup = Vault.backupState()
                status = "Export file saved. Keep it with your other backups; it is encrypted."
            } catch (e: Exception) {
                status = "Export failed: ${e.code()}"
            }
        }
    }
    LaunchedEffect(Unit) { Vault.runSync(); cfg = Vault.syncConfig() }
    val registered = cfg?.optBoolean("registered") == true

    Column(Modifier.padding(16.dp).verticalScroll(rememberScrollState())) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("Settings", style = MaterialTheme.typography.headlineSmall, modifier = Modifier.weight(1f))
            TextButton(onClick = close) { Text("Done") }
        }
        StatusText(status)

        Section("Sync")
        Text(if (registered) "With ${cfg?.optString("url")}. ${Vault.syncState}" else "Off. ${Vault.syncState}")
        if (registered) {
            OutlinedButton(onClick = { scope.launch { Vault.runSync() } }) { Text("Sync now") }
        } else {
            Field("Server", url, { url = it }, keyboard = KeyboardType.Uri)
            Field("rootcard password (to register this phone)", password, { password = it }, secret = true)
            Button(enabled = password.isNotEmpty(), onClick = {
                val pw = password
                password = ""
                status = "Registering…"
                scope.launch {
                    try {
                        Vault.connect(url.trim(), pw)
                        cfg = Vault.syncConfig()
                        status = ""
                    } catch (e: Exception) {
                        status = "Could not connect: ${e.code()}"
                    }
                }
            }) { Text("Connect") }
        }

        Section("Devices")
        for (d in Vault.devices) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(d.label + (if (d.self) " · this phone" else ""), fontWeight = FontWeight.Medium)
                    Text("added ${java.text.DateFormat.getDateInstance().format(java.util.Date(d.added * 1000))}" + (if (d.weak) " · weaker (no user verification)" else ""), style = MaterialTheme.typography.bodySmall)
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
                                    status = "Could not remove the device: ${e.code()}"
                                }
                            }
                        }
                    }) { Text(if (confirmRemove == d.id) "Tap again to remove" else "Remove", color = MaterialTheme.colorScheme.error) }
                }
            }
        }

        if (registered) {
            Section("Add a device")
            val p = pending
            if (p == null) {
                Field("Code shown on the new device", code, { code = it })
                OutlinedButton(enabled = code.isNotBlank(), onClick = {
                    scope.launch {
                        try {
                            pending = Vault.readEnrollment(code)
                        } catch (e: Exception) {
                            status = "Could not read the request: ${e.code()}"
                        }
                    }
                }) { Text("Look up") }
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
                                status = "Could not add the device: ${e.code()}"
                            }
                        }
                    }) { Text("Approve") }
                    OutlinedButton(onClick = { p.t.wipe(); pending = null }) { Text("Cancel") }
                }
            }
        }

        Section("Backup")
        Text(backup)
        OutlinedButton(onClick = { save.launch("rootpass-export-${java.time.LocalDate.now()}.json") }) { Text("Export file") }

        Section("Autofill")
        val afm = activity.getSystemService(AutofillManager::class.java)
        Text(if (afm?.hasEnabledAutofillServices() == true) "rootpass is the autofill service." else "Choose rootpass as the autofill service to fill logins in apps and browsers.")
        if (afm?.hasEnabledAutofillServices() != true) {
            OutlinedButton(onClick = {
                activity.startActivity(Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE, Uri.fromParts("package", activity.packageName, null)))
            }) { Text("Turn on autofill") }
        }
        Spacer(Modifier.height(24.dp))
        Text("rootpass ${BuildConfig.VERSION_NAME} · test build", style = MaterialTheme.typography.bodySmall, color = Color.Gray)
    }
}

@Composable
private fun Section(title: String) {
    Text(title, style = MaterialTheme.typography.titleMedium, modifier = Modifier.padding(top = 20.dp, bottom = 4.dp))
    HorizontalDivider()
}
