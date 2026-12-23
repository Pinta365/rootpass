package guru.k56.rootpass

import android.view.WindowInsetsController
import androidx.activity.compose.LocalActivity
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

// The app's look: one brand colour (the launcher's navy), rounded cards, full-width primary buttons, and messages in
// tinted banners next to what they are about.

private val Navy = Color(0xFF1F3A5F)

private val Light = lightColorScheme(
    primary = Navy,
    onPrimary = Color.White,
    primaryContainer = Color(0xFFD5E3FF),
    onPrimaryContainer = Color(0xFF001B3C),
    secondaryContainer = Color(0xFFDCE2F9),
    surface = Color(0xFFFAF9FD),
    surfaceContainer = Color(0xFFEEEDF4),
    surfaceContainerHigh = Color(0xFFE8E7EF),
)

private val Dark = darkColorScheme(
    primary = Color(0xFFA9C7FF),
    onPrimary = Color(0xFF003061),
    primaryContainer = Color(0xFF284777),
    onPrimaryContainer = Color(0xFFD5E3FF),
    secondaryContainer = Color(0xFF3E4759),
    surface = Color(0xFF111318),
    surfaceContainer = Color(0xFF1D2024),
    surfaceContainerHigh = Color(0xFF282A2F),
)

@Composable
fun Theme(content: @Composable () -> Unit) {
    val dark = isSystemInDarkTheme()
    // The app draws behind the system bars: dark clock and icons on the light surface, light ones on the dark.
    val window = LocalActivity.current?.window
    SideEffect {
        val bars = WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS or WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS
        window?.insetsController?.setSystemBarsAppearance(if (dark) 0 else bars, bars)
    }
    MaterialTheme(colorScheme = if (dark) Dark else Light) {
        Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.surface) { content() }
    }
}

/** The key from the launcher icon on a navy disc. */
@Composable
fun BrandMark(size: Dp = 72.dp) {
    Box(
        Modifier.size(size).clip(CircleShape).background(Navy),
        contentAlignment = Alignment.Center,
    ) {
        Image(
            painterResource(R.drawable.ic_launcher_foreground),
            contentDescription = null,
            colorFilter = ColorFilter.tint(Color.White),
            modifier = Modifier.size(size * 1.5f),
        )
    }
}

enum class Tone { INFO, ERROR, WARNING }

/**
 * A message in a tinted box. Errors and warnings stand out; nothing is shown for an empty text. With `dismiss`, a tap on
 * the box calls it.
 */
@Composable
fun Banner(text: String, tone: Tone = Tone.INFO, modifier: Modifier = Modifier, dismiss: (() -> Unit)? = null) {
    if (text.isEmpty()) return
    val c = MaterialTheme.colorScheme
    val (bg, fg) = when (tone) {
        Tone.INFO -> c.secondaryContainer to c.onSecondaryContainer
        Tone.ERROR -> c.errorContainer to c.onErrorContainer
        Tone.WARNING -> c.tertiaryContainer to c.onTertiaryContainer
    }
    val shape = RoundedCornerShape(12.dp)
    val tap = if (dismiss != null) Modifier.clip(shape).clickable(onClickLabel = "Dismiss") { dismiss() } else Modifier
    Surface(color = bg, contentColor = fg, shape = shape, modifier = modifier.fillMaxWidth().padding(vertical = 6.dp).then(tap)) {
        Text(text, Modifier.padding(horizontal = 14.dp, vertical = 10.dp), style = MaterialTheme.typography.bodyMedium)
    }
}

/** An information line; errors go in `Banner(…, Tone.ERROR)`. */
@Composable
fun StatusText(text: String) = Banner(text, Tone.INFO)

/** A full-width primary button that shows a spinner while `busy`. */
@Composable
fun PrimaryButton(text: String, onClick: () -> Unit, enabled: Boolean = true, busy: Boolean = false) {
    Button(
        onClick = onClick,
        enabled = enabled && !busy,
        shape = RoundedCornerShape(14.dp),
        modifier = Modifier.fillMaxWidth().padding(top = 8.dp).height(52.dp),
    ) {
        if (busy) {
            CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp, color = MaterialTheme.colorScheme.onPrimary)
            Spacer(Modifier.width(12.dp))
        }
        Text(text, style = MaterialTheme.typography.titleMedium)
    }
}

/** A titled group of controls on a card. */
@Composable
fun SectionCard(title: String, modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    Card(
        modifier = modifier.fillMaxWidth().padding(vertical = 6.dp),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            if (title.isNotEmpty()) Text(title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
            content()
        }
    }
}

/** A screen title with optional actions on the right. */
@Composable
fun Header(title: String, actions: @Composable () -> Unit = {}) {
    Row(Modifier.fillMaxWidth().padding(bottom = 8.dp), verticalAlignment = Alignment.CenterVertically) {
        Text(title, style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
        actions()
    }
}

/**
 * A text field. A secret field has its own Show/Hide toggle when `onReveal` is given; `error` marks the field and
 * says why below it.
 */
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
    error: String = "",
    hint: String = "",
    onReveal: (() -> Unit)? = null,
    last: Boolean = false,
    trailing: (@Composable () -> Unit)? = null,
) {
    OutlinedTextField(
        value = value,
        onValueChange = onChange,
        label = { Text(label) },
        placeholder = { if (placeholder.isNotEmpty()) Text(placeholder) },
        singleLine = singleLine,
        isError = error.isNotEmpty(),
        supportingText = when {
            error.isNotEmpty() -> ({ Text(error) })
            hint.isNotEmpty() -> ({ Text(hint) })
            else -> null
        },
        trailingIcon = if (secret && onReveal != null) ({ TextButton(onClick = onReveal) { Text(if (reveal) "Hide" else "Show") } }) else trailing,
        visualTransformation = if (secret && !reveal) PasswordVisualTransformation() else VisualTransformation.None,
        keyboardOptions = KeyboardOptions(
            keyboardType = if (secret) KeyboardType.Password else keyboard,
            autoCorrectEnabled = false,
            imeAction = if (!singleLine) ImeAction.Default else if (last) ImeAction.Done else ImeAction.Next,
        ),
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier.fillMaxWidth().padding(vertical = 2.dp),
    )
}

/** A human message for an error code from the core, rootcard or rootpassd; unknown codes are shown as they are. */
fun friendly(e: Throwable): String = when (val c = e.code()) {
    "unknown_account" -> "No rootcard account with that handle on this host. Check the handle, including the part after #, and the host."
    "unlock_failed", "wrong_account_key" -> "Wrong rootcard password."
    "bad_url" -> "The host must be an https:// address, like https://rootcard.org."
    "fetch_failed" -> "No connection to the server. Check the address and the network."
    "rate_limited" -> "Too many attempts. Wait a minute and try again."
    "bad_handle" -> "That is not a handle. It looks like Name#ABCD."
    "account_retired" -> "That rootcard account is retired."
    "no_instance", "not_home", "wrong_host" -> "That host is not the home of this rootcard account."
    "weak_password" -> "The rootcard password is too weak for this home."
    "unauthorized" -> "The server did not accept the sign-in. Try again."
    "seed_changed" -> "Your rootcard identity holds a different Rootpass key than this phone was set up with."
    "wrong_password" -> "That is not the master password."
    "strict_new" -> "That password does not open this phone. If you changed the master password on another device, " +
        "unlock once with the previous one; this phone then moves to the new one."
    // [SRV-20]: the operator can turn off either kind.
    "not_allowed" -> "This sync server does not accept this kind of identity: its operator has turned off either " +
        "master passwords or rootcard."
    "quota" -> "The sync server is full, or keeps no more for this identity."
    "not_empty" -> "The server holds a store this phone does not have. Sync your other devices first."
    "stale" -> "Rootpass is busy with other changes. Try again in a moment."
    else -> c
}

/** The address of a host typed without a scheme ("rootcard.org") means https; trailing slashes are dropped. */
fun hostUrl(s: String): String {
    val t = s.trim().trimEnd('/')
    return if (t.isEmpty() || t.contains("://")) t else "https://$t"
}

/** A filter funnel, drawn here so the app needs no icon library. */
val FilterIcon: androidx.compose.ui.graphics.vector.ImageVector by lazy {
    androidx.compose.ui.graphics.vector.ImageVector.Builder("filter", 24.dp, 24.dp, 24f, 24f).apply {
        addPath(
            androidx.compose.ui.graphics.vector.PathParser().parsePathString("M3,5h18l-7,8.5v5.5l-4,2v-7.5z").toNodes(),
            fill = androidx.compose.ui.graphics.SolidColor(androidx.compose.ui.graphics.Color.Black),
        )
    }.build()
}

/** A gear, for the menu with Settings and Lock (Material "settings"). */
val GearIcon: androidx.compose.ui.graphics.vector.ImageVector by lazy {
    androidx.compose.ui.graphics.vector.ImageVector.Builder("settings", 24.dp, 24.dp, 24f, 24f).apply {
        addPath(
            androidx.compose.ui.graphics.vector.PathParser().parsePathString(
                "M19.14 12.94c.04-.3.06-.61.06-.94 0-.32-.02-.64-.07-.94l2.03-1.58a.49.49 0 0 0 .12-.61l-1.92-3.32a.488.488 0 " +
                    "0 0-.59-.22l-2.39.96c-.5-.38-1.03-.7-1.62-.94l-.36-2.54a.484.484 0 0 0-.48-.41h-3.84c-.24 0-.43.17-.47.41l-.36 " +
                    "2.54c-.59.24-1.13.57-1.62.94l-2.39-.96c-.22-.08-.47 0-.59.22L2.74 8.87c-.12.21-.08.47.12.61l2.03 1.58c-.05.3-.09." +
                    "63-.09.94s.02.64.07.94l-2.03 1.58a.49.49 0 0 0-.12.61l1.92 3.32c.12.22.37.29.59.22l2.39-.96c.5.38 1.03.7 1.62.94l." +
                    "36 2.54c.05.24.24.41.48.41h3.84c.24 0 .44-.17.47-.41l.36-2.54c.59-.24 1.13-.56 1.62-.94l2.39.96c.22.08.47 0 .59-." +
                    "22l1.92-3.32c.12-.22.07-.47-.12-.61l-2.01-1.58zM12 15.6A3.6 3.6 0 1 1 12 8.4a3.6 3.6 0 0 1 0 7.2z",
            ).toNodes(),
            fill = androidx.compose.ui.graphics.SolidColor(androidx.compose.ui.graphics.Color.Black),
        )
    }.build()
}
