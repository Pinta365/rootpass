package guru.k56.rootpass

import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.SemanticsNodeInteraction
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.onLast
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextReplacement
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
import org.junit.Assume.assumeTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The app end to end on the emulator, against a rootcard dev host and rootpassd on the CI machine (adb reverse makes
 * them 127.0.0.1 on the device; the e2e build type allows http there only): setup with the kit confirmed ([KIT-2]),
 * the Keystore prompt ([DEV-4]), unlock ([UNL-1]), a new login, and sync turned on ([SRV-3]). Needs the instrumentation
 * arguments `rootcardHost`, `rootcardHandle`, `rootcardPassword` and `rootpassServer`; skipped otherwise.
 */
@RunWith(AndroidJUnit4::class)
class EndToEndTest {
    @get:Rule(order = 0)
    val unlocked = UnlockedScreen()

    @get:Rule(order = 1)
    val rule = createAndroidComposeRule<MainActivity>()

    private val args = InstrumentationRegistry.getArguments()
    private val device = UiDevice.getInstance(InstrumentationRegistry.getInstrumentation())

    /** Leave a fresh install for the other tests. */
    @org.junit.After
    fun forget() {
        InstrumentationRegistry.getInstrumentation().runOnMainSync { Vault.lock() }
        Vault.db.clear()
        DeviceHalf.delete()
    }

    private fun field(label: String): SemanticsNodeInteraction = rule.onNode(hasSetTextAction() and hasText(label))

    private fun button(text: String) = rule.onNode(hasText(text) and SemanticsMatcher.keyIsDefined(androidx.compose.ui.semantics.SemanticsActions.OnClick))

    private fun waitFor(text: String, ms: Long = 30_000, substring: Boolean = false) {
        try {
            rule.waitUntil(ms) { rule.onAllNodesWithText(text, substring = substring).fetchSemanticsNodes().isNotEmpty() }
        } catch (e: Throwable) {
            // Say what the screen showed instead (an error banner, most often).
            val shown = runCatching {
                rule.onAllNodes(SemanticsMatcher("any") { true }).fetchSemanticsNodes()
                    .flatMap { it.config.getOrNull(SemanticsProperties.Text)?.map { t -> t.text } ?: emptyList() }
                    .filter { it.isNotBlank() }.distinct().joinToString(" | ")
            }.getOrDefault("?")
            throw AssertionError("\"$text\" did not appear; the screen shows: $shown", e)
        }
    }

    /** The system prompt for the Keystore key, answered with the screen-lock PIN. */
    private fun pin() {
        val f = device.wait(Until.findObject(By.clazz("android.widget.EditText").pkg("com.android.systemui")), 30_000) ?: error("no screen-lock prompt")
        f.text = DeviceHalfTest.PIN
        device.pressEnter()
    }

    private fun texts(n: SemanticsNodeInteraction): List<String> =
        n.fetchSemanticsNode().config.getOrNull(SemanticsProperties.Text)?.map { it.text } ?: emptyList()

    @Test
    fun setUpUnlockSaveAndSync() {
        val host = args.getString("rootcardHost")
        // The handle's '#' travels URL-encoded through the instrumentation arguments.
        val handle = args.getString("rootcardHandle")?.let { java.net.URLDecoder.decode(it, "UTF-8") }
        val password = args.getString("rootcardPassword")
        val server = args.getString("rootpassServer")
        assumeTrue(host != null && handle != null && password != null && server != null)

        // Setup: a new Rootpass with the kit shown and two groups retyped ([KIT-2]).
        waitFor("Start a new Rootpass")
        field("Handle").performTextReplacement(handle!!)
        field("rootcard password").performTextReplacement(password!!)
        field("rootcard host").performTextReplacement(host!!)
        button("Create Rootpass").performScrollTo().performClick()
        pin()
        waitFor("RP1-", 60_000, substring = true)
        val kit = texts(rule.onAllNodesWithText("RP1-", substring = true).onFirst()).first { it.startsWith("RP1-") }
        val groups = kit.split("-").drop(1)
        for (n in rule.onAllNodes(hasSetTextAction() and hasText("Group ", substring = true)).fetchSemanticsNodes()) {
            val label = n.config.getOrNull(SemanticsProperties.Text)?.map { it.text }?.firstOrNull { it.startsWith("Group ") } ?: continue
            val i = label.removePrefix("Group ").trim().toInt()
            field(label).performTextReplacement(groups[i - 1])
        }
        button("I wrote it down").performScrollTo().performClick()
        waitFor("Rootpass is set up.", 60_000)
        button("Open Rootpass").performClick()

        // Unlock with the Keystore prompt ([UNL-1]).
        pin()
        waitFor("No items yet", 60_000, substring = true)

        // A new login.
        button("New").performClick()
        rule.onAllNodesWithText("Login").onLast().performClick() // the menu, after the filter chip
        field("Title").performTextReplacement("Example")
        field("Password").performTextReplacement("correct horse battery staple")
        rule.onAllNodes(hasText("Save") and SemanticsMatcher.keyIsDefined(androidx.compose.ui.semantics.SemanticsActions.OnClick)).onFirst().performClick()
        waitFor("Example")

        // Sync with rootpassd ([SRV-3]).
        button("Settings").performClick()
        field("Sync server").performScrollTo().performTextReplacement(server!!)
        // The first "rootcard password" in Settings is the sync section's.
        rule.onAllNodes(hasSetTextAction() and hasText("rootcard password")).onFirst().performScrollTo().performTextReplacement(password)
        button("Turn on sync").performScrollTo().performClick()
        waitFor("On.", 60_000, substring = true)
        rule.onNodeWithText("Sent your changes", substring = true).assertExistsOr("Uploaded this phone's copy")
    }

    private fun SemanticsNodeInteraction.assertExistsOr(other: String) {
        val found = runCatching { assertExists() }.isSuccess
        if (!found) waitFor(other, 30_000, substring = true)
    }
}
