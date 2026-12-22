package guru.k56.rootpass

import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.SemanticsNodeInteraction
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isEnabled
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.onLast
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performImeAction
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

    /** Settings and Lock sit in the gear menu beside the store selector ([CLI-15] 2). */
    private fun fromMenu(item: String) {
        rule.waitUntil(30_000) { rule.onAllNodes(androidx.compose.ui.test.hasContentDescription("Menu"), useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty() }
        rule.onNode(androidx.compose.ui.test.hasContentDescription("Menu"), useUnmergedTree = true).performClick()
        waitFor(item)
        rule.onAllNodesWithText(item).onLast().performClick()
    }

    private fun button(text: String) = rule.onNode(hasText(text) and SemanticsMatcher.keyIsDefined(androidx.compose.ui.semantics.SemanticsActions.OnClick))

    /** The app's texts on screen, and the foreground package, for a failure message. */
    private fun shown(): String {
        val texts = runCatching {
            rule.onAllNodes(SemanticsMatcher("any") { true }, useUnmergedTree = true).fetchSemanticsNodes()
                .flatMap { it.config.getOrNull(SemanticsProperties.Text)?.map { t -> t.text } ?: emptyList() }
                .filter { it.isNotBlank() }.distinct().joinToString(" | ")
        }.getOrDefault("?")
        // Disabled controls: a click on one does nothing, which the texts alone do not show.
        val disabled = runCatching {
            rule.onAllNodes(androidx.compose.ui.test.isNotEnabled()).fetchSemanticsNodes()
                .flatMap { it.config.getOrNull(SemanticsProperties.Text)?.map { t -> t.text } ?: listOf("?") }.joinToString(" | ")
        }.getOrDefault("?")
        return "$texts (disabled: $disabled) (foreground: ${device.currentPackageName})"
    }

    private fun waitFor(text: String, ms: Long = 30_000, substring: Boolean = false) {
        try {
            rule.waitUntil(ms) { rule.onAllNodesWithText(text, substring = substring).fetchSemanticsNodes().isNotEmpty() }
        } catch (e: Throwable) {
            // Say what the screen showed instead (an error banner, most often).
            throw AssertionError("\"$text\" did not appear; the screen shows: ${shown()}", e)
        }
    }

    /**
     * The system prompt for the Keystore key, answered with the screen-lock PIN. If the emulator's keyguard came up
     * meanwhile (a long setup), it is opened first; a prompt that the keyguard cancelled is asked for again with the
     * unlock screen's own Unlock button, as a user would.
     */
    private fun pin() {
        val keyguard = InstrumentationRegistry.getInstrumentation().targetContext.getSystemService(android.app.KeyguardManager::class.java)
        val prompt = By.clazz("android.widget.EditText").pkg("com.android.systemui")
        val end = System.currentTimeMillis() + 45_000
        var retried = false
        while (System.currentTimeMillis() < end) {
            if (keyguard.isKeyguardLocked) UnlockedScreen.unlock()
            val f = device.wait(Until.findObject(prompt), 10_000)
            if (f != null) {
                // Type as key input into the focused field (as a person would), then wait for the prompt to close.
                f.click()
                device.executeShellCommand("input text ${DeviceHalfTest.PIN}")
                device.executeShellCommand("input keyevent 66")
                if (device.wait(Until.gone(prompt), 10_000)) return
                continue
            }
            if (!retried && device.currentPackageName == InstrumentationRegistry.getInstrumentation().targetContext.packageName &&
                rule.onAllNodes(hasText("Unlock") and SemanticsMatcher.keyIsDefined(androidx.compose.ui.semantics.SemanticsActions.OnClick)).fetchSemanticsNodes().isNotEmpty()
            ) {
                retried = true
                button("Unlock").performClick()
            }
        }
        val tree = java.io.ByteArrayOutputStream().also { device.dumpWindowHierarchy(it) }.toString()
            .lines().filter { "com.android.systemui" in it }.joinToString("\n") { l ->
                Regex("""(text|resource-id|class)="([^"]*)"""").findAll(l).joinToString(" ") { m -> "${m.groupValues[1]}=${m.groupValues[2]}" }
            }
        error("the screen-lock prompt did not take the PIN; keyguard locked: ${keyguard.isKeyguardLocked}; the screen shows: ${shown()}; systemui: $tree")
    }

    /**
     * Type the rootcard password on the unlock screen and press Unlock, then answer the screen-lock prompt. On CI the
     * press brought no prompt and no error, three times in a row: the soft keyboard that the typing opened covered the
     * button, so the injected touch went to the keyboard. So the field's Done closes the keyboard, the button is
     * scrolled into view and enabled (it is only with a password) before the press, and a press that brings no prompt
     * is tried again.
     */
    private fun unlockWithPassword(password: String) {
        val prompt = By.clazz("android.widget.EditText").pkg("com.android.systemui")
        val seen = mutableListOf<String>()
        repeat(3) {
            rule.waitForIdle()
            field("rootcard password").performTextReplacement(password)
            field("rootcard password").performImeAction() // Done: closes the keyboard
            rule.waitUntil(10_000) { rule.onAllNodes(hasText("Unlock") and hasClickAction() and isEnabled()).fetchSemanticsNodes().isNotEmpty() }
            button("Unlock").performScrollTo().performClick()
            if (device.wait(Until.hasObject(prompt), 15_000)) return pin()
            seen += shown()
        }
        error("Unlock with the rootcard password brought no screen-lock prompt; the screen showed: ${seen.joinToString(" // ")}")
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
        rule.onNodeWithText("rootcard").performScrollTo().performClick() // a master password is the first choice
        field("Handle").performTextReplacement(handle!!)
        field("rootcard password").performTextReplacement(password!!)
        field("rootcard host").performTextReplacement(host!!)
        button("Create Rootpass").performScrollTo().performClick()
        pin()
        waitFor("RP1-", 60_000, substring = true)
        val kit = texts(rule.onAllNodesWithText("RP1-", substring = true).onFirst()).first { it.startsWith("RP1-") }
        val groups = kit.split("-")
        for (n in rule.onAllNodes(hasSetTextAction() and hasText("Group ", substring = true)).fetchSemanticsNodes()) {
            val label = n.config.getOrNull(SemanticsProperties.Text)?.map { it.text }?.firstOrNull { it.startsWith("Group ") } ?: continue
            val i = label.removePrefix("Group ").trim().toInt()
            field(label).performTextReplacement(groups[i - 1])
        }
        button("I wrote it down").performScrollTo().performClick()
        waitFor("Rootpass is set up.", 60_000, substring = true)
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
        // A reused password puts the filter button (folders, password health) in the search field ([FLD-9]).
        waitFor("New") // back in the list after the save
        button("New").performClick()
        rule.onAllNodesWithText("Login").onLast().performClick()
        field("Title").performTextReplacement("Reused")
        field("Password").performTextReplacement("correct horse battery staple")
        rule.onAllNodes(hasText("Save") and SemanticsMatcher.keyIsDefined(androidx.compose.ui.semantics.SemanticsActions.OnClick)).onFirst().performClick()
        waitFor("Search")
        waitFor("Reused")
        rule.waitUntil(30_000) { rule.onAllNodes(androidx.compose.ui.test.hasContentDescription("Filter"), useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty() }
        rule.onNode(androidx.compose.ui.test.hasContentDescription("Filter"), useUnmergedTree = true).performClick()
        rule.onAllNodesWithText("Password health", substring = true).onLast().performClick()
        waitFor("Search in Password health")

        // Sync with rootpassd ([SRV-3]). [CLI-13]: the rootcard password is asked for only when the server has to
        // register this phone.
        fromMenu("Settings")
        rule.onNodeWithText("Sync with a server").performScrollTo().performClick()
        field("Sync server").performScrollTo().performTextReplacement(server!!)
        field("Sync server").performImeAction() // Done: closes the keyboard, which can cover the button (see unlockWithPassword)
        button("Turn on sync").performScrollTo().performClick()
        waitFor("Enter your rootcard password to register it", 60_000, substring = true)
        // The first "rootcard password" in Settings is the sync section's.
        rule.onAllNodes(hasSetTextAction() and hasText("rootcard password")).onFirst().performScrollTo().performTextReplacement(password)
        rule.onAllNodes(hasSetTextAction() and hasText("rootcard password")).onFirst().performImeAction()
        button("Turn on sync").performScrollTo().performClick()
        waitFor("On.", 60_000, substring = true)
        rule.onNodeWithText("Sent your changes", substring = true).assertExistsOr("Uploaded this phone's copy")

        // [SRV-16], [CLI-13]: the server copy is a checkbox; off is direct, on again is a copy on the server.
        rule.onNodeWithText("Keep an encrypted copy of the stores on the server").performScrollTo().performClick()
        waitFor("On, directly between your devices", 60_000, substring = true)
        rule.onNodeWithText("Keep an encrypted copy of the stores on the server").performScrollTo().performClick()
        waitFor("The server keeps an encrypted copy again.", 60_000)

        // [CLI-13]: sync off on this phone only changes nothing at the server; on again needs no password.
        rule.onNodeWithText("Only on this phone").performScrollTo().performClick()
        waitFor("Keep it for my other devices")
        button("Turn sync off").performScrollTo().performClick()
        waitFor("Sync is off on this phone. Nothing changed on the server.", 60_000)
        rule.onNodeWithText("Sync with a server").performScrollTo().performClick()
        button("Turn on sync").performScrollTo().performClick()
        waitFor("On.", 60_000, substring = true)

        // [CLI-14]: move to a second server, as the last device, so the old server deletes everything. Needs
        // `rootpassServer2`.
        args.getString("rootpassServer2")?.let { server2 ->
            button("Move to another server").performScrollTo().performClick()
            field("New server").performScrollTo().performTextReplacement(server)
            button("Move").performScrollTo().performClick()
            waitFor("that is the server this phone already syncs with", 30_000, substring = true)
            field("New server").performScrollTo().performTextReplacement(server2)
            rule.onAllNodes(hasSetTextAction() and hasText("rootcard password")).onFirst().performScrollTo().performTextReplacement(password)
            rule.onNodeWithText("This is my last device: delete everything on the old server").performScrollTo().performClick()
            button("Move").performScrollTo().performClick()
            waitFor("and the old server deleted everything", 90_000, substring = true)
            waitFor("through ${server2.removePrefix("https://")}", 30_000, substring = true)
        }

        // [FLD-8]: a folder is added and renamed.
        field("New folder").performScrollTo().performTextReplacement("Work")
        button("Add folder").performScrollTo().performClick()
        waitFor("Rename")
        button("Rename").performScrollTo().performClick()
        field("New name for Work").performScrollTo().performTextReplacement("Office")
        button("Save name").performScrollTo().performClick()
        waitFor("Office")

        // Lock, and unlock with sync on: the app stays unlocked (it used to lock again right after the unlock).
        button("Done").performScrollTo().performClick() // the header scrolls with the settings
        fromMenu("Lock")
        waitFor("Rootpass is locked")
        button("Unlock").performClick()
        pin()
        waitFor("Example", 60_000)
        Thread.sleep(10_000)
        waitFor("Example", 1_000)

        // [RC-5]: a `fresh` rootcard instance holds no seed; this phone writes its R back after the user confirms.
        // Last, because it replaces the identity's instance. Needs `rootcardFresh`, the CI's switch (scripts/e2e-fresh.py).
        val fresh = args.getString("rootcardFresh") ?: return
        val made = java.net.URL(fresh).openConnection() as java.net.HttpURLConnection
        made.requestMethod = "POST"
        made.connectTimeout = 10_000
        made.readTimeout = 120_000
        val code = made.responseCode
        val said = (if (code == 200) made.inputStream else made.errorStream)?.bufferedReader()?.readText()
        made.disconnect()
        check(code == 200) { "rootcard fresh failed ($code): $said" }
        fromMenu("Lock")
        waitFor("Rootpass is locked")
        button("Unlock").performClick()
        waitFor("has a new instance", substring = true) // [RC-6]: the password first
        unlockWithPassword(password)
        waitFor("Write the Rootpass key back?", 60_000)
        check(rule.onAllNodesWithText("Example").fetchSemanticsNodes().isEmpty()) { "the vault opened before the seed was written back" }
        button("Write it back").performScrollTo().performClick()
        waitFor("Example", 60_000)

        // The identity holds the seed again: the password path, which reads R from the rootcard vault, opens the
        // vault without asking. The interval is made due by moving the last confirmation back ([UNL-3]).
        fromMenu("Lock")
        waitFor("Rootpass is locked")
        val confirmed = org.json.JSONObject(Vault.db.get("meta", "rootcard")!!)
        Vault.db.put("meta", "rootcard", confirmed.put("at", confirmed.getLong("at") - 31 * 86400L).toString())
        button("Unlock").performClick()
        waitFor("asked every", substring = true)
        unlockWithPassword(password)
        waitFor("Example", 60_000)
        check(rule.onAllNodesWithText("Write the Rootpass key back?").fetchSemanticsNodes().isEmpty()) { "asked to write the seed back again" }
    }

    private fun SemanticsNodeInteraction.assertExistsOr(other: String) {
        val found = runCatching { assertExists() }.isSuccess
        if (!found) waitFor(other, 30_000, substring = true)
    }
}
