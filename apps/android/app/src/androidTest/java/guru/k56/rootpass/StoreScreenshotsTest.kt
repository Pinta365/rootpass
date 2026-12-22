package guru.k56.rootpass

import android.graphics.Bitmap
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.SemanticsNodeInteraction
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasContentDescription
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.onLast
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextReplacement
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
import kotlinx.coroutines.runBlocking
import org.junit.Assume.assumeTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

/**
 * Makes the Google Play screenshots (docs/store/README.md): sets rootpass up with a master password, adds the invented
 * items of docs/store/demo/items.json and pictures the real screens. Runs only with the instrumentation argument
 * `storeScreenshots` (.github/workflows/store-screenshots.yml). The app blocks screenshots ([CLI-4]); the test turns
 * on the app's own setting for them, as a user would under Advanced settings.
 */
@RunWith(AndroidJUnit4::class)
class StoreScreenshotsTest {
    @get:Rule(order = 0)
    val unlocked = UnlockedScreen()

    @get:Rule(order = 1)
    val rule = createAndroidComposeRule<MainActivity>()

    private val inst = InstrumentationRegistry.getInstrumentation()
    private val device = UiDevice.getInstance(inst)

    @org.junit.After
    fun forget() {
        inst.runOnMainSync { Vault.lock() }
        Vault.db.clear()
        DeviceHalf.delete()
    }

    private fun waitFor(text: String) = try {
        rule.waitUntil(60_000) { rule.onAllNodesWithText(text, substring = true).fetchSemanticsNodes().isNotEmpty() }
    } catch (e: Throwable) {
        throw AssertionError("\"$text\" did not appear; the screen shows: ${shown()}", e)
    }

    private fun field(label: String) = rule.onNode(hasSetTextAction() and hasText(label))

    private fun button(text: String) = rule.onNode(hasText(text) and hasClickAction())

    /** The click action itself, not a touch: the soft keyboard can cover the button (see EndToEndTest). */
    private fun SemanticsNodeInteraction.press() {
        performSemanticsAction(SemanticsActions.OnClick)
        rule.waitForIdle()
    }

    /** The texts on screen, for a failure message. */
    private fun shown(): String = rule.onAllNodes(SemanticsMatcher("any") { true }, useUnmergedTree = true).fetchSemanticsNodes()
        .flatMap { n -> n.config.getOrNull(SemanticsProperties.Text)?.map { it.text } ?: emptyList() }.distinct().joinToString(" | ")

    private fun menu(icon: String, item: String) {
        rule.onNode(hasContentDescription(icon) and hasClickAction()).press()
        waitFor(item)
        rule.onAllNodes(hasText(item, substring = true) and hasClickAction()).onLast().press()
    }

    private fun pin() {
        val prompt = By.clazz("android.widget.EditText").pkg("com.android.systemui")
        val f = checkNotNull(device.wait(Until.findObject(prompt), 45_000)) { "no screen-lock prompt; the screen shows: ${shown()}" }
        f.click()
        device.executeShellCommand("input text ${DeviceHalfTest.PIN}")
        device.executeShellCommand("input keyevent 66")
        check(device.wait(Until.gone(prompt), 15_000)) { "the prompt stayed" }
    }

    private fun picture(name: String) {
        rule.waitForIdle()
        Thread.sleep(1_500)
        val shot = checkNotNull(inst.uiAutomation.takeScreenshot()) { "no screenshot" }
        val dir = File(inst.targetContext.getExternalFilesDir(null), "store").apply { mkdirs() }
        File(dir, "$name.png").outputStream().use { shot.compress(Bitmap.CompressFormat.PNG, 100, it) }
    }

    @Test
    fun pictures() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("storeScreenshots") != null)
        waitFor("Start a new Rootpass")
        field("Master password").performScrollTo().performTextReplacement(MASTER)
        field("Master password again").performScrollTo().performTextReplacement(MASTER)
        button("More options").press()
        field("Name of this device").performScrollTo().performTextReplacement("Astra's phone")
        button("Create Rootpass").press()
        pin()
        waitFor("RP1-")
        button("I wrote it down").press()
        waitFor("Rootpass is set up.")
        button("Open Rootpass").press()
        pin()
        waitFor("No items yet")

        val items = inst.context.assets.open("items.json").use { it.readBytes() }
        runBlocking { Vault.importItems(Vault.parseImport(items)) }
        waitFor("Bank")

        // What the switch under Advanced settings does; it is off by default.
        inst.runOnMainSync { Screenshots.set(rule.activity, true) }

        waitFor("Bank")
        picture("play-1-vault")
        rule.onAllNodes(hasText("Bank") and hasClickAction()).onFirst().press()
        waitFor("Username")
        picture("play-2-login")
        device.pressBack()
        waitFor("Alarm instructions")
        button("OTP").press()
        waitFor("Done")
        picture("play-3-codes")
        button("Done").press()
        menu("Filter", "Password health")
        waitFor("Search in Password health")
        picture("play-4-health")
        menu("Menu", "Settings")
        waitFor("Only on this phone")
        picture("play-5-settings")
    }

    private companion object {
        const val MASTER = "an invented passphrase for pictures"
    }
}
