package guru.k56.rootpass

import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.UiDevice
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The clipboard is cleared while rootpass is not in front ([CLI-4], review A2): copy, switch away, come back after the
 * delay. Before the fix the clip was still there, because Android 10+ hides the clipboard from an app in the
 * background and the clear only ran when it could read rootpass's label.
 */
@RunWith(AndroidJUnit4::class)
class ClipboardTest {
    @get:Rule
    val unlocked = UnlockedScreen()

    private val inst = InstrumentationRegistry.getInstrumentation()
    private val context: Context = inst.targetContext
    private val device = UiDevice.getInstance(inst)
    private val cm = context.getSystemService(ClipboardManager::class.java)

    @Before
    fun shortDelay() {
        Clip.clearMs = DELAY_MS
    }

    @After
    fun restoreDelay() {
        Clip.clearMs = 30_000L
    }

    @Test
    fun timerClearsInTheBackground() = copySwitchReturn(dropTimer = false, waitMs = DELAY_MS + 5_000)

    /** The alarm alone, as when the process ended before the timer ran. */
    @Test
    fun alarmClearsWhenTheTimerIsGone() = copySwitchReturn(dropTimer = true, waitMs = 15_000)

    private fun copySwitchReturn(dropTimer: Boolean, waitMs: Long) {
        val secret = "rootpass-clip-test-${System.nanoTime()}"
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            awaitFocus(scenario)
            scenario.onActivity { Clip.copy(it, secret) }
            assertEquals(secret, read(scenario))
            if (dropTimer) inst.runOnMainSync { Clip.dropTimerForTests() }

            device.pressHome()
            // The case of the finding: out of focus, the clipboard is unreadable to rootpass.
            val hidden = poll(10_000) { inst.runOnMainSyncResult { cm.primaryClipDescription } == null }
            check(hidden) { "the clipboard stayed readable in the background; the test does not cover A2" }
            Thread.sleep(waitMs)
            // The alarm is inexact: wait (at most two minutes) until the system holds none for rootpass.
            if (dropTimer) poll(120_000) { context.packageName !in device.executeShellCommand("dumpsys alarm") }

            context.startActivity(
                Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            )
            UnlockedScreen.unlock()
            awaitFocus(scenario)
            assertNotEquals("the clip was not cleared while rootpass was in the background", secret, read(scenario))
        }
    }

    private fun read(scenario: ActivityScenario<MainActivity>): String? {
        var text: String? = null
        scenario.onActivity { text = cm.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.text?.toString() }
        return text
    }

    private fun awaitFocus(scenario: ActivityScenario<MainActivity>) {
        val focused = poll(15_000) {
            var f = false
            scenario.onActivity { f = it.hasWindowFocus() }
            f
        }
        check(focused) { "rootpass did not come to the front" }
    }

    private fun poll(timeoutMs: Long, done: () -> Boolean): Boolean {
        val end = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < end) {
            if (done()) return true
            Thread.sleep(250)
        }
        return done()
    }

    private fun <T> android.app.Instrumentation.runOnMainSyncResult(block: () -> T): T {
        var result: Result<T>? = null
        runOnMainSync { result = runCatching(block) }
        return requireNotNull(result).getOrThrow()
    }

    companion object {
        private const val DELAY_MS = 6_000L
    }
}
