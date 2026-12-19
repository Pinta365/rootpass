package guru.k56.rootpass

import android.app.KeyguardManager
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.UiDevice
import org.junit.rules.TestRule
import org.junit.runner.Description
import org.junit.runners.model.Statement

/**
 * Wakes the emulator and opens its keyguard with the test PIN before a test, so the activity under test is in front.
 * The screen lock is set in CI (`locksettings set-pin`) for the Keystore tests, and it may lock between tests.
 */
class UnlockedScreen : TestRule {
    override fun apply(base: Statement, description: Description) = object : Statement() {
        override fun evaluate() {
            unlock()
            base.evaluate()
        }
    }

    companion object {
        fun unlock() {
            val inst = InstrumentationRegistry.getInstrumentation()
            val device = UiDevice.getInstance(inst)
            val keyguard = inst.targetContext.getSystemService(KeyguardManager::class.java)
            device.wakeUp()
            repeat(5) {
                if (!keyguard.isKeyguardLocked) return
                // The keyguard's PIN pad is not an EditText: type the PIN as key input on the bouncer.
                device.executeShellCommand("wm dismiss-keyguard")
                Thread.sleep(1_500)
                device.executeShellCommand("input text ${DeviceHalfTest.PIN}")
                device.executeShellCommand("input keyevent 66")
                device.waitForIdle()
                Thread.sleep(1_500)
            }
            check(!keyguard.isKeyguardLocked) { "the emulator stayed locked" }
        }
    }
}
