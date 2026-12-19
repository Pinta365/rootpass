package guru.k56.rootpass

import android.app.KeyguardManager
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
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
            repeat(3) {
                if (!keyguard.isKeyguardLocked) return
                device.executeShellCommand("wm dismiss-keyguard")
                val field = device.wait(Until.findObject(By.clazz("android.widget.EditText")), 5_000)
                if (field != null) {
                    field.text = DeviceHalfTest.PIN
                    device.pressEnter()
                }
                device.waitForIdle()
                Thread.sleep(1_000)
            }
        }
    }
}
