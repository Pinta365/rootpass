package guru.k56.rootpass

import android.security.keystore.KeyInfo
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory

/**
 * [DEV-4] on a real Keystore: `D`'s key needs user verification for every use and cannot be exported, and the system
 * prompt (the screen lock; CI sets the PIN [PIN] before the run) releases it. Needs a secure lock screen.
 */
@RunWith(AndroidJUnit4::class)
class DeviceHalfTest {
    companion object {
        const val PIN = "1234"
        const val ALIAS = "rootpass-device-half"
    }

    private val device = UiDevice.getInstance(InstrumentationRegistry.getInstrumentation())

    @get:org.junit.Rule
    val unlocked = UnlockedScreen()

    @After
    fun cleanUp() = DeviceHalf.delete()

    private fun key() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.getKey(ALIAS, null) as SecretKey

    @Test
    fun keyNeedsVerificationForEveryUse() {
        DeviceHalf.createKey()
        val k = key()
        assertNull("the key material never leaves the Keystore", k.encoded)
        val info = SecretKeyFactory.getInstance(k.algorithm, "AndroidKeyStore").getKeySpec(k, KeyInfo::class.java) as KeyInfo
        assertTrue(info.isUserAuthenticationRequired)
        assertEquals(0, info.userAuthenticationValidityDurationSeconds)
        // isInvalidatedByBiometricEnrollment reads true only when biometrics were enrolled as the key was made; the
        // emulator has none, so the key is bound to the screen lock alone.
        // Without the prompt the key encrypts nothing.
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        val failed = runCatching {
            c.init(Cipher.ENCRYPT_MODE, k)
            c.doFinal(ByteArray(32))
        }
        assertTrue("used without user verification", failed.isFailure)
    }

    /** Answer the system prompt with the screen-lock PIN. */
    private fun enterPin() {
        val field = device.wait(Until.findObject(By.clazz("android.widget.EditText").pkg("com.android.systemui")), 20_000)
        assertNotNull("the screen-lock prompt did not appear", field)
        field.text = PIN
        device.pressEnter()
    }

    private fun <T> withPrompt(block: suspend (MainActivity) -> T): T {
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            var job: Deferred<T>? = null
            scenario.onActivity { a -> job = CoroutineScope(Dispatchers.Main).async { block(a) } }
            enterPin()
            return runBlocking { withTimeout(30_000) { job!!.await() } }
        }
    }

    @Test
    fun promptReleasesTheKeyForCreateAndOpen() {
        val (d, stored) = withPrompt { DeviceHalf.create(it, "Test") }
        assertEquals(32, d.size)
        val opened = withPrompt { DeviceHalf.open(it, stored, "Test") }
        assertArrayEquals(d, opened)
    }
}
