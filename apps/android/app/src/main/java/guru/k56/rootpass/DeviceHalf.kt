package guru.k56.rootpass

import android.app.Activity
import android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG
import android.hardware.biometrics.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import android.hardware.biometrics.BiometricPrompt
import android.os.CancellationSignal
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import kotlinx.coroutines.suspendCancellableCoroutine
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/** The device half was invalidated (new biometrics enrolled, or the screen lock removed): set up this device again. */
class DeviceHalfLost : Exception("device_key_invalidated")

/** The user cancelled or failed the system prompt. */
class AuthCancelled(msg: String) : Exception(msg)

/**
 * The device half `D` ([DEV-4]): 32 random bytes, stored encrypted under an Android Keystore AES-256-GCM key that is
 * not exportable, needs user authentication for every use (biometrics or the screen lock), and is invalidated when new
 * biometrics are enrolled. StrongBox is used where the device has it. `D` exists in memory only between the system
 * prompt and the derivation of the device keys.
 */
object DeviceHalf {
    private const val ALIAS = "rootpass-device-half"
    private const val GCM_TAG_BITS = 128

    private fun keyStore() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private fun spec(strongBox: Boolean) = KeyGenParameterSpec.Builder(
        ALIAS,
        KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
    )
        .setKeySize(256)
        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
        .setUserAuthenticationRequired(true)
        .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL)
        .setInvalidatedByBiometricEnrollment(true)
        // Usable only while the phone is unlocked (review A9).
        .setUnlockedDeviceRequired(true)
        .setIsStrongBoxBacked(strongBox)
        .build()

    /** A new Keystore key, replacing any earlier one. Returns whether it is in StrongBox. */
    fun createKey(): Boolean {
        keyStore().deleteEntry(ALIAS)
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        return try {
            gen.init(spec(true))
            gen.generateKey()
            true
        } catch (_: java.security.ProviderException) {
            // StrongBoxUnavailableException, or a StrongBox that refuses these parameters (review A9).
            gen.init(spec(false))
            gen.generateKey()
            false
        }
    }

    fun delete() {
        keyStore().deleteEntry(ALIAS)
    }

    private fun key(): SecretKey = keyStore().getKey(ALIAS, null) as? SecretKey ?: throw DeviceHalfLost()

    private fun cipher(mode: Int, iv: ByteArray?): Cipher {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        try {
            if (iv == null) c.init(mode, key()) else c.init(mode, key(), GCMParameterSpec(GCM_TAG_BITS, iv))
        } catch (_: KeyPermanentlyInvalidatedException) {
            throw DeviceHalfLost()
        }
        return c
    }

    /**
     * Generate `D` and encrypt it under a new Keystore key after user verification. Returns `D` (the caller erases it)
     * and the stored form `{iv, ct}`.
     */
    suspend fun create(activity: Activity, title: String): Pair<ByteArray, String> {
        createKey()
        val c = authenticate(activity, cipher(Cipher.ENCRYPT_MODE, null), title)
        val d = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val ct = c.doFinal(d)
        val stored = org.json.JSONObject().put("iv", b64(c.iv)).put("ct", b64(ct)).toString()
        return d to stored
    }

    /** Decrypt `D` after user verification ([UNL-1] step 1). The caller erases it. */
    suspend fun open(activity: Activity, stored: String, title: String): ByteArray {
        val o = org.json.JSONObject(stored)
        val c = authenticate(activity, cipher(Cipher.DECRYPT_MODE, unb64(o.getString("iv"))), title)
        return try {
            c.doFinal(unb64(o.getString("ct")))
        } catch (e: javax.crypto.AEADBadTagException) {
            throw DeviceHalfLost()
        }
    }

    /** The system prompt: biometrics or the screen lock, bound to `cipher` so the key works only after it. */
    private suspend fun authenticate(activity: Activity, cipher: Cipher, title: String): Cipher =
        suspendCancellableCoroutine { cont ->
            val cancel = CancellationSignal()
            cont.invokeOnCancellation { cancel.cancel() }
            val prompt = BiometricPrompt.Builder(activity)
                .setTitle(title)
                .setSubtitle(activity.getString(R.string.prompt_subtitle))
                .setAllowedAuthenticators(BIOMETRIC_STRONG or DEVICE_CREDENTIAL)
                .build()
            prompt.authenticate(
                BiometricPrompt.CryptoObject(cipher),
                cancel,
                activity.mainExecutor,
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        val c = result.cryptoObject?.cipher
                        if (c == null) cont.resumeWithException(AuthCancelled("no_cipher")) else cont.resume(c)
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        if (cont.isActive) cont.resumeWithException(AuthCancelled(errString.toString()))
                    }
                },
            )
        }
}
