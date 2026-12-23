package guru.k56.rootpass

import guru.k56.rootpass.core.CoreException
import guru.k56.rootpass.core.Device
import guru.k56.rootpass.core.kitAuth
import guru.k56.rootpass.core.kitGenerate
import java.security.SecureRandom

/**
 * Draws for tests with a random identity. About one derived Ed25519 seed in 256 is unusable (`bad_key`, rootcard
 * [CRY-9]) and is drawn again, as the app does ([DEV-5], [KIT-5]). Any other error fails the test.
 */
private fun <T> redraw(draw: () -> T): T {
    repeat(64) {
        try {
            return draw()
        } catch (e: CoreException) {
            if (e.code() != "bad_key") throw e
        }
    }
    throw IllegalStateException("bad_key")
}

/** A device id at which the device half `d` gives usable keys with every one of `seeds` ([DEV-5]). */
internal fun usableId(d: ByteArray, account: String, vararg seeds: ByteArray): ByteArray = redraw {
    val id = ByteArray(16).also(SecureRandom()::nextBytes)
    for (r in seeds) Device.derive(r, d, account, id).destroy()
    id
}

/** Another device with the id `id`, as an impostor makes it: its device half is drawn until the keys are usable. */
internal fun deviceWithId(r: ByteArray, account: String, id: ByteArray): Device =
    redraw { Device.derive(r, ByteArray(32).also(SecureRandom()::nextBytes), account, id) }

/** A kit whose auth seed is usable with `r` ([KIT-5]). */
internal fun usableKit(r: ByteArray, account: String): String = redraw { kitGenerate().also { kitAuth(it, r, account) } }
