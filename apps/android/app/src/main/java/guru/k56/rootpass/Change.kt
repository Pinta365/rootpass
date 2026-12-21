package guru.k56.rootpass

import guru.k56.rootpass.core.seedCacheOpen
import guru.k56.rootpass.core.seedCacheSeal
import org.json.JSONObject

/**
 * A master password change (SPEC §3.2), as the extension's change.js and the change record of device.js. [nextStep]
 * is pure, so that every case is tested on its own.
 */
object Change {
    /** Days a device keeps its old half after a change completed ([PW-12], the re-entry interval [UNL-3]). */
    const val KEEP_OLD_DAYS = 30L

    /** Constant-time equality of two byte arrays ([CLI-7]). */
    fun equal(a: ByteArray?, b: ByteArray?): Boolean {
        if (a == null || b == null || a.size != b.size) return false
        var x = 0
        for (i in a.indices) x = x or (a[i].toInt() xor b[i].toInt())
        return x == 0
    }

    /** The change record's pins, for [nextStep]. */
    class Pins(val old: ByteArray, val new: ByteArray, val kit: Boolean, val done: Boolean)

    /**
     * The next step of a password identity's device ([PW-10]–[PW-13]). `seed` is the store's `pin(R)`, `mine` the pin
     * of the keys that opened this device's entry, `rec` the change record's pins or null.
     * - `none`: nothing to do;
     * - `change`: write the password head ([PW-10]) on this device, which made the change;
     * - `rekey`: write this device's rekey head ([PW-11]) to the record's new password;
     * - `finish`: the store lists this device's new keys; complete the change once the head is agreed ([PW-12]);
     * - `lost`: another change reached the store first ([PW-13]); drop the record, then ask;
     * - `ask`: the password was changed elsewhere; ask the user for the new one ([PW-11]);
     * - `drop`: a record that no longer applies.
     */
    fun nextStep(seed: ByteArray?, mine: ByteArray, rec: Pins?): String {
        if (seed == null) return "none"
        if (rec != null && !rec.done) {
            if (equal(seed, rec.old)) return if (rec.kit && equal(mine, rec.old)) "change" else "drop"
            if (equal(seed, rec.new)) return if (equal(mine, rec.new)) "finish" else "rekey"
            return "lost"
        }
        // [CLI-15] 4: a store brought to the new password after this change completed lists the old keys: rekey, not ask.
        if (rec != null && equal(seed, rec.new) && !equal(mine, rec.new)) return "rekey"
        return if (equal(mine, seed)) "none" else "ask"
    }

    /**
     * [CLI-15] 4: the next step over several stores, from each store's [nextStep]. A change or rekey goes to every store
     * that still needs it, so those come first; another change that won anywhere ends this one ([PW-13]); the change is
     * finished only once every store lists the new keys, and a record is dropped only when no store needs it. A store
     * that has not received the change yet (`drop` beside `finish`) waits for sync. As the extension's change.js.
     */
    fun storesStep(steps: List<String>): String {
        for (s in listOf("lost", "change", "rekey")) if (s in steps) return s
        if (steps.isNotEmpty() && steps.all { it == "finish" }) return "finish"
        if (steps.isNotEmpty() && steps.all { it == "drop" }) return "drop"
        if ("finish" in steps || "drop" in steps) return "none"
        return if ("ask" in steps) "ask" else "none"
    }

    /**
     * The change record ([PW-9]) while unlocked. `old` and `new` are the two halves (erased on lock), `oldId` and
     * `newId` the device ids their keys use (different only when the new auth seed forced a new id, [DEV-5]),
     * `kitBox`/`kitAuth` the new kit on the device that made the change, `done` when the change was complete here
     * ([PW-12]) and `auth` whether the server has the new auth key.
     *
     * Stored in `meta/change` as JSON. The secrets are sealed under the cache key from `D` and the device id `seal`,
     * like the cached `R` ([UNL-1] step 2), when the record is made: `D` needs the screen lock, so later steps change
     * only the plain fields. `cache` is the new half already sealed for the new id, the cache once the change is done.
     */
    class Record(
        val old: ByteArray,
        val new: ByteArray,
        val oldId: String,
        val newId: String,
        val kitBox: ByteArray?,
        val kitAuth: String?,
        var done: Long,
        var auth: Boolean,
        private val stored: JSONObject,
    ) {
        val cache: String? get() = stored.optString("cache").ifEmpty { null }

        fun pins(): Pins = Pins(seedPinOf(old), seedPinOf(new), kitBox != null, done > 0)

        /** The stored form with the current plain fields. */
        fun toJson(): String = JSONObject(stored.toString()).put("done", done).put("auth", auth).toString()

        fun wipe() {
            old.wipe()
            new.wipe()
            kitBox?.wipe()
        }

        companion object {
            /** Seal a new record with the device half `d` under the device id `seal` (this device's id now). */
            fun seal(
                d: ByteArray,
                account: String,
                seal: ByteArray,
                old: ByteArray,
                new: ByteArray,
                oldId: String,
                newId: String,
                strict: Boolean,
                kitBox: ByteArray? = null,
                kitAuth: String? = null,
            ): Record {
                val o = JSONObject()
                    .put("v", 1)
                    .put("seal", b64(seal))
                    .put("old", b64(seedCacheSeal(d, account, seal, old)))
                    .put("new", b64(seedCacheSeal(d, account, seal, new)))
                    .put("oldId", oldId)
                    .put("newId", newId)
                if (!strict) o.put("cache", b64(seedCacheSeal(d, account, unb64(newId), new)))
                if (kitBox != null) {
                    o.put("kitBox", b64(seedCacheSeal(d, account, seal, kitBox))).put("kitAuth", kitAuth)
                }
                return Record(old.copyOf(), new.copyOf(), oldId, newId, kitBox?.copyOf(), kitAuth, 0L, false, o)
            }

            /** Read a stored record with the device half `d`. */
            fun open(d: ByteArray, account: String, json: String): Record {
                val o = JSONObject(json)
                val seal = unb64(o.getString("seal"))
                fun open(k: String) = seedCacheOpen(d, account, seal, unb64(o.getString(k)))
                val old = open("old")
                val new = try {
                    open("new")
                } catch (e: Exception) {
                    old.wipe()
                    throw e
                }
                val kitBox = if (o.has("kitBox")) open("kitBox") else null
                return Record(
                    old, new, o.getString("oldId"), o.getString("newId"), kitBox, o.optString("kitAuth").ifEmpty { null },
                    o.optLong("done"), o.optBoolean("auth"), o,
                )
            }
        }
    }
}

private fun seedPinOf(r: ByteArray): ByteArray = guru.k56.rootpass.core.seedPin(r)
