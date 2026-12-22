package guru.k56.rootpass

import guru.k56.rootpass.core.Device
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** A setup left before its end is started clean; a phone that holds a store is never set up again. */
class SetupStartOverTest {
    private class MemKv : Kv {
        private val t = mutableMapOf<String, MutableMap<String, String>>()
        override fun get(table: String, key: String) = t[table]?.get(key)
        override fun put(table: String, key: String, value: String) {
            t.getOrPut(table) { mutableMapOf() }[key] = value
        }
        override fun del(table: String, key: String) {
            t[table]?.remove(key)
        }
        override fun all(table: String): Map<String, String> = t[table]?.toMap() ?: emptyMap()
    }

    @Test
    fun anUnfinishedSetupIsForgotten() {
        val kv = MemKv()
        kv.put("meta", "device", "{}")
        kv.put("meta", "sync", """{"url":"https://old.example","registered":true}""")
        kv.put("meta", "kitauth", "{}")
        kv.put("records", "S/I", "{}")
        kv.put("assetlinks", "app", "{}")
        Setup(kv).startOver()
        assertNull(kv.get("meta", "device"))
        assertNull(kv.get("meta", "sync"))
        assertNull(kv.get("meta", "kitauth"))
        assertEquals(0, kv.all("records").size)
        // A cache of public data is kept.
        assertEquals("{}", kv.get("assetlinks", "app"))
    }

    @Test
    fun aPhoneWithAStoreIsNeverSetUpAgain() {
        val kv = MemKv()
        kv.put("meta", "device", "{}")
        kv.put("heads", "S", "{}")
        assertThrows(IllegalStateException::class.java) { Setup(kv).startOver() }
        assertEquals("{}", kv.get("meta", "device"))
    }

    /** [CLI-13]: a new Rootpass starts only where the identity has none, and a refused start takes its registration back. */
    @Test
    fun aServerThatHoldsTheIdentitysStoresIsNotClaimed() {
        val account = "MSWAQRX4DSKWMQ503P8J2NYWB34Q9BT7VJDDPN9NMX72A2NWJ36G"
        val device = Device.create(ByteArray(32) { 1 }, ByteArray(32) { 2 }, account)
        val removal = "POST /devices/${b64(device.id())}/remove"
        fun claim(stores: String, mode: String, devices: String): Pair<List<String>, Boolean> {
            val calls = mutableListOf<String>()
            val api = object : StoreApi {
                override fun call(method: String, path: String, body: String?): JSONObject {
                    calls += "$method $path"
                    return JSONObject("""{"stores":$stores,"mode":"$mode","devices":$devices,"challenge":"${b64(ByteArray(32))}"}""")
                }
            }
            val refused = try {
                Setup(MemKv()).claimServer(api, "https://sync.example", account, device)
                false
            } catch (_: IllegalStateException) {
                true
            }
            return calls to refused
        }
        for ((calls, refused) in listOf(claim("[]", "copy", "[{},{}]"), claim("[]", "direct", "[{}]"))) {
            assertFalse(refused)
            assertFalse(removal in calls)
        }
        for ((calls, refused) in listOf(claim("[{}]", "copy", "[{}]"), claim("[]", "direct", "[{},{}]"))) {
            assertTrue(refused)
            assertTrue(removal in calls)
        }
    }
}
