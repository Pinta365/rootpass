package guru.k56.rootpass

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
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
}
