package guru.k56.rootpass

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import guru.k56.rootpass.core.Device
import guru.k56.rootpass.core.Store
import guru.k56.rootpass.core.kitBox
import guru.k56.rootpass.core.kitGenerate
import guru.k56.rootpass.core.seedGenerate

/** [UNL-4]: recovery takes every store that can be recovered and counts the others (#132). */
class RecoveryTest {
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

    private val account = "MSWAQRX4DSKWMQ503P8J2NYWB34Q9BT7VJDDPN9NMX72A2NWJ36G"
    private val r = seedGenerate()
    private val kit = kitGenerate()

    private fun copyOf(name: String, withKit: String = kit): JSONObject {
        val old = Device.create(r, ByteArray(32) { 1 }, account)
        val s = Store.create(account, name, old, "Lost", false, kitBox(withKit, r, account), now())
        val item = JSONObject().put("v", 1).put("type", "login").put("created", 1).put("modified", 1)
            .put("fields", JSONObject().put("title", name).put("password", "pw"))
        val rec = s.putItem(ByteArray(0), item.toString())
        val head = s.commit()!!
        return JSONObject().put("head", JSONObject(head)).put("epochs", JSONArray()).put("records", JSONArray().put(JSONObject(rec)))
    }

    private fun sid(copy: JSONObject) = copy.getJSONObject("head").getString("store")

    @Test
    fun `a store that cannot be recovered leaves the others alone`() {
        val good = copyOf("Good")
        val incomplete = copyOf("Incomplete").put("records", JSONArray())
        val forged = copyOf("Forged").also { it.getJSONObject("head").put("rev", 9) }
        val otherKit = copyOf("Other kit", kitGenerate())
        val refused = copyOf("Refused")
        val last = copyOf("Last")
        val sent = mutableListOf<String>()
        val api = object : StoreApi {
            override fun call(method: String, path: String, body: String?): JSONObject {
                if (path.endsWith(sid(refused))) throw HttpError("quota", 507)
                sent += path
                return JSONObject()
            }
        }
        val db = MemKv()
        val device = Device.create(r, ByteArray(32) { 2 }, account)
        val done = Recovery(db).run(api, listOf(incomplete, forged, otherKit, refused, good, last), device, account, "New", kit, r)
        assertEquals(Recovered(2, 1, 3), done)
        assertEquals(listOf(good, last).map { "/stores/${sid(it)}" }, sent)
        for (c in listOf(good, last)) assertTrue(b64(device.id()) in JSONObject(Store.open(db.get("heads", sid(c))!!, device).body()).getJSONObject("devices").keyList())
        for (c in listOf(incomplete, forged, otherKit, refused)) assertNull(db.get("heads", sid(c)))
        assertTrue(done.text("this kit").startsWith("Recovered 2 stores. 1 store did not open with this kit. 3 stores could not"))
    }

    @Test
    fun `no store at all is a failure, and so is a lost server`() {
        assertThrows(IllegalStateException::class.java) { Recovered(0, 0, 1).text("this kit") }
        val gone = object : StoreApi {
            override fun call(method: String, path: String, body: String?): JSONObject = throw java.io.IOException("gone")
        }
        val device = Device.create(r, ByteArray(32) { 2 }, account)
        assertThrows(java.io.IOException::class.java) { Recovery(MemKv()).run(gone, listOf(copyOf("A")), device, account, "New", kit, r) }
    }
}
