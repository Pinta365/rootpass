package guru.k56.rootpass

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import guru.k56.rootpass.core.Device
import guru.k56.rootpass.core.Store
import guru.k56.rootpass.core.seedGenerate

/**
 * The app's sync against a server that misbehaves ([HED-11], [SRV-7], T-P5): whatever it sends or leaves out, the
 * device keeps the records it holds, and stores none that the head does not accept. Regression tests for a merge that
 * stored the server's records unchecked and a fast-forward that adopted the head before checking them. No server is
 * needed: the server is scripted.
 */
class SyncHostileServerTest {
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

    /** Keeps what it is given, as an honest server with no earlier copy would. */
    private class Keeping : StoreApi {
        var head: JSONObject? = null
        val records = mutableMapOf<String, JSONObject>()
        override fun call(method: String, path: String, body: String?): JSONObject {
            if (method == "GET") throw HttpError("not_found", 404)
            val b = JSONObject(body!!)
            head = b.getJSONObject("head")
            val sent = b.getJSONArray("records")
            for (i in 0 until sent.length()) records[sent.getJSONObject(i).getString("id")] = sent.getJSONObject(i)
            return JSONObject()
        }
    }

    /** Answers a read with `reply`, the first write with `fork`, and accepts what comes after. */
    private class Forking(private val reply: JSONObject) : StoreApi {
        private var puts = 0
        override fun call(method: String, path: String, body: String?): JSONObject {
            if (method == "GET") return reply
            if (puts++ == 0) throw HttpError("fork", 409)
            return JSONObject()
        }
    }

    private class Phone {
        val account = "MSWAQRX4DSKWMQ503P8J2NYWB34Q9BT7VJDDPN9NMX72A2NWJ36G"
        val device: Device = Device.create(seedGenerate(), ByteArray(32) { 7 }, account)
        val kv = MemKv()
        val sync = Sync(kv)
        var store: Store = Store.create(account, "Personal", device, "Phone", false, ByteArray(0), now())
        val sid: String = JSONObject(store.head()).getString("store")
        var records = mutableMapOf<String, String>()

        init {
            kv.put("heads", sid, store.head())
        }

        fun put(id: String?, title: String, password: String, modified: Long): String {
            val item = JSONObject().put("v", 1).put("type", "login").put("created", 1).put("modified", modified)
                .put("fields", JSONObject().put("title", title).put("password", password))
            val rec = store.putItem(id?.let(::unb64) ?: ByteArray(0), item.toString())
            val rid = JSONObject(rec).getString("id")
            records[rid] = rec
            kv.put("records", "$sid/$rid", rec)
            store.commit()?.let { kv.put("heads", sid, it) }
            sync.markDirty(sid, rid)
            return rid
        }

        fun sync(api: StoreApi): String {
            val r = sync.syncStore(api, device, account, sid, store, records) { store = it }
            records = r.records
            return r.outcome
        }

        /** What unlock does: the saved head and the saved records it lists. */
        fun savedPasswords(): List<String> {
            val saved = Store.open(kv.get("heads", sid)!!, device)
            val held = sync.recordsOf(sid)
            val listed = JSONObject(saved.body()).getJSONObject("items")
            return listed.keyList().map { JSONObject(saved.read(held.getValue(it))).getJSONObject("fields").getString("password") }.sorted()
        }
    }

    private val expected = listOf("new-bank-password", "pw-mail", "pw-shop", "pw-work")

    /** A phone with four items that the server holds, and then one change that is not uploaded yet. */
    private fun phoneWithLocalChange(): Triple<Phone, Keeping, String> {
        val p = Phone()
        val bank = p.put(null, "bank", "pw-bank", 100)
        for (t in listOf("mail", "shop", "work")) p.put(null, t, "pw-$t", 100)
        val server = Keeping()
        assertEquals("uploaded", p.sync(server))
        p.put(bank, "bank", "new-bank-password", 200)
        return Triple(p, server, bank)
    }

    private fun reply(server: Keeping, records: Collection<JSONObject>) =
        JSONObject().put("head", server.head).put("epochs", JSONArray()).put("records", JSONArray(records))

    private fun damaged(r: JSONObject): JSONObject {
        val ct = r.getString("ct")
        return JSONObject(r.toString()).put("ct", ct.dropLast(4) + if (ct.endsWith("AAAA")) "BBBB" else "AAAA")
    }

    @Test
    fun mergeKeepsHeldRecordsWhenTheServerSendsDamagedOnes() {
        val (p, server, _) = phoneWithLocalChange()
        val e = assertThrows(SyncError::class.java) { p.sync(Forking(reply(server, server.records.values.map(::damaged)))) }
        assertEquals("incomplete", e.message)
        assertEquals(expected, p.savedPasswords())
    }

    @Test
    fun mergeKeepsHeldRecordsWhenTheServerLeavesThemOut() {
        val (p, server, bank) = phoneWithLocalChange()
        // Only the record of the item changed here is sent; the others are held here and still listed.
        assertEquals("merged", p.sync(Forking(reply(server, listOf(server.records.getValue(bank))))))
        assertEquals(4, p.records.size)
        assertEquals(expected, p.savedPasswords())
    }

    @Test
    fun mergeWithoutARecordForAListedItemIsRefused() {
        val (p, server, _) = phoneWithLocalChange()
        val e = assertThrows(SyncError::class.java) { p.sync(Forking(reply(server, emptyList()))) }
        assertEquals("incomplete", e.message)
        assertEquals(expected, p.savedPasswords())
    }

    @Test
    fun fastForwardChecksTheRecordsBeforeItAdoptsTheHead() {
        val (p, _, _) = phoneWithLocalChange()
        val server = Keeping()
        assertEquals("uploaded", p.sync(server))
        val mine = p.store.head()
        // A second view of the store gets one revision ahead; the server passes it on with the new record damaged.
        val ahead = Store.open(mine, p.device)
        val item = JSONObject().put("v", 1).put("type", "login").put("created", 1).put("modified", 300)
            .put("fields", JSONObject().put("title", "new").put("password", "pw-new"))
        val added = JSONObject(ahead.putItem(ByteArray(0), item.toString()))
        val newer = JSONObject(ahead.commit()!!)
        val records = p.records.values.map(::JSONObject) + damaged(added)
        val hostile = object : StoreApi {
            override fun call(method: String, path: String, body: String?) =
                JSONObject().put("head", newer).put("epochs", JSONArray()).put("records", JSONArray(records))
        }
        val e = assertThrows(SyncError::class.java) { p.sync(hostile) }
        assertEquals("incomplete", e.message)
        // The open store still stands at the phone's own head, and so does what is saved.
        assertEquals(mine, p.store.head())
        assertEquals(expected, p.savedPasswords())
    }
}
