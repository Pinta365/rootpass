package guru.k56.rootpass

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import guru.k56.rootpass.core.CoreException
import guru.k56.rootpass.core.Device
import guru.k56.rootpass.core.Rootcard
import guru.k56.rootpass.core.Store
import guru.k56.rootpass.core.enrollmentCode
import guru.k56.rootpass.core.seedGenerate
import java.io.File

/**
 * The app's sync ([CLI-8]) and server client ([SRV-3]–[SRV-8]) against a real rootpassd, with two devices: upload,
 * enrollment of the second device, a concurrent edit of one item (later edit wins, marked conflict copy, [FLD-6]),
 * and revocation with rotation ([ROT-1]). Needs `ROOTPASS_TEST_SERVER` (a local rootpassd, `http://127.0.0.1:<port>`)
 * and `ROOTPASS_TEST_IDENTITY` (from `cargo run -p rootpass-ffi --example test_identity`); skipped otherwise.
 */
class SyncFlowTest {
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

    /** The rootcard side for the test identity, through the core as in the app. */
    private class TestProver(identity: JSONObject) : AccountProver {
        private val rc = Rootcard("global")
        private val log = identity.getJSONArray("log")

        init {
            rc.verify(canon(log), now())
            rc.unlock(canon(identity.getJSONObject("vault")), identity.getString("lock"), identity.getString("password"))
        }

        override val account: String = rc.account()
        override fun log(): JSONArray = log
        override fun prove(challenge: ByteArray, recipient: String): JSONObject = JSONObject(rc.prove(challenge, recipient))
    }

    private class Side(val name: String, val device: Device) {
        val kv = MemKv()
        val sync = Sync(kv)
        lateinit var api: SyncServer
        lateinit var store: Store
        lateinit var sid: String
        var records = mutableMapOf<String, String>()

        fun put(id: String?, item: JSONObject): String {
            val rec = store.putItem(id?.let(::unb64) ?: ByteArray(0), item.toString())
            val rid = JSONObject(rec).getString("id")
            records[rid] = rec
            kv.put("records", "$sid/$rid", rec)
            commit()
            sync.markDirty(sid, rid)
            return rid
        }

        fun commit() {
            store.commit()?.let { kv.put("heads", sid, it) }
        }

        fun sync(account: String): String {
            val r = sync.syncStore(api, device, account, sid, store, records) { store = it }
            records = r.records
            return r.outcome
        }

        fun items(): Map<String, JSONObject> {
            val listed = JSONObject(store.body()).getJSONObject("items")
            return listed.keyList().associateWith { JSONObject(store.read(records.getValue(it))) }
        }
    }

    private fun login(title: String, modified: Long) = JSONObject().put("v", 1).put("type", "login")
        .put("created", 1).put("modified", modified).put("fields", JSONObject().put("title", title).put("password", "pw"))

    @Test
    fun twoDevicesAgainstRootpassd() {
        val url = System.getenv("ROOTPASS_TEST_SERVER")
        val identityFile = System.getenv("ROOTPASS_TEST_IDENTITY")
        assumeTrue(!url.isNullOrEmpty() && !identityFile.isNullOrEmpty())
        Http.loopbackForTests = true
        val prover = TestProver(JSONObject(File(identityFile!!).readText()))
        val account = prover.account
        val r = seedGenerate()
        val a = Side("A", Device.create(r, ByteArray(32) { 1 }, account))
        val b = Side("B", Device.create(r, ByteArray(32) { 2 }, account))

        // A: a store, registration with a rootcard proof, first upload.
        a.store = Store.create(account, "Personal", a.device, "A", false, ByteArray(0), now())
        a.sid = JSONObject(a.store.head()).getString("store")
        a.kv.put("heads", a.sid, a.store.head())
        a.api = SyncServer(url!!)
        a.api.register(prover, a.device)
        val item = a.put(null, login("Mail", 100))
        assertEquals("uploaded", a.sync(account))

        // B registers and is enrolled by A ([ENR-3], [ENR-4]); B then finds the store as in Setup.
        b.api = SyncServer(url)
        b.api.register(prover, b.device)
        // [SRV-24]: the server lists when each device last signed in.
        val listed = a.api.call("GET", "/devices").getJSONArray("devices")
        assertEquals(2, (0 until listed.length()).count { listed.getJSONObject(it).getLong("seen") > 0 })
        val t = enrollmentCode()
        assertEquals("B", a.store.addDevice(t, b.device.enrollmentRequest(t, account, "B", false), a.device.id(), now()))
        a.commit()
        assertEquals("pushed", a.sync(account))
        assertEquals(1, Setup(b.kv).pull(b.api, b.device, account))
        b.sid = a.sid
        b.store = Store.open(b.kv.get("heads", b.sid)!!, b.device)
        b.records = b.sync.recordsOf(b.sid)
        assertEquals("Mail", Items.title(b.items().getValue(item)))

        // Both edit the item: the later edit wins and the other is kept as a marked conflict copy ([CLI-8], [FLD-6]).
        a.put(item, login("Mail (A)", 200))
        b.put(item, login("Mail (B)", 300))
        assertEquals("pushed", a.sync(account))
        assertEquals("merged", b.sync(account))
        assertEquals("pulled", a.sync(account))
        val seen = a.items()
        assertEquals(2, seen.size)
        assertEquals("Mail (B)", Items.title(seen.getValue(item)))
        val copy = seen.values.single { Items.isConflict(it) }
        assertEquals("Mail (A)", Items.title(copy))
        assertEquals(item, Items.fields(copy).getJSONObject("conflict").getString("of"))

        // A removes B: rotation, upload of the new epoch, removal at the server ([ROT-1], [SRV-4]).
        val bId = b64(b.device.id())
        a.sync.addRevocation(a.sid, bId)
        a.records = a.sync.rotate(a.store, listOf(bId), a.records)
        a.commit()
        a.sync.saveRecords(a.sid, a.records, a.store.head())
        assertEquals("pushed", a.sync(account))
        // While the store lists the device, its mark stays; once rotated out, the mark goes (#121).
        a.sync.finishRevocations(a.api, a.sid, a.device, account, a.api.origin, setOf(bId))
        assertEquals(listOf(bId), a.sync.pendingRevocations(a.sid))
        a.sync.finishRevocations(a.api, a.sid, a.device, account, a.api.origin, setOf(b64(a.device.id())))
        assertEquals(emptyList<String>(), a.sync.pendingRevocations(a.sid))
        assertEquals(2, a.items().size)
        val refused = runCatching { b.sync(account) }.exceptionOrNull()
        assertTrue(
            "B is refused after removal: $refused",
            (refused is HttpError && refused.code == "unauthorized") || (refused is CoreException && refused.message == "not_enrolled"),
        )
        a.api.logout()
    }
}
