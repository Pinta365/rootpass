package guru.k56.rootpass

import guru.k56.rootpass.core.Device
import guru.k56.rootpass.core.Store
import guru.k56.rootpass.core.accountGenerate
import guru.k56.rootpass.core.kitAuth
import guru.k56.rootpass.core.kitBox
import guru.k56.rootpass.core.kitGenerate
import guru.k56.rootpass.core.seedCacheOpen
import guru.k56.rootpass.core.seedFromPassword
import guru.k56.rootpass.core.seedPin
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File

/**
 * A master password change (SPEC §3.2) on Android: the step machine ([PW-9]–[PW-13]), the change record, and with
 * `ROOTPASS_TEST_SERVER` (a rootpassd with `ROOTPASSD_PASSWORD_ACCOUNTS=1`) a change synced to another device that
 * keeps opening and then rekeys itself, while the server takes the new auth key ([SRV-22]).
 */
class ChangeTest {
    private fun hostLib() = File(System.getProperty("jna.library.path") ?: "", "librootpass_ffi.so").exists()

    private fun b(x: Int) = ByteArray(32) { x.toByte() }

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
    fun steps() {
        val (o, n, x) = Triple(b(1), b(2), b(3))
        assertEquals("none", Change.nextStep(null, o, null))
        assertEquals("none", Change.nextStep(o, o, null))
        assertEquals("ask", Change.nextStep(n, o, null))
        // The device that made the change: the password head first, then completion.
        assertEquals("change", Change.nextStep(o, o, Change.Pins(o, n, kit = true, done = false)))
        assertEquals("finish", Change.nextStep(n, n, Change.Pins(o, n, kit = true, done = false)))
        // A device that was given the new password rekeys, then completes.
        assertEquals("rekey", Change.nextStep(n, o, Change.Pins(o, n, kit = false, done = false)))
        assertEquals("finish", Change.nextStep(n, n, Change.Pins(o, n, kit = false, done = false)))
        // A rekey record whose store still has the old seed is void; another change that came first wins.
        assertEquals("drop", Change.nextStep(o, o, Change.Pins(o, n, kit = false, done = false)))
        assertEquals("lost", Change.nextStep(x, o, Change.Pins(o, n, kit = true, done = false)))
        // A completed record only keeps the old half; a later change elsewhere is asked for.
        assertEquals("none", Change.nextStep(n, n, Change.Pins(o, n, kit = true, done = true)))
        assertEquals("ask", Change.nextStep(x, n, Change.Pins(o, n, kit = true, done = true)))
        // [CLI-15] 4: a store brought to the new password after the change completed lists the old keys: rekey, not ask.
        assertEquals("rekey", Change.nextStep(n, o, Change.Pins(o, n, kit = true, done = true)))
        assertTrue(Change.equal(b(7), b(7)))
        assertFalse(Change.equal(b(7), b(8)))
        assertFalse(Change.equal(b(7), ByteArray(31)))
    }

    @Test
    fun recordIsSealedUnderTheDeviceHalf() {
        assumeTrue(hostLib())
        val account = accountGenerate()
        val d = ByteArray(32) { 5 }
        val id = ByteArray(16) { 6 }
        val newId = ByteArray(16) { 7 }
        val old = seedFromPassword("the old master password", account)
        val new = seedFromPassword("the new master password", account)
        val box = ByteArray(32) { 8 }
        val rec = Change.Record.seal(d, account, id, old, new, b64(id), b64(newId), strict = false, kitBox = box, kitAuth = "k")
        rec.done = 42
        val json = rec.toJson()
        // Nothing secret in the clear.
        for (s in listOf(old, new, box)) assertFalse(json.contains(b64(s)))
        val back = Change.Record.open(d, account, json)
        assertTrue(back.old.contentEquals(old) && back.new.contentEquals(new) && back.kitBox!!.contentEquals(box))
        assertEquals(42L, back.done)
        assertEquals("k", back.kitAuth)
        // The cache for the new id opens with the same device half.
        assertTrue(seedCacheOpen(d, account, newId, unb64(back.cache!!)).contentEquals(new))
        assertTrue(runCatching { Change.Record.open(ByteArray(32) { 9 }, account, json) }.isFailure)
        assertTrue(Change.Record.seal(d, account, id, old, new, b64(id), b64(id), strict = true).cache == null)
    }

    @Test
    fun changeSyncsAndTheOtherDeviceRekeys() {
        val url = System.getenv("ROOTPASS_TEST_SERVER")
        assumeTrue(hostLib() && !url.isNullOrEmpty())
        Http.loopbackForTests = true
        val account = accountGenerate()
        val r = seedFromPassword("the old master password", account)
        val r2 = seedFromPassword("the new master password", account)
        var kit = kitGenerate()
        while (runCatching { kitAuth(kit, r, account) }.isFailure) kit = kitGenerate()

        // Two devices of one password identity share the server's copy.
        val a = Device.derive(r, ByteArray(32) { 1 }, account, ByteArray(16) { 1 })
        val store = Store.create(account, "Personal", a, "A", false, kitBox(kit, r, account), now())
        val sid = JSONObject(store.head()).getString("store")
        val item = store.putItem(ByteArray(0), """{"v":1,"type":"note","created":1,"modified":1,"fields":{"title":"Kept"}}""")
        val recs = mutableMapOf(JSONObject(item).getString("id") to item)
        store.commit()
        val apiA = SyncServer(url!!)
        apiA.registerPassword("device", account, a)
        val kvA = MemKv()
        kvA.put("heads", sid, store.head())
        val syncA = Sync(kvA)
        assertEquals("uploaded", syncA.syncStore(apiA, a, account, sid, store, recs) {}.outcome)

        val bOld = Device.derive(r, ByteArray(32) { 2 }, account, ByteArray(16) { 2 })
        val t = guru.k56.rootpass.core.enrollmentCode()
        store.addDevice(t, bOld.enrollmentRequest(t, account, "B", false), a.id(), now())
        kvA.put("heads", sid, store.commit()!!)
        apiA.registerPassword("approver", account, a, bOld.id(), bOld.authPublic())
        assertEquals("pushed", syncA.syncStore(apiA, a, account, sid, store, recs) {}.outcome)
        val apiB = SyncServer(url)
        apiB.login(account, bOld)
        val kvB = MemKv()
        assertEquals(1, Setup(kvB).pull(apiB, bOld, account))
        val syncB = Sync(kvB)
        var storeB = Store.open(kvB.get("heads", sid)!!, bOld)
        var recsB = syncB.recordsOf(sid)

        // [PW-10]: A changes the password: one head with the rotation, its new keys, the new kit and the new seed.
        val aNew = Device.derive(r2, ByteArray(32) { 1 }, account, ByteArray(16) { 1 })
        var kit2 = kitGenerate()
        while (runCatching { kitAuth(kit2, r2, account) }.isFailure) kit2 = kitGenerate()
        val all = JSONArray().apply { for (v in recs.values) put(JSONObject(v)) }
        val out = JSONArray(store.changePassword(a, aNew, kitBox(kit2, r2, account), now(), canon(all)))
        val newRecs = mutableMapOf<String, String>()
        for (i in 0 until out.length()) newRecs[out.getJSONObject(i).getString("id")] = canon(out.getJSONObject(i))
        val head = store.commit()!!
        syncA.saveRecords(sid, newRecs, head)
        assertTrue(Change.equal(unb64(JSONObject(store.body()).getString("seed")), seedPin(r2)))
        // The server still knows A by its old key: sign in with it, push, then replace the auth key ([SRV-22]).
        var used: Device? = null
        assertEquals("pushed", syncA.syncStore(apiA, Keys(aNew, listOf(a)) { used = it }, account, sid, store, newRecs) {}.outcome)
        apiA.registerPassword("approver", account, a, aNew.id(), aNew.authPublic())
        val apiA2 = SyncServer(url)
        apiA2.login(account, aNew)
        val oldRefused = runCatching { SyncServer(url).login(account, a) }.exceptionOrNull()
        assertTrue("$oldRefused", oldRefused is HttpError && oldRefused.code == "unauthorized")

        // [PW-11]: B is not locked out: its old keys open the new head (wrapped to its listed box), and it sees the
        // new seed. After the new password it rekeys its own entry in the same epoch.
        val res = syncB.syncStore(apiB, Keys(bOld), account, sid, storeB, recsB) { storeB = it }
        assertEquals("pulled", res.outcome)
        recsB = res.records
        val bodyB = JSONObject(storeB.body())
        assertEquals(1, bodyB.getJSONObject("items").length())
        assertEquals("ask", Change.nextStep(unb64(bodyB.getString("seed")), bOld.seedPin(), null))
        val bNew = Device.derive(r2, ByteArray(32) { 2 }, account, ByteArray(16) { 2 })
        val epoch = JSONObject(storeB.head()).getLong("epoch")
        storeB.rekey(bOld, bNew)
        syncB.saveChange(sid, storeB.commit(), emptyMap())
        assertEquals(epoch, JSONObject(storeB.head()).getLong("epoch"))
        assertEquals("pushed", syncB.syncStore(apiB, Keys(bNew, listOf(bOld)), account, sid, storeB, recsB) { storeB = it }.outcome)
        apiB.registerPassword("approver", account, bOld, bNew.id(), bNew.authPublic())
        SyncServer(url).login(account, bNew)

        // A pulls B's rekey and both open with their new keys only.
        val back = syncA.syncStore(apiA2, Keys(aNew, listOf(a)) { used = it }, account, sid, store, newRecs) {}
        assertEquals("pulled", back.outcome)
        assertTrue(used === aNew)
        Store.open(store.head(), aNew)
        Store.open(storeB.head(), bNew)
        assertTrue(runCatching { Store.open(storeB.head(), bOld) }.isFailure)
    }
}
