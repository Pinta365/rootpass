package guru.k56.rootpass

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import guru.k56.rootpass.core.Device
import guru.k56.rootpass.core.Store
import guru.k56.rootpass.core.enrollmentCode
import guru.k56.rootpass.core.kitBox
import guru.k56.rootpass.core.kitGenerate
import guru.k56.rootpass.core.seedGenerate

/**
 * Several stores ([CLI-15]) with the real core, offline: a new store made as [Vault.addStore] makes it carries every
 * device, and another device of the identity checks it as an offered copy ([CLI-15] 5) before keeping it. A device
 * change for every store that ended half-way is made in the rest ([CLI-15] 4, [Sync.catchUp]), and a store the server
 * refuses over its quota does not stop the others ([eachStore]).
 */
class MultiStoreTest {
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
    private val a = Device.create(r, ByteArray(32) { 1 }, account)
    private val b = Device.create(r, ByteArray(32) { 2 }, account)

    private fun login(title: String) = JSONObject().put("v", 1).put("type", "login")
        .put("created", 1).put("modified", 1).put("fields", JSONObject().put("title", title).put("password", "pw"))

    /** A's first store with B enrolled, and a second store made from it as [Vault.addStore] does. */
    private fun twoStores(): Pair<Store, Store> {
        val first = Store.create(account, "Personal", a, "A", false, ByteArray(0), now())
        val t = enrollmentCode()
        assertEquals("B", first.addDevice(t, b.enrollmentRequest(t, account, "B", false), a.id(), now()))
        first.commit()
        val made = Store.create(account, "Work", a, "A", false, ByteArray(0), now() + 1)
        val me = b64(a.id())
        for (id in JSONObject(first.body()).getJSONObject("devices").keyList()) if (id != me) made.carryDevice(first, id)
        made.commit()
        return first to made
    }

    /** A copy of `s` as the server or a peer sends it: head, epochs and records ([SRV-13], [PER-2]). */
    private fun copyOf(s: Store, records: Map<String, String>): JSONObject =
        Sync(MemKv()).storeReply(s, JSONObject(s.head()).getString("store"), records)

    @Test
    fun aNewStoreCarriesEveryDeviceAndIsOfferedWithItsCreator() {
        val (first, work) = twoStores()
        assertEquals(
            JSONObject(first.body()).getJSONObject("devices").keyList().toSet(),
            JSONObject(work.body()).getJSONObject("devices").keyList().toSet(),
        )
        val rec = work.putItem(ByteArray(0), login("Work login").toString())
        work.commit()
        val rid = JSONObject(rec).getString("id")
        val c = checkCopy(copyOf(work, mapOf(rid to rec)), Keys(b), account)
        assertNotNull(c)
        c!!
        assertEquals("Work", c.name)
        assertEquals("A", c.creator)
        assertEquals(setOf(rid), c.records.keys)

        // Kept: the head is the base of the next sync and the records are stored by store and item ([CLI-8]).
        val kv = MemKv()
        keepCopy(kv, c)
        assertEquals(c.head, kv.get("heads", c.store))
        assertEquals(c.head, kv.get("meta", "base:${c.store}"))
        assertEquals("{}", kv.get("meta", "dirty:${c.store}"))
        assertEquals(rec, kv.get("records", "${c.store}/$rid"))
        val opened = Store.open(c.head, b)
        assertEquals("Work login", Items.title(JSONObject(opened.read(rec))))
    }

    @Test
    fun aCopyIsNotOfferedToADeviceItDoesNotListOrWithARecordMissingOrChanged() {
        val (first, work) = twoStores()
        val rec = work.putItem(ByteArray(0), login("Work login").toString())
        work.commit()
        val rid = JSONObject(rec).getString("id")
        val other = Device.create(seedGenerate(), ByteArray(32) { 3 }, account)
        assertNull(checkCopy(copyOf(work, mapOf(rid to rec)), Keys(other), account))
        assertNull(checkCopy(copyOf(work, emptyMap()), Keys(b), account))
        // Another record under the listed id does not read with the head's hash ([HED-11]).
        val forged = JSONObject(first.putItem(ByteArray(0), login("Forged").toString())).put("id", rid)
        assertNull(checkCopy(copyOf(work, mapOf(rid to rec)).put("records", JSONArray().put(forged)), Keys(b), account))
    }

    @Test
    fun theCreatorIsTheLastDeviceThatApprovedItself() {
        val devices = JSONObject()
            .put("d1", JSONObject().put("label", "Old phone").put("by", "d1").put("added", 10))
            .put("d2", JSONObject().put("label", "Laptop").put("by", "d2").put("added", 20))
            .put("d3", JSONObject().put("label", "Tablet").put("by", "d2").put("added", 30))
        assertEquals("Laptop", creatorOf(devices))
        assertNull(creatorOf(JSONObject().put("d3", JSONObject().put("label", "Tablet").put("by", "kit").put("added", 1))))
    }

    @Test
    fun anItemRefNamesItsStoreAndItem() {
        assertEquals("s1" to "i1", unref(ref("s1", "i1")))
    }

    /** A's first store with B enrolled, and a second store without B, as an approval that ended half-way. */
    private class Half(val first: Store, val second: Store, val sid: String, val records: Map<String, String>, val kv: MemKv)

    private fun half(): Half {
        val first = Store.create(account, "Personal", a, "A", false, ByteArray(0), now())
        val t = enrollmentCode()
        first.addDevice(t, b.enrollmentRequest(t, account, "B", false), a.id(), now())
        first.commit()
        val second = Store.create(account, "Work", a, "A", false, ByteArray(0), now())
        val rec = second.putItem(ByteArray(0), login("Work login").toString())
        val head = second.commit() ?: second.head()
        val sid = JSONObject(head).getString("store")
        val kv = MemKv()
        kv.put("heads", sid, head)
        return Half(first, second, sid, mapOf(JSONObject(rec).getString("id") to rec), kv)
    }

    private fun devicesOf(s: Store) = JSONObject(s.body()).getJSONObject("devices").keyList()
    private val bId get() = b64(b.id())

    private fun idOf(s: Store) = JSONObject(s.head()).getString("store")
    private fun only(s: Store) = { id: String -> s.takeIf { id == idOf(it) } }

    @Test
    fun anApprovalThatEndedHalfWayIsCarriedFromTheStoreItWasMadeInOnce() {
        val h = half()
        val sync = Sync(h.kv)
        assertNull(sync.catchUp(h.sid, h.second, h.records, only(h.first)))
        h.kv.batch(sync.carryOps(listOf(h.sid), bId, idOf(h.first)))
        assertEquals(h.records, sync.catchUp(h.sid, h.second, h.records, only(h.first)))
        assertTrue(bId in devicesOf(h.second))
        assertNull(h.kv.get("meta", "carry:${h.sid}"))
        // Kept: B opens the saved head and reads the item.
        val onB = Store.open(h.kv.get("heads", h.sid)!!, b)
        assertEquals("Work login", Items.title(JSONObject(onB.read(h.records.values.first()))))
        assertNull(sync.catchUp(h.sid, h.second, h.records, only(h.first)))
    }

    @Test
    fun anApprovalIsNotCarriedFromAnotherStoreThanTheOneItWasMadeIn() {
        val h = half()
        val sync = Sync(h.kv)
        // The mark names a store that does not list B; the first store, which does, is not asked (AR-P7).
        val other = Store.create(account, "Other", a, "A", false, ByteArray(0), now())
        h.kv.batch(sync.carryOps(listOf(h.sid), bId, idOf(other)))
        assertNull(sync.catchUp(h.sid, h.second, h.records) { id -> if (id == idOf(other)) other else h.first })
        assertTrue(bId !in devicesOf(h.second))
        assertNull(h.kv.get("meta", "carry:${h.sid}"))
    }

    @Test
    fun anApprovalWhoseStoreIsNotOpenStaysMarked() {
        val h = half()
        val sync = Sync(h.kv)
        h.kv.batch(sync.carryOps(listOf(h.sid), bId, idOf(h.first)))
        assertNull(sync.catchUp(h.sid, h.second, h.records) { null })
        assertEquals(mapOf(bId to idOf(h.first)), sync.pendingCarries(h.sid))
    }

    @Test
    fun aDeviceRemovedMeanwhileIsNotCarried() {
        val h = half()
        val sync = Sync(h.kv)
        h.kv.batch(sync.carryOps(listOf(h.sid), bId, idOf(h.first)))
        sync.addRevocation(h.sid, bId)
        assertNull(sync.catchUp(h.sid, h.second, h.records, only(h.first)))
        assertTrue(bId !in devicesOf(h.second))
        assertNull(h.kv.get("meta", "carry:${h.sid}"))
    }

    @Test
    fun aRemovalThatEndedHalfWayRotatesTheOtherStoreOnce() {
        val h = half()
        val sync = Sync(h.kv)
        h.second.carryDevice(h.first, bId)
        h.kv.put("heads", h.sid, h.second.commit()!!)
        sync.addRevocation(h.sid, bId)
        val recs = sync.catchUp(h.sid, h.second, h.records)
        assertNotNull(recs)
        assertTrue(bId !in devicesOf(h.second))
        assertEquals(2L, JSONObject(h.kv.get("heads", h.sid)!!).getLong("epoch"))
        assertEquals("Work login", Items.title(JSONObject(h.second.read(recs!!.values.first()))))
        assertNull(sync.catchUp(h.sid, h.second, recs))
    }

    @Test
    fun aNewKitThatEndedHalfWayIsCarriedFromTheFirstStoreOnce() {
        val h = half()
        val sync = Sync(h.kv)
        val kit = kitGenerate()
        h.first.setKit(kitBox(kit, r, account), now())
        h.first.commit()
        val firstId = JSONObject(h.first.head()).getString("store")
        h.kv.batch(sync.kitFromOps(listOf(h.sid), firstId))
        val storeOf = { id: String -> h.first.takeIf { id == firstId } }
        val recs = sync.catchUp(h.sid, h.second, h.records, storeOf)
        assertNotNull(recs)
        assertEquals(2L, JSONObject(h.kv.get("heads", h.sid)!!).getLong("epoch"))
        Store.openWithKit(h.kv.get("heads", h.sid)!!, kit, r, account)
        // Only the marks are kept: the pending kit for the next sync, and no box in the clear ([HED-12]).
        assertNull(h.kv.get("meta", "kitfrom:${h.sid}"))
        assertEquals("1", h.kv.get("meta", "kit:${h.sid}"))
        assertNull(sync.catchUp(h.sid, h.second, recs!!, storeOf))
        // Reject: with the first store not open here, nothing is carried, and the mark stays for when it opens.
        h.kv.batch(sync.kitFromOps(listOf(h.sid), "elsewhere"))
        assertNull(sync.catchUp(h.sid, h.second, recs, storeOf))
        assertEquals("elsewhere", h.kv.get("meta", "kitfrom:${h.sid}"))
    }

    @Test
    fun theStepOverSeveralStoresWorksFirstAndFinishesOnlyWhenEveryStoreAgrees() {
        assertEquals("change", Change.storesStep(listOf("finish", "change")))
        assertEquals("rekey", Change.storesStep(listOf("finish", "rekey")))
        assertEquals("lost", Change.storesStep(listOf("rekey", "lost")))
        assertEquals("finish", Change.storesStep(listOf("finish", "finish")))
        assertEquals("none", Change.storesStep(listOf("finish", "drop")))
        assertEquals("drop", Change.storesStep(listOf("drop", "drop")))
        assertEquals("ask", Change.storesStep(listOf("none", "ask")))
        assertEquals("none", Change.storesStep(emptyList()))
    }

    @Test
    fun aStoreRefusedOverTheQuotaDoesNotStopTheOthersAnotherErrorDoes() {
        val synced = mutableListOf<String>()
        val refused = eachStore(listOf("a", "b", "c")) { if (it == "a") throw HttpError("quota", 507) else synced += it }
        assertEquals(listOf("a"), refused)
        assertEquals(listOf("b", "c"), synced)
        val after = mutableListOf<String>()
        val e = runCatching { eachStore(listOf("a", "b")) { if (it == "a") throw HttpError("busy", 503) else after += it } }
        assertEquals("busy", (e.exceptionOrNull() as HttpError).code)
        assertTrue(after.isEmpty())
    }
}
