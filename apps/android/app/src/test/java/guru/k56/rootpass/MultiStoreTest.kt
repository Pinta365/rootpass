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

    /** The devices that every store of `open` lists, as [Vault]'s `sharedDevices` ([CLI-15] 3, AR-P7). */
    private fun shared(vararg open: Store): List<String> {
        val all = open.map { JSONObject(it.body()).getJSONObject("devices") }
        return all.first().keyList().filter { id -> all.all { it.has(id) } }
    }

    /** A's first store with B enrolled, and a second store made from it as [Vault.addStore] does. */
    private fun twoStores(): Pair<Store, Store> {
        val first = Store.create(account, "Personal", a, "A", false, ByteArray(0), now())
        val t = enrollmentCode()
        assertEquals("B", first.addDevice(t, b.enrollmentRequest(t, account, "B", false), a.id(), now()))
        first.commit()
        val made = Store.create(account, "Work", a, "A", false, ByteArray(0), now() + 1)
        val me = b64(a.id())
        for (id in shared(first)) if (id != me) made.carryDevice(first, id)
        made.carryKit(first)
        made.commit()
        return first to made
    }

    @Test
    fun aNewStoreGetsOnlyTheDevicesEveryOpenStoreLists() {
        val (first, work) = twoStores()
        // `other` lists only A: B, which `first` lists, is not passed on to a store made from both (AR-P7).
        val other = Store.create(account, "Other", a, "A", false, ByteArray(0), now())
        other.commit()
        assertEquals(setOf(b64(a.id())), shared(first, other).toSet())
        assertEquals(devicesOf(first).toSet(), devicesOf(work).toSet())
    }

    /** A store made on another device with its own view of the identity's devices and kit. */
    private fun madeElsewhere(devices: List<Pair<String, Store>>, kit: ByteArray = ByteArray(0)): Store {
        val w = Store.create(account, "Made elsewhere", a, "A", false, kit, now())
        for ((id, from) in devices) w.carryDevice(from, id)
        w.commit()
        return w
    }

    @Test
    fun anAcceptedStoreLosesADeviceTheOpenStoresDoNotAllListWithARotation() {
        val first = Store.create(account, "Personal", a, "A", false, ByteArray(0), now())
        val t = enrollmentCode()
        first.addDevice(t, b.enrollmentRequest(t, account, "B", false), a.id(), now())
        first.commit()
        val sel = Store.create(account, "Work", a, "A", false, ByteArray(0), now())
        sel.commit()
        val w = madeElsewhere(listOf(b64(b.id()) to first))
        val out = Sync(MemKv()).align(w, emptyMap(), sel, shared(sel, first))
        assertEquals(false, out.kit)
        assertEquals(setOf(b64(a.id())), devicesOf(w).toSet())
        val head = w.commit()!!
        assertEquals(2L, JSONObject(head).getLong("epoch"))
        assertTrue(runCatching { Store.open(head, b) }.isFailure)
    }

    /** [CLI-15] 5: whoever made the store knows its first key, whatever devices it lists (AR-P7). */
    @Test
    fun anAcceptedStoreGetsADeviceEveryOpenStoreListsAndAlwaysANewKey() {
        val (first, _) = twoStores()
        val sync = Sync(MemKv())
        val w = madeElsewhere(emptyList())
        assertEquals(false, sync.align(w, emptyMap(), first, shared(first)).kit)
        assertTrue(b64(b.id()) in devicesOf(w))
        val head = w.commit()!!
        assertEquals(2L, JSONObject(head).getLong("epoch"))
        Store.open(head, b)
        // A store that lists exactly the right devices is rekeyed too.
        val v = madeElsewhere(listOf(b64(b.id()) to first))
        sync.align(v, emptyMap(), first, shared(first))
        assertEquals(2L, JSONObject(v.commit()!!).getLong("epoch"))
        // One that got a new key here already (a store brought to the current password) is not rekeyed twice.
        sync.align(v, emptyMap(), first, shared(first), rekeyed = true)
        assertEquals(2L, JSONObject(v.commit() ?: v.head()).getLong("epoch"))
    }

    /** [CLI-15] 5: a device id every open store lists, but listed with other keys, is replaced (AR-P7). */
    @Test
    fun anAcceptedStoreDoesNotKeepAnotherDeviceUnderAKnownId() {
        val (first, _) = twoStores()
        val id = b64(b.id())
        val impostor = deviceWithId(r, account, b.id())
        val other = Store.create(account, "Other", impostor, "B", false, ByteArray(0), now())
        other.commit()
        val w = madeElsewhere(listOf(id to other))
        Store.open(w.head(), impostor)
        Sync(MemKv()).align(w, emptyMap(), first, shared(first))
        val head = w.commit()!!
        fun entry(s: Store) = canon(JSONObject(s.body()).getJSONObject("devices").getJSONObject(id))
        assertEquals(entry(first), entry(w))
        Store.open(head, b)
        assertTrue(runCatching { Store.open(head, impostor) }.isFailure)
    }

    @Test
    fun anAcceptedStoreWithAnOlderKitGetsTheOpenStoresKitANewerOneIsRefused() {
        val oldKit = kitGenerate()
        val w = madeElsewhere(emptyList(), kitBox(oldKit, r, account))
        val sel = Store.create(account, "Personal", a, "A", false, ByteArray(0), now())
        val sync = Sync(MemKv())
        // Reject: the open store has no kit, so the kit of the other store is not known here.
        assertEquals("newer_kit", runCatching { sync.align(w, emptyMap(), sel, shared(sel)) }.exceptionOrNull()?.message)
        val newKit = kitGenerate()
        sel.setKit(kitBox(newKit, r, account), now() + 60)
        sel.commit()
        assertEquals(true, sync.align(w, emptyMap(), sel, shared(sel)).kit)
        val head = w.commit()!!
        Store.openWithKit(head, newKit, r, account)
        assertTrue(runCatching { Store.openWithKit(head, oldKit, r, account) }.isFailure)
        // Reject: a kit newer than the open store's, before anything changes.
        val v = madeElsewhere(emptyList())
        v.setKit(kitBox(kitGenerate(), r, account), now() + 600)
        v.commit()
        val before = v.head()
        assertEquals("newer_kit", runCatching { sync.align(v, emptyMap(), sel, shared(sel)) }.exceptionOrNull()?.message)
        assertEquals(before, v.commit() ?: v.head())
    }

    @Test
    fun aNewStoreWaitsForAnApprovalOrAKitNotYetCarriedIntoEveryStore() {
        val kv = MemKv()
        val sync = Sync(kv)
        assertTrue(!sync.pendingMarks(listOf("s")))
        kv.batch(sync.carryOps(listOf("s"), b64(b.id()), "first"))
        assertTrue(sync.pendingMarks(listOf("s")))
        kv.del("meta", "carry:s")
        kv.batch(sync.kitFromOps(listOf("s"), "first"))
        assertTrue(sync.pendingMarks(listOf("s")))
        kv.del("meta", "kitfrom:s")
        assertTrue(!sync.pendingMarks(listOf("s")))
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
    fun aStoreRefusedOverTheQuotaOrAsTooLargeDoesNotStopTheOthersAnotherErrorDoes() {
        val synced = mutableListOf<String>()
        val refused = eachStore(listOf("a", "b", "c")) {
            when (it) {
                "a" -> throw HttpError("quota", 507)
                "b" -> throw HttpError("too_large", 413)
                else -> synced += it
            }
        }
        assertEquals(mapOf("a" to "quota", "b" to "too_large"), refused)
        assertEquals(listOf("c"), synced)
        val after = mutableListOf<String>()
        val e = runCatching { eachStore(listOf("a", "b")) { if (it == "a") throw HttpError("busy", 503) else after += it } }
        assertEquals("busy", (e.exceptionOrNull() as HttpError).code)
        assertTrue(after.isEmpty())
    }
}
