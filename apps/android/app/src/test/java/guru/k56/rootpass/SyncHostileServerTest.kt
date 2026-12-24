package guru.k56.rootpass

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assert.assertFalse
import org.junit.Test
import guru.k56.rootpass.core.Device
import guru.k56.rootpass.core.CoreException
import guru.k56.rootpass.core.Store
import guru.k56.rootpass.core.enrollmentCode
import guru.k56.rootpass.core.exportBuild
import guru.k56.rootpass.core.kitBox
import guru.k56.rootpass.core.kitGenerate
import guru.k56.rootpass.core.seedGenerate
import guru.k56.rootpass.core.verifyHead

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

    /** An honest server for one store: the newest head and the records it lists; `stale` and `fork` as [SRV-6]. */
    private class Honest : StoreApi {
        var head: String? = null
        var records = mutableMapOf<String, String>()
        override fun call(method: String, path: String, body: String?): JSONObject {
            if (method == "GET") {
                val h = head ?: throw HttpError("not_found", 404)
                return JSONObject().put("head", JSONObject(h)).put("epochs", JSONArray())
                    .put("records", JSONArray(records.values.map(::JSONObject)))
            }
            val b = JSONObject(body!!)
            val sent = canon(b.getJSONObject("head"))
            val h = b.getJSONObject("head")
            head?.let {
                try {
                    verifyHead(sent, it, canon(b.optJSONArray("epochs") ?: JSONArray()), h.getString("account"), unb64(h.getString("store")))
                } catch (e: CoreException) {
                    throw HttpError(e.code(), 409)
                }
            }
            val next = mutableMapOf<String, String>()
            val present = b.getJSONArray("present")
            for (i in 0 until present.length()) records[present.getString(i)]?.let { next[present.getString(i)] = it }
            val rs = b.getJSONArray("records")
            for (i in 0 until rs.length()) next[rs.getJSONObject(i).getString("id")] = canon(rs.getJSONObject(i))
            head = sent
            records = next
            return JSONObject().put("rev", h.get("rev"))
        }

        /**
         * Another device writes `n` new items, one revision each: the server's head then stands `n` revisions ahead
         * of the head the phone agreed on, with no link to the phone's own head ([HED-2]).
         */
        fun otherDeviceWrites(device: Device, n: Int) {
            repeat(n) { i ->
                val view = Store.open(head!!, device)
                val item = JSONObject().put("v", 1).put("type", "login").put("created", 1).put("modified", 300)
                    .put("fields", JSONObject().put("title", "other-$i").put("password", "pw-other-$i"))
                val rec = view.putItem(ByteArray(0), item.toString())
                val next = view.commit()!!
                val present = JSONObject(view.body()).getJSONObject("items").keyList()
                view.erase()
                view.destroy()
                val recs = JSONArray(records.values.map(::JSONObject) + JSONObject(rec))
                call("PUT", "", "{\"head\":$next,\"present\":${JSONArray(present)},\"records\":$recs}")
            }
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

    /** A phone with four items synced with an honest server, and then one change that is not uploaded yet. */
    private fun phoneWithLocalChangeOnHonest(): Triple<Phone, Honest, String> {
        val p = Phone()
        val bank = p.put(null, "bank", "pw-bank", 100)
        for (t in listOf("mail", "shop", "work")) p.put(null, t, "pw-$t", 100)
        val server = Honest()
        assertEquals("uploaded", p.sync(server))
        p.put(bank, "bank", "new-bank-password", 200)
        return Triple(p, server, bank)
    }

    private val others = listOf("pw-other-0", "pw-other-1", "pw-other-2")

    @Test
    fun anEditNotYetUploadedSurvivesAServerHeadSeveralRevisionsAhead() {
        // SY2: the server's head verifies as newer, but it does not hold the edit made here.
        val (p, server, _) = phoneWithLocalChangeOnHonest()
        server.otherDeviceWrites(p.device, 3)
        assertEquals("merged", p.sync(server))
        assertEquals((expected + others).sorted(), p.savedPasswords())
        assertEquals("current", p.sync(server))
    }

    /** `server`, but it refuses every upload with `quota` while [full], as a server without room ([SRV-10]). */
    private class Limited(private val server: Honest) : StoreApi {
        var full = true
        override fun call(method: String, path: String, body: String?): JSONObject {
            if (method == "PUT" && full) throw HttpError("quota", 507)
            return server.call(method, path, body)
        }
    }

    @Test
    fun changesRefusedByAFullServerSyncOnceTheLimitIsRaised() {
        val (p, server, _) = phoneWithLocalChangeOnHonest()
        val api = Limited(server)
        val before = server.head
        assertEquals("quota", assertThrows(HttpError::class.java) { p.sync(api) }.code)
        p.put(null, "new", "pw-new", 210)
        assertEquals("quota", assertThrows(HttpError::class.java) { p.sync(api) }.code)
        assertEquals(before, server.head)
        assertEquals((expected + "pw-new").sorted(), p.savedPasswords())
        api.full = false
        assertEquals("pushed", p.sync(api))
        assertEquals(p.store.head(), server.head)
        assertEquals(5, server.records.size)
    }

    @Test
    fun aMergeRefusedByAFullServerLeavesTheOpenStoreAsItWas() {
        // [SRV-10]: the open store must not move on to a merged head whose records were never saved.
        val (p, server, _) = phoneWithLocalChangeOnHonest()
        server.otherDeviceWrites(p.device, 3)
        val api = Limited(server)
        val mine = p.store.head()
        assertEquals("quota", assertThrows(HttpError::class.java) { p.sync(api) }.code)
        assertEquals(mine, p.store.head())
        // The next edit is saved on top of it, and what is saved opens.
        p.put(null, "new", "pw-new", 210)
        assertEquals((expected + "pw-new").sorted(), p.savedPasswords())
        assertEquals("quota", assertThrows(HttpError::class.java) { p.sync(api) }.code)
        api.full = false
        assertEquals("merged", p.sync(api))
        // Everything from both sides, once each: the refused tries left no conflict copies.
        assertEquals((expected + others + "pw-new").sorted(), p.savedPasswords())
        assertEquals("current", p.sync(api))
    }

    @Test
    fun aPhoneWithNothingPendingStillFastForwards() {
        val (p, server, _) = phoneWithLocalChangeOnHonest()
        assertEquals("pushed", p.sync(server))
        server.otherDeviceWrites(p.device, 3)
        assertEquals("pulled", p.sync(server))
        assertEquals((expected + others).sorted(), p.savedPasswords())
    }

    @Test
    fun aRevocationMadeHereReachesAServerSeveralRevisionsAhead() {
        // SY2: a new epoch one revision after the agreed head, while the server is three revisions ahead.
        val p = Phone()
        val other = Device.create(seedGenerate(), ByteArray(32) { 9 }, p.account)
        val t = enrollmentCode()
        p.store.addDevice(t, other.enrollmentRequest(t, p.account, "Tablet", false), p.device.id(), now())
        p.store.commit()?.let { p.kv.put("heads", p.sid, it) }
        p.put(null, "bank", "pw-bank", 100)
        val server = Honest()
        assertEquals("uploaded", p.sync(server))
        server.otherDeviceWrites(p.device, 3)
        val otherId = b64(other.id())
        val rotated = p.sync.rotate(p.store, listOf(otherId), p.records)
        val head = p.store.commit()!!
        p.sync.saveRecords(p.sid, rotated, head)
        p.kv.put("heads", p.sid, head)
        p.records = rotated
        p.sync.addRevocation(p.sid, otherId)
        assertEquals("merged", p.sync(server))
        val h = JSONObject(server.head!!)
        assertEquals(2L, h.getLong("epoch"))
        val onServer = Store.open(server.head!!, p.device)
        val body = JSONObject(onServer.body())
        onServer.erase()
        onServer.destroy()
        assertEquals(false, body.getJSONObject("devices").has(otherId))
        assertEquals(4, body.getJSONObject("items").length())
        // The epoch record of the new epoch is kept for peers and export files ([ROT-5]).
        val kept = p.sync.knownEpochs(p.sid, p.store.head())
        assertEquals(1, kept.length())
        assertEquals(2L, kept.getJSONObject(0).getLong("epoch"))
    }

    @Test
    fun aPeersNewerHeadIsAnsweredWithForkWhileAnEditIsPending() {
        val (p, server, _) = phoneWithLocalChangeOnHonest()
        // Two revisions ahead of the head with the edit: one ahead would already be a fork by [HED-2] step 1.
        server.otherDeviceWrites(p.device, 3)
        val body = JSONObject().put("head", JSONObject(server.head!!)).put("epochs", JSONArray())
            .put("records", JSONArray(server.records.values.map(::JSONObject)))
        val e = assertThrows(SyncError::class.java) { p.sync.acceptPut(p.device, p.account, p.sid, p.store, p.records, body) }
        assertEquals("fork", e.message)
        assertEquals(expected, p.savedPasswords())
    }

    @Test
    fun epochRecordsFromTheServerAreKeptOnlyWhenTheyVerifyAsAChain() {
        // SY3: one hostile answer must not break every later export.
        val (p, _, _) = phoneWithLocalChange()
        val server = Keeping()
        assertEquals("uploaded", p.sync(server))
        val local = p.store.head()
        val junk = object : StoreApi {
            override fun call(method: String, path: String, body: String?) = JSONObject().put("head", JSONObject(local))
                .put("epochs", JSONArray().put(JSONObject().put("x", 1))).put("records", JSONArray(p.records.values.map(::JSONObject)))
        }
        assertEquals("current", p.sync(junk))
        assertEquals(0, JSONArray(p.kv.get("epochs", p.sid)).length())
        // A list stored by an older version is checked again when it is read, and the export still builds.
        p.kv.put("epochs", p.sid, "[{\"x\":1},\"junk\"]")
        val epochs = p.sync.knownEpochs(p.sid, local)
        assertEquals(0, epochs.length())
        val items = JSONArray(p.records.values.map(::JSONObject))
        val stores = JSONArray().put(JSONObject().put("head", JSONObject(local)).put("epochs", epochs).put("items", items))
        exportBuild(p.account, now(), canon(stores))
    }

    @Test
    fun aPeersDirectSuccessorIsAdoptedAlthoughAnEditIsPending() {
        // What a pull ends in: the peer rebased this phone's head and puts the result back, one revision on.
        val (p, _, _) = phoneWithLocalChangeOnHonest()
        val view = Store.open(p.store.head(), p.device)
        val item = JSONObject().put("v", 1).put("type", "login").put("created", 1).put("modified", 300)
            .put("fields", JSONObject().put("title", "peer").put("password", "pw-peer"))
        val rec = view.putItem(ByteArray(0), item.toString())
        val next = view.commit()!!
        view.erase()
        view.destroy()
        val body = JSONObject().put("head", JSONObject(next)).put("epochs", JSONArray())
            .put("records", JSONArray((p.records.values + rec).map(::JSONObject)))
        p.records = p.sync.acceptPut(p.device, p.account, p.sid, p.store, p.records, body).first
        assertEquals(next, p.store.head())
        assertEquals((expected + "pw-peer").sorted(), p.savedPasswords())
    }

    @Test
    fun aMergeKeepsTheStoreLevelChangesMadeHere() {
        // SY4: an approved device, a folder and a new store key made here survive a merge.
        val (p, server, _) = phoneWithLocalChangeOnHonest()
        val folder = p.store.setFolder(ByteArray(0), "Work")
        val other = Device.create(seedGenerate(), ByteArray(32) { 9 }, p.account)
        val t = enrollmentCode()
        p.store.addDevice(t, other.enrollmentRequest(t, p.account, "Tablet", false), p.device.id(), now())
        p.store.commit()
        val rotated = p.sync.rotate(p.store, emptyList(), p.records)
        val head = p.store.commit()!!
        p.sync.saveRecords(p.sid, rotated, head)
        p.kv.put("heads", p.sid, head)
        p.records = rotated
        server.otherDeviceWrites(p.device, 3)
        assertEquals("merged", p.sync(server))
        val onServer = Store.open(server.head!!, p.device)
        val body = JSONObject(onServer.body())
        onServer.erase()
        onServer.destroy()
        assertEquals("Tablet", body.getJSONObject("devices").getJSONObject(b64(other.id())).getString("label"))
        assertEquals("Work", body.getJSONObject("folders").getJSONObject(b64(folder)).getString("name"))
        assertEquals(2L, JSONObject(server.head!!).getLong("epoch"))
        assertEquals(7, body.getJSONObject("items").length())
        val onTablet = Store.open(server.head!!, other)
        onTablet.erase()
        onTablet.destroy()
        assertEquals((expected + others).sorted(), p.savedPasswords())
    }

    @Test
    fun aFolderChangeThereWinsAndAFolderRemovedHereStaysRemoved() {
        val (p, server, _) = phoneWithLocalChangeOnHonest()
        val a = p.store.setFolder(ByteArray(0), "A")
        val b = p.store.setFolder(ByteArray(0), "B")
        p.kv.put("heads", p.sid, p.store.commit()!!)
        assertEquals("pushed", p.sync(server))
        p.store.setFolder(a, "A here")
        p.store.removeFolder(b)
        p.kv.put("heads", p.sid, p.store.commit()!!)
        p.put(null, "here", "pw-here", 300)
        val view = Store.open(server.head!!, p.device)
        view.setFolder(a, "A there")
        val next = view.commit()!!
        view.erase()
        view.destroy()
        server.call("PUT", "", "{\"head\":$next,\"present\":${JSONArray(server.records.keys.toList())},\"records\":[]}")
        server.otherDeviceWrites(p.device, 2)
        assertEquals("merged", p.sync(server))
        val body = JSONObject(p.store.body())
        assertEquals("A there", body.getJSONObject("folders").getJSONObject(b64(a)).getString("name"))
        assertEquals(false, body.getJSONObject("folders").has(b64(b)))
        assertEquals(7, body.getJSONObject("items").length())
    }

    @Test
    fun aStoreRenamedHereKeepsItsNewNameInAMergeAndARenameThereWins() {
        // #175, [CLI-8]: the name is merged like a folder's name.
        val (p, server, _) = phoneWithLocalChangeOnHonest()
        assertEquals("pushed", p.sync(server))
        fun name(head: String): String {
            val s = Store.open(head, p.device)
            return JSONObject(s.body()).getString("name").also { s.erase(); s.destroy() }
        }
        fun renameThere(to: String) {
            val view = Store.open(server.head!!, p.device)
            view.rename(to)
            val next = view.commit()!!
            view.erase()
            view.destroy()
            val present = JSONArray(server.records.keys.toList())
            server.call("PUT", "", "{\"head\":$next,\"present\":$present,\"records\":[]}")
        }
        // Here: the store is renamed. There: another device adds two items and leaves the name as it was.
        p.store.rename("Renamed here")
        p.kv.put("heads", p.sid, p.store.commit()!!)
        server.otherDeviceWrites(p.device, 2)
        assertEquals("merged", p.sync(server))
        assertEquals("Renamed here", JSONObject(p.store.body()).getString("name"))
        assertEquals("Renamed here", name(server.head!!))
        // Both rename it: the server's name wins, as for a folder.
        p.store.rename("Second here")
        p.kv.put("heads", p.sid, p.store.commit()!!)
        renameThere("Renamed there")
        assertEquals("merged", p.sync(server))
        assertEquals("Renamed there", JSONObject(p.store.body()).getString("name"))
        // A name unchanged here does not undo a rename there.
        p.put(null, "later", "pw-later", 400)
        renameThere("Third there")
        assertEquals("merged", p.sync(server))
        assertEquals("Third there", JSONObject(p.store.body()).getString("name"))
        assertEquals("Third there", name(server.head!!))
    }

    @Test
    fun aRecordThePhoneLacksIsTakenFromTheServerWhereItMatches() {
        // SY5: unlock left out a record it could not read; the server holds the same one.
        val (p, server, _) = phoneWithLocalChangeOnHonest()
        assertEquals("pushed", p.sync(server))
        val lost = p.records.keys.first()
        p.records.remove(lost)
        p.kv.del("records", "${p.sid}/$lost")
        assertEquals("current", p.sync(server))
        assertEquals(4, p.records.size)
        assertEquals(expected, p.savedPasswords())
    }

    @Test
    fun aKitReplacedHereWaitsAsAMarkOnlyAndIsCarriedOntoANewerHead() {
        // #82, [KIT-4], [HED-12]: a new kit here, as Vault.replaceKit puts it in place, while another device writes.
        val (p, server, _) = phoneWithLocalChangeOnHonest()
        val r = seedGenerate()
        val kit = kitGenerate()
        val box = kitBox(kit, r, p.account)
        val rotated = p.sync.rotate(p.store, emptyList(), p.records)
        p.store.setKit(box, now())
        val head = p.store.commit()!!
        p.sync.saveRecords(p.sid, rotated, head, kit = true)
        p.records = rotated
        // Nothing held here shows the new kit box in the clear, only a mark that a kit is pending.
        fun held() = listOf("meta", "heads", "records", "epochs").flatMap { p.kv.all(it).values }.joinToString()
        assertFalse(held().contains(b64(box)))
        assertEquals("1", p.kv.get("meta", "kit:${p.sid}"))
        assertTrue(p.sync.hasPending(p.sid, head))
        server.otherDeviceWrites(p.device, 2)
        assertEquals("merged", p.sync(server))
        val merged = server.head!!
        assertEquals(2L, JSONObject(merged).getLong("epoch"))
        val byKit = Store.openWithKit(merged, kit, r, p.account)
        assertEquals(6, JSONObject(byKit.body()).getJSONObject("items").length())
        byKit.erase()
        byKit.destroy()
        assertFalse(held().contains(b64(box)))
    }

    @Test
    fun aRefusedAdoptLeavesTheOpenStoreUsable() {
        // #83, [HED-3]: a head that does not verify leaves the store at its own head, usable.
        val (p, server, _) = phoneWithLocalChangeOnHonest()
        assertEquals("pushed", p.sync(server))
        val mine = p.store.head()
        val ahead = Store.open(mine, p.device)
        val item = JSONObject().put("v", 1).put("type", "login").put("created", 1).put("modified", 300)
            .put("fields", JSONObject().put("title", "new").put("password", "pw-new"))
        ahead.putItem(ByteArray(0), item.toString())
        val newer = JSONObject(ahead.commit()!!)
        ahead.erase()
        ahead.destroy()
        val sig = newer.getString("sig")
        newer.put("sig", sig.dropLast(4) + if (sig.endsWith("AAAA")) "BBBB" else "AAAA")
        assertThrows(CoreException::class.java) { p.store.adopt(canon(newer), p.device, "[]") }
        assertEquals(mine, p.store.head())
        p.put(null, "later", "pw-later", 400)
        assertEquals("pushed", p.sync(server))
    }
}
