package guru.k56.rootpass

import org.json.JSONArray
import org.json.JSONObject
import guru.k56.rootpass.core.CoreException
import guru.k56.rootpass.core.Device
import guru.k56.rootpass.core.Store
import guru.k56.rootpass.core.chainEpochs
import guru.k56.rootpass.core.kitSignRegister
import guru.k56.rootpass.core.verifyHead

class SyncError(code: String) : Exception(code)

/**
 * [CLI-15] 1: sync each store of `ids` in turn with `one`. A store the server refuses over its quota ([SRV-10] `quota`),
 * or that is too large to sync ([SRV-28], [LIM-1] `too_large`), does not stop the others; any other error does. Returns the
 * stores refused, with the code.
 */
inline fun eachStore(ids: List<String>, one: (String) -> Unit): Map<String, String> {
    val refused = linkedMapOf<String, String>()
    for (sid in ids) {
        try {
            one(sid)
        } catch (e: HttpError) {
            if (e.code != "quota" && e.code != "too_large") throw e
            refused[sid] = e.code
        }
    }
    return refused
}

/** What the server needs to register a device ([SRV-3]): the identity, its verified log and an account proof. */
interface AccountProver {
    val account: String
    fun log(): JSONArray
    fun prove(challenge: ByteArray, recipient: String): JSONObject
}

/** Where a store syncs to: rootpassd, or another device over a direct link ([PER-2]). Errors are [HttpError]s. */
interface StoreApi {
    fun call(method: String, path: String, body: String? = null): JSONObject
}

/** A client for one rootpassd origin ([SRV-11]), like the extension's `server()` in sync.js. */
class SyncServer(url: String) : StoreApi {
    val origin: String = Http.origin(url) ?: throw SyncError("bad_url")

    init {
        if (origin != url.trim().trimEnd('/')) throw SyncError("bad_url")
    }

    private var token: String? = null

    val signedIn get() = token != null

    override fun call(method: String, path: String, body: String?): JSONObject {
        val text = Http.call("$origin/v0$path", method, body, token)
        return if (text.isEmpty()) JSONObject() else JSONObject(text)
    }

    /** First sign-in of this device with a rootcard account proof ([SRV-3], [SRV-4]). */
    fun register(rootcard: AccountProver, device: Device) {
        val challenge = call("POST", "/challenge", JSONObject().put("account", rootcard.account).toString()).getString("challenge")
        val proof = rootcard.prove(unb64(challenge), origin)
        val body = JSONObject()
            .put("log", rootcard.log())
            .put("proof", proof)
            .put("device", b64(device.id()))
            .put("auth", "ed25519:${b64(device.authPublic())}")
        token = call("POST", "/register", body.toString()).getString("token")
    }

    /**
     * A password identity at the server ([SRV-21], [SRV-22]): signed with this device's auth key. `by` is `device` (the
     * identity's first device registers itself and gets a session), `approver` (it adds an enrolled device) or
     * `kit-key` (it sets the kit's auth key, [KIT-5]).
     */
    fun registerPassword(by: String, account: String, device: Device, id: ByteArray = device.id(), auth: ByteArray = device.authPublic()) {
        val challenge = call("POST", "/challenge", JSONObject().put("account", account).toString()).getString("challenge")
        val sig = b64(device.signRegister(by, account, id, auth, unb64(challenge), origin))
        val key = "ed25519:${b64(auth)}"
        when (by) {
            "device" -> {
                val body = JSONObject().put("account", account).put("device", b64(id)).put("auth", key).put("by", by)
                    .put("nonce", challenge).put("sig", sig)
                token = call("POST", "/register", body.toString()).getString("token")
            }
            "approver" -> call("POST", "/devices", JSONObject().put("device", b64(id)).put("auth", key).put("nonce", challenge).put("sig", sig).toString())
            else -> call("PUT", "/kit", JSONObject().put("auth", key).put("nonce", challenge).put("sig", sig).toString())
        }
    }

    /** Register this device with the kit `auth` key, after a kit unlock ([SRV-21], [KIT-5]). */
    fun registerWithKit(account: String, device: Device, kit: String, r: ByteArray) {
        val challenge = call("POST", "/challenge", JSONObject().put("account", account).toString()).getString("challenge")
        val id = device.id()
        val auth = device.authPublic()
        val sig = kitSignRegister(kit, r, account, id, auth, unb64(challenge), origin)
        val body = JSONObject().put("account", account).put("device", b64(id)).put("auth", "ed25519:${b64(auth)}").put("by", "kit")
            .put("nonce", challenge).put("sig", b64(sig))
        token = call("POST", "/register", body.toString()).getString("token")
    }

    /** Delete everything the server holds for the identity, with a fresh rootcard proof ([SRV-9]). Needs a session. */
    fun forget(rootcard: AccountProver) {
        val challenge = call("POST", "/challenge", JSONObject().put("account", rootcard.account).toString()).getString("challenge")
        val proof = rootcard.prove(unb64(challenge), origin)
        call("POST", "/forget", JSONObject().put("log", rootcard.log()).put("proof", proof).toString())
        token = null
    }

    /** The same for a password identity, signed by this session's device ([SRV-9]). */
    fun forgetPassword(account: String, device: Device) {
        val challenge = call("POST", "/challenge", JSONObject().put("account", account).toString()).getString("challenge")
        val sig = device.signForget(account, unb64(challenge), origin)
        call("POST", "/forget", JSONObject().put("nonce", challenge).put("sig", b64(sig)).toString())
        token = null
    }

    /** Later sign-ins with the device's auth key ([SRV-5]). */
    fun login(account: String, device: Device) {
        val challenge = call("POST", "/challenge", JSONObject().put("account", account).toString()).getString("challenge")
        val sig = device.signLogin(account, unb64(challenge), origin)
        val body = JSONObject().put("account", account).put("device", b64(device.id())).put("nonce", challenge).put("sig", b64(sig))
        token = call("POST", "/login", body.toString()).getString("token")
    }

    fun logout() {
        if (token != null) {
            try {
                call("POST", "/logout", "{}")
            } catch (_: Exception) {
            }
        }
        token = null
    }

    /** Forget a session the server ended. */
    fun drop() {
        token = null
    }
}

/**
 * This device's keys for a sync. During a master password change a device holds keys from both halves, and a head
 * written before or after the change opens with one of them ([PW-9], [PW-13]): [all] is tried in order, [use] learns
 * which keys opened the store the sync leaves open, and the ids in [ownIds] (this device under another id) are not
 * carried over as another device.
 */
class Keys(val device: Device, val others: List<Device> = emptyList(), val ownIds: Set<String> = emptySet(), val use: (Device) -> Unit = {}) {
    val all: List<Device> get() = listOf(device) + others

    /** Open `head` with the first keys that open it. → the first keys' error when none does */
    fun open(head: String): Pair<Store, Device> {
        var first: Exception? = null
        for (d in all) {
            try {
                return Store.open(head, d) to d
            } catch (e: CoreException) {
                if (first == null) first = e
            }
        }
        throw first ?: IllegalStateException("no keys")
    }
}

/**
 * Sync with rootpassd (SPEC §11, [CLI-8]), a port of the extension's sync.js. Per store the device keeps, in `meta`,
 * `base:<store>` (the last head both sides agreed on) and `dirty:<store>` (ids of items changed since). Every head
 * from the server is verified against the newest head held before use ([HED-2], [HED-3]).
 */
class Sync(private val db: Kv) {
    class Result(val records: MutableMap<String, String>, val outcome: String)

    fun listed(store: Store): JSONObject = JSONObject(store.body()).getJSONObject("items")

    fun markDirty(storeId: String, id: String) {
        val key = "dirty:$storeId"
        val dirty = db.get("meta", key)?.let(::JSONObject) ?: JSONObject()
        dirty.put(id, true)
        db.put("meta", key, dirty.toString())
    }

    fun recordsOf(storeId: String): MutableMap<String, String> {
        val out = mutableMapOf<String, String>()
        for ((k, v) in db.all("records")) if (k.startsWith("$storeId/")) out[k.removePrefix("$storeId/")] = v
        return out
    }

    /**
     * Keep a store's new state in one batch (SY5): `records` (all the head lists, or null to leave them as they are),
     * the head, and the meta that goes with it where given (`kit` marks a kit replaced in this head as pending,
     * [KIT-4]; `ops`, more writes in the same batch). A process that ends half-way never leaves a head without its
     * records.
     */
    fun keep(
        storeId: String,
        records: Map<String, String>?,
        head: String,
        base: String? = null,
        dirty: String? = null,
        epochs: String? = null,
        kit: Boolean = false,
        ops: List<Kv.Op> = emptyList(),
    ) {
        val ops = ops.toMutableList()
        if (records != null) {
            for (k in db.all("records").keys) {
                if (k.startsWith("$storeId/") && k.removePrefix("$storeId/") !in records) ops.add(Kv.Op("records", k, null))
            }
            for ((id, r) in records) ops.add(Kv.Op("records", "$storeId/$id", r))
        }
        if (epochs != null) ops.add(Kv.Op("epochs", storeId, epochs))
        if (base != null) ops.add(Kv.Op("meta", "base:$storeId", base))
        if (dirty != null) ops.add(Kv.Op("meta", "dirty:$storeId", dirty))
        // Only a mark: the new kit box is in the head's encrypted body and is never kept in the clear ([HED-12]).
        if (kit) ops.add(Kv.Op("meta", "kit:$storeId", "1"))
        ops.add(Kv.Op("heads", storeId, head))
        db.batch(ops)
    }

    /** All the records the head lists, written at once with the head (SY5). */
    fun saveRecords(storeId: String, records: Map<String, String>, head: String, kit: Boolean = false) =
        keep(storeId, records, head, kit = kit)

    /**
     * Keep a change made on this device in one batch (SY5): the item records written (`id → record`) or removed
     * (`id → null`), the new head if there is one, and the changed-item marks for the next sync ([CLI-8]).
     */
    fun saveChange(storeId: String, head: String?, changed: Map<String, String?>) {
        val dirty = db.get("meta", "dirty:$storeId")?.let(::JSONObject) ?: JSONObject()
        val ops = mutableListOf<Kv.Op>()
        for ((id, rec) in changed) {
            ops.add(Kv.Op("records", "$storeId/$id", rec))
            dirty.put(id, true)
        }
        ops.add(Kv.Op("meta", "dirty:$storeId", dirty.toString()))
        if (head != null) ops.add(Kv.Op("heads", storeId, head))
        db.batch(ops)
    }

    /**
     * The epoch records kept for a store, with the head's own ([ROT-4]); passed on to the server, peers and export
     * files ([EXP-1]). Only those that verify as a chain back from `head`, a head this device has verified ([ROT-5]):
     * the stored list is checked again here, and `extra` (records that came with `head`) can only add links to it.
     */
    fun knownEpochs(storeId: String, head: String, extra: JSONArray? = null): JSONArray {
        val list = JSONArray()
        val stored = try {
            db.get("epochs", storeId)?.let(::JSONArray)
        } catch (_: org.json.JSONException) {
            null
        }
        for (a in listOfNotNull(stored, extra)) for (i in 0 until a.length()) list.put(a.get(i))
        return try {
            JSONArray(chainEpochs(head, list.toString()))
        } catch (_: CoreException) {
            JSONArray(chainEpochs(head, "[]"))
        }
    }

    /**
     * Whether this device holds changes the agreed head lacks ([CLI-8]): a head of its own, changed items, or a pending
     * revocation or kit. Only a device with none may fast-forward to a newer head; a newer head is not shown to extend
     * the device's own ([HED-2]).
     */
    fun hasPending(storeId: String, local: String): Boolean {
        val base = db.get("meta", "base:$storeId")
        val dirty = db.get("meta", "dirty:$storeId")?.let(::JSONObject) ?: JSONObject()
        return (base != null && base != local) || dirty.length() > 0 || pendingRevocations(storeId).isNotEmpty() ||
            db.get("meta", "kit:$storeId") != null
    }

    /** Keep a head both sides agreed on, with its records if they changed, in one batch. */
    private fun agreed(storeId: String, head: String, extra: JSONArray? = null, records: Map<String, String>? = null) {
        keep(storeId, records, head, base = head, dirty = "{}", epochs = canon(knownEpochs(storeId, head, extra)))
    }

    private fun readOr(store: Store, rec: String?): JSONObject? = try {
        rec?.let { JSONObject(store.read(it)) }
    } catch (_: CoreException) {
        null
    }

    /**
     * The record of every item `store` lists ([HED-11], [SRV-7]): the one that was sent, or else the one held here,
     * whichever the store's head accepts. So a sender can neither replace a good record with a damaged one nor make
     * the device drop one by leaving it out. `close` erases the store afterwards. → SyncError `incomplete`
     */
    private fun listedRecords(
        store: Store,
        sent: Map<String, String>,
        held: Map<String, String>,
        close: Boolean,
    ): MutableMap<String, String> {
        try {
            val recs = mutableMapOf<String, String>()
            for (id in listed(store).keyList()) {
                recs[id] = listOfNotNull(sent[id], held[id]).firstOrNull { readOr(store, it) != null }
                    ?: throw SyncError("incomplete")
            }
            return recs
        } finally {
            if (close) {
                store.erase()
                store.destroy()
            }
        }
    }

    /** Revoke devices and rotate the store key ([ROT-1]). Returns the new records; the caller commits. */
    fun rotate(store: Store, revoke: List<String>, records: Map<String, String>): MutableMap<String, String> {
        val ids = ByteArray(revoke.size * 16)
        revoke.forEachIndexed { i, d -> unb64(d).copyInto(ids, i * 16) }
        val all = JSONArray()
        for (id in listed(store).keyList()) all.put(JSONObject(records[id] ?: throw SyncError("incomplete")))
        val out = mutableMapOf<String, String>()
        val rotated = JSONArray(store.rotate(ids, canon(all)))
        for (i in 0 until rotated.length()) {
            val r = rotated.getJSONObject(i)
            out[r.getString("id")] = canon(r)
        }
        return out
    }

    /**
     * Tell the server to forget revoked devices once the rotation is uploaded ([SRV-4]). Each removal is signed by
     * this device over a fresh challenge for the server at [origin] ([SRV-23]). A device in [listed] (those the store
     * still lists) was not rotated out yet: its mark stays, so that the next unlock or sync does it ([CLI-15] 4, #121).
     */
    fun finishRevocations(
        api: StoreApi, storeId: String, device: Device, account: String, origin: String, listed: Set<String>, keepMarks: Boolean = false,
    ) {
        val key = "revoke:$storeId"
        val list = db.get("meta", key)?.let(::JSONArray) ?: JSONArray()
        for (i in 0 until list.length()) {
            val d = list.getString(i)
            try {
                val challenge = api.call("POST", "/challenge", JSONObject().put("account", account).toString()).getString("challenge")
                val sig = device.signRemove(account, unb64(d), unb64(challenge), origin)
                api.call("POST", "/devices/$d/remove", JSONObject().put("nonce", challenge).put("sig", b64(sig)).toString())
            } catch (e: HttpError) {
                if (e.code != "not_found") throw e
            }
        }
        // `keepMarks`: the store's rotation did not reach the server (refused over its quota), so the device is removed
        // at the server now, and the mark stays until the rotation is uploaded ([CLI-15] 1).
        if (!keepMarks) db.put("meta", key, JSONArray((0 until list.length()).map(list::getString).filter { it in listed }).toString())
    }

    /** Forget a pending new kit once a sync agreed on a head that holds it ([KIT-4]). */
    fun finishKit(storeId: String) = db.del("meta", "kit:$storeId")

    fun pendingRevocations(storeId: String): List<String> {
        val a = db.get("meta", "revoke:$storeId")?.let(::JSONArray) ?: return emptyList()
        return (0 until a.length()).map { a.getString(it) }
    }

    fun addRevocation(storeId: String, device: String) {
        val list = (pendingRevocations(storeId) + device).distinct()
        db.put("meta", "revoke:$storeId", JSONArray(list).toString())
    }

    /** Devices approved for every store that are not in this one yet ([CLI-15] 4): device id → the store it was approved in. */
    fun pendingCarries(storeId: String): Map<String, String> {
        val o = db.get("meta", "carry:$storeId")?.let(::JSONObject) ?: return emptyMap()
        return o.keyList().associateWith { o.getString(it) }
    }

    /**
     * The marks that bring device `device`, approved in store `from`, into each store of `storeIds` ([CLI-15] 4), as
     * batch operations.
     */
    fun carryOps(storeIds: Collection<String>, device: String, from: String): List<Kv.Op> = storeIds.map {
        Kv.Op("meta", "carry:$it", JSONObject(pendingCarries(it) + (device to from)).toString())
    }

    /** The marks that bring a new kit from store `from` into each store of `storeIds` ([CLI-15] 4), as batch operations. */
    fun kitFromOps(storeIds: Collection<String>, from: String): List<Kv.Op> = storeIds.map { Kv.Op("meta", "kitfrom:$it", from) }

    /**
     * [CLI-15] 3: whether a device change for every store still waits in `carry:` or `kitfrom:` for one of `storeIds`
     * (after [catchUp]): a new store made now would miss that device or that kit. As the extension's sync.js.
     */
    fun pendingMarks(storeIds: Collection<String>): Boolean =
        storeIds.any { pendingCarries(it).isNotEmpty() || db.get("meta", "kitfrom:$it") != null }

    /** What [align] changed: the store's records after it, and whether its kit was replaced. */
    class Aligned(val records: MutableMap<String, String>, val kit: Boolean)

    /**
     * [CLI-15] 5: bring a store found at the server or a peer in line with the open stores before it is kept. `ref` is
     * the selected store and `shared` the devices that every open store lists. Any device that is not in `shared`, or
     * that the store lists with other keys than `ref` does, is removed; the devices it lacks are carried in from `ref`;
     * an older kit is replaced by the kit of `ref` ([KIT-4]). The store always gets a new key, unless it just got one
     * here (`rekeyed`): whoever made it knows the old one, whatever devices it lists (AR-P7). → `newer_kit`, before
     * anything changes, when the store has a kit that is not older than, and not the same as, the one of `ref`, or `ref`
     * has none. As the extension's sync.js.
     */
    fun align(store: Store, records: Map<String, String>, ref: Store, shared: List<String>, rekeyed: Boolean = false): Aligned {
        val body = JSONObject(store.body())
        val devices = body.getJSONObject("devices")
        val refBody = JSONObject(ref.body())
        val refDevices = refBody.getJSONObject("devices")
        val kit = body.optJSONObject("kit")
        val refKit = refBody.optJSONObject("kit")
        val otherKit = kit?.optString("box") != refKit?.optString("box")
        if (kit != null && otherKit && !(refKit != null && kit.optLong("added") <= refKit.optLong("added"))) throw SyncError("newer_kit")
        fun same(id: String): Boolean {
            val there = devices.getJSONObject(id)
            val here = refDevices.optJSONObject(id) ?: return false
            return listOf("box", "auth").all { there.getString(it) == here.getString(it) }
        }
        val gone = devices.keyList().filter { it !in shared || !same(it) }
        val out = if (!rekeyed || gone.isNotEmpty() || otherKit) rotate(store, gone, records) else records.toMutableMap()
        for (id in shared) if (!devices.has(id) || id in gone) store.carryDevice(ref, id)
        if (otherKit) store.carryKit(ref)
        return Aligned(out, otherKit)
    }

    /**
     * [CLI-15] 4: a device change made for every store (a device approved or removed, a new kit) that did not reach
     * this one, because it ended half-way. It waits in `carry:`, `revoke:` or `kitfrom:<store>` and is made here: an
     * approved device is carried over from `storeOf(from)`, the store it was approved in, and from no other (a store
     * accepted by mistake cannot pass its devices on, AR-P7); a removal rotates the key; a new kit rotates the key and
     * is carried over from `storeOf(id)`, the store that got it first (its box is never kept in the clear, [HED-12]).
     * Returns the store's new records, or null when nothing changed.
     */
    fun catchUp(
        storeId: String,
        store: Store,
        records: Map<String, String>,
        storeOf: (String) -> Store? = { null },
    ): MutableMap<String, String>? {
        val revoke = pendingRevocations(storeId)
        val carry = pendingCarries(storeId)
        var carried = false
        if (carry.isNotEmpty()) {
            val listed = JSONObject(store.body()).getJSONObject("devices")
            val left = mutableMapOf<String, String>()
            for ((id, from) in carry) {
                if (listed.has(id) || id in revoke) continue
                val source = storeOf(from)
                // Not open here now: carried at a later unlock or sync. Open and no longer listing it: removed there since.
                if (source == null) left[id] = from
                if (source == null || !JSONObject(source.body()).getJSONObject("devices").has(id)) continue
                store.carryDevice(source, id)
                carried = true
            }
            val mark = if (left.isEmpty()) null else JSONObject(left as Map<*, *>).toString()
            val head = store.commit()
            db.batch(listOfNotNull(head?.let { Kv.Op("heads", storeId, it) }, Kv.Op("meta", "carry:$storeId", mark)))
        }
        val devices = JSONObject(store.body()).getJSONObject("devices")
        val gone = revoke.filter { devices.has(it) }
        val kitFrom = db.get("meta", "kitfrom:$storeId")
        val kitSource = kitFrom?.let(storeOf)
        fun kitOf(s: Store) = JSONObject(s.body()).optJSONObject("kit")?.optString("box")
        val kitHere = kitSource != null && kitOf(kitSource) != kitOf(store)
        // In place already: done. Its store not open here now: carried at a later unlock or sync.
        if (kitSource != null && !kitHere) db.del("meta", "kitfrom:$storeId")
        if (gone.isEmpty() && !kitHere) return if (carried) records.toMutableMap() else null
        val rotated = rotate(store, gone, records)
        if (kitHere) store.carryKit(kitSource!!)
        val done = if (kitHere) listOf(Kv.Op("meta", "kitfrom:$storeId", null)) else emptyList()
        keep(storeId, rotated, store.commit() ?: store.head(), kit = kitHere, ops = done)
        return rotated
    }

    /**
     * Sync one open store in place: `store` may adopt a newer head, or be replaced by a rebased one (returned by
     * [replace]). Returns the records the store lists and the outcome.
     */
    fun syncStore(
        api: StoreApi,
        device: Device,
        account: String,
        storeId: String,
        storeIn: Store,
        recordsIn: MutableMap<String, String>,
        replace: (Store) -> Unit,
    ): Result = syncStore(api, Keys(device), account, storeId, storeIn, recordsIn, replace)

    /** [syncStore] with this device's keys of both halves during a master password change ([PW-9]). */
    fun syncStore(
        api: StoreApi,
        keys: Keys,
        account: String,
        storeId: String,
        storeIn: Store,
        recordsIn: MutableMap<String, String>,
        replace: (Store) -> Unit,
    ): Result {
        val store = storeIn
        var records = recordsIn
        val sid = unb64(storeId)
        val path = "/stores/$storeId"
        repeat(4) {
            val local = store.head()
            val remote = try {
                api.call("GET", path)
            } catch (e: HttpError) {
                if (e.code != "not_found") throw e
                null
            }

            fun push(head: String, recs: Map<String, String>, have: Map<String, String>?, from: Store = store): String {
                val present = listed(from).keyList()
                val send = JSONArray()
                for (id in present) {
                    val r = JSONObject(recs[id] ?: throw SyncError("incomplete"))
                    if (have?.get(id) != "${r.get("epoch")}/${r.get("rev")}") send.put(r)
                }
                val epochs = knownEpochs(storeId, head)
                val body = "{\"head\":$head,\"present\":${JSONArray(present)},\"records\":$send,\"epochs\":$epochs}"
                return try {
                    api.call("PUT", path, body)
                    "ok"
                } catch (e: HttpError) {
                    when (e.code) {
                        "stale" -> "stale"
                        "fork" -> "fork"
                        else -> throw e
                    }
                }
            }

            if (remote == null) {
                if (push(local, records, null) != "ok") return@repeat
                agreed(storeId, local)
                return Result(records, "uploaded")
            }
            val remoteHead = canon(remote.getJSONObject("head"))
            val remoteEpochs = remote.getJSONArray("epochs")
            val epochs = canon(remoteEpochs)
            // The server's epoch records are kept only once the head they come with is verified ([ROT-5]).
            val remoteRecords = mutableMapOf<String, String>()
            val remoteRevs = mutableMapOf<String, String>()
            val rr = remote.getJSONArray("records")
            for (i in 0 until rr.length()) {
                val r = rr.getJSONObject(i)
                remoteRecords[r.getString("id")] = canon(r)
                remoteRevs[r.getString("id")] = "${r.get("epoch")}/${r.get("rev")}"
            }
            // Records the phone lacks (unlock leaves out one it cannot read: an interrupted write, a damaged disk) are
            // taken from the server where they match the phone's own head ([HED-11], SY5); nothing else changes.
            val missing = listed(store).keyList().filter { it !in records }
            if (missing.isNotEmpty()) {
                val fixed = records.toMutableMap()
                for (id in missing) {
                    val r = remoteRecords[id] ?: continue
                    if (readOr(store, r) != null) fixed[id] = r
                }
                if (fixed.size > records.size) {
                    records = fixed
                    keep(storeId, records, local)
                }
            }
            if (remoteHead == local) {
                agreed(storeId, local, remoteEpochs)
                return Result(records, "current")
            }
            var order = try {
                verifyHead(remoteHead, local, epochs, account, sid)
                "newer"
            } catch (e: CoreException) {
                e.code()
            }
            // A newer head is not shown to extend ours ([HED-2]): the path follows from this device's own state.
            val pending = hasPending(storeId, local)
            if (order == "newer" && !pending) {
                // Fast-forward: nothing here since the agreed head, so the server's head loses nothing ([HED-3]). The
                // records are checked with a separate view first, so a refused head leaves the open store as it was.
                val (probe, opener) = keys.open(remoteHead)
                val recs = listedRecords(probe, remoteRecords, records, close = true)
                store.adopt(remoteHead, opener, epochs)
                keys.use(opener)
                agreed(storeId, remoteHead, remoteEpochs, recs)
                return Result(recs, "pulled")
            }
            if (order == "stale") {
                // Ours is ahead: upload what the server lacks. It checks that ours extends its head.
                when (push(local, records, remoteRevs)) {
                    "stale" -> return@repeat
                    "ok" -> {
                        agreed(storeId, local)
                        return Result(records, "pushed")
                    }
                    else -> order = "fork"
                }
            }
            // With changes here, a head that is newer than ours, or that does not follow from ours (a rotation made
            // here, a fork), is checked against the agreed head instead and the changes are re-applied on top of it.
            if (order != "fork" && !pending) throw SyncError(order)

            // Both changed since the last agreed head: rebase the local changes onto the server's head ([CLI-8]).
            // A device that never agreed on a head rebases a newer head on its own: a conflict copy too many at
            // worst, never a lost edit.
            val base = db.get("meta", "base:$storeId") ?: (if (order == "newer") local else throw SyncError(order))
            try {
                verifyHead(remoteHead, base, epochs, account, sid)
            } catch (e: CoreException) {
                throw SyncError(e.code())
            }
            val baseStore = keys.open(base).first
            val baseBody = JSONObject(baseStore.body())
            val baseItems = baseBody.getJSONObject("items")
            baseStore.erase()
            baseStore.destroy()
            val dirty = db.get("meta", "dirty:$storeId")?.let(::JSONObject) ?: JSONObject()
            val (fresh, opener) = keys.open(remoteHead)
            val remoteItems = listed(fresh)
            val localItems = listed(store)
            // Nothing the server sent is kept unchecked, and nothing held here is dropped for it ([HED-11]).
            val recs = try {
                listedRecords(fresh, remoteRecords, records, close = false)
            } catch (e: SyncError) {
                fresh.erase()
                fresh.destroy()
                throw e
            }
            fun rev(items: JSONObject, id: String): Any? = items.optJSONObject(id)?.opt("rev")
            for (id in dirty.keyList()) {
                val remoteChanged = rev(remoteItems, id) != rev(baseItems, id)
                if (localItems.has(id)) {
                    val mine = readOr(store, records[id]) ?: continue
                    val theirs = readOr(fresh, remoteRecords[id])
                    if (!remoteChanged || theirs == null) {
                        recs[id] = fresh.putItem(unb64(id), mine.toString())
                        continue
                    }
                    // The same edit on both sides (an upload that was not recorded here as agreed): nothing to merge.
                    if (canon(mine) == canon(theirs)) continue
                    // Two edits of one item: the later `modified` wins (the server's on a tie); the other version is
                    // kept as a marked conflict copy ([CLI-8], [FLD-6]).
                    val mineWins = mine.optLong("modified") > theirs.optLong("modified")
                    val lose = if (mineWins) theirs else mine
                    if (mineWins) recs[id] = fresh.putItem(unb64(id), mine.toString())
                    val copy = fresh.putItem(ByteArray(0), Items.conflictCopy(lose, id).toString())
                    recs[JSONObject(copy).getString("id")] = copy
                } else if (remoteItems.has(id) && !remoteChanged) {
                    // Deleted here, unchanged there: delete. An edit there wins over a delete here.
                    fresh.removeItem(unb64(id))
                    recs.remove(id)
                }
            }
            // Store-level changes made here since the agreed head are made again on top ([CLI-8]): a device approved
            // here, and a folder added, renamed or removed here, or a new name of the store, where the server's side
            // left it as it was (the server's wins when both changed it, as on a tie).
            val pendingRevoke = pendingRevocations(storeId)
            val localBody = JSONObject(store.body())
            val freshBody = JSONObject(fresh.body())
            val baseDevices = baseBody.getJSONObject("devices")
            val freshDevices = freshBody.getJSONObject("devices")
            for (id in localBody.getJSONObject("devices").keyList()) {
                // This device's own new id after a master password change is not carried: the change is made again.
                if (id in keys.ownIds) continue
                if (!baseDevices.has(id) && !freshDevices.has(id) && id !in pendingRevoke) fresh.carryDevice(store, id)
            }
            fun folder(body: JSONObject, id: String): String? =
                body.optJSONObject("folders")?.optJSONObject(id)?.optString("name")
            val folderIds = (localBody.optJSONObject("folders")?.keyList().orEmpty() +
                baseBody.optJSONObject("folders")?.keyList().orEmpty()).toSet()
            for (id in folderIds) {
                val mine = folder(localBody, id)
                if (mine == folder(baseBody, id) || folder(freshBody, id) != folder(baseBody, id)) continue
                if (mine == null) fresh.removeFolder(unb64(id)) else fresh.setFolder(unb64(id), mine)
            }
            val nameHere = localBody.optString("name")
            val nameAgreed = baseBody.optString("name")
            if (nameHere != nameAgreed && freshBody.optString("name") == nameAgreed) fresh.rename(nameHere)
            var head = fresh.commit() ?: remoteHead
            val listedNow = listed(fresh)
            recs.keys.retainAll { listedNow.has(it) }
            // A revocation, a new kit or a new store key made here is made again on top of the server's head ([ROT-1],
            // [KIT-4], [ROT-3]); a rotation there since the agreed head already gave the store a key the old one
            // does not open.
            val devices = JSONObject(fresh.body()).getJSONObject("devices")
            val revoke = pendingRevoke.filter { devices.has(it) }
            // A pending kit is only a mark: its box comes from this device's own encrypted head, never from local
            // storage ([HED-12]).
            val kitHere = db.get("meta", "kit:$storeId") != null &&
                localBody.optJSONObject("kit")?.optString("box") != freshBody.optJSONObject("kit")?.optString("box")
            val baseEpoch = JSONObject(base).getLong("epoch")
            val rotatedHere = JSONObject(local).getLong("epoch") > baseEpoch &&
                JSONObject(remoteHead).getLong("epoch") == baseEpoch
            if (revoke.isNotEmpty() || kitHere || rotatedHere) {
                val rotated = rotate(fresh, revoke, recs)
                if (kitHere) fresh.carryKit(store)
                recs.clear()
                recs.putAll(rotated)
                head = fresh.commit() ?: head
            }
            // The open store is given up only once the server has the result: a refused upload (`quota`, [SRV-10]) or one
            // that got no answer leaves the store and what is saved as they were, and the next sync merges again.
            var kept = false
            try {
                if (head == remoteHead || push(head, recs, remoteRevs, fresh) == "ok") {
                    agreed(storeId, head, remoteEpochs, recs)
                    kept = true
                }
            } finally {
                if (!kept) {
                    fresh.erase()
                    fresh.destroy()
                }
            }
            if (!kept) return@repeat // someone wrote in between: go again from their head
            store.erase()
            store.destroy()
            replace(fresh)
            keys.use(opener)
            return Result(recs, "merged")
        }
        throw SyncError("busy")
    }

    /** A peer's `get` ([PER-2]): the store as a server would answer it. */
    fun storeReply(store: Store, storeId: String, records: Map<String, String>): JSONObject {
        val head = store.head()
        val recs = JSONArray()
        // A record this device could not read is left out; the peer keeps its own ([HED-11]).
        for (id in listed(store).keyList()) records[id]?.let { recs.put(JSONObject(it)) }
        return JSONObject().put("head", JSONObject(head)).put("epochs", knownEpochs(storeId, head)).put("records", recs)
    }

    /**
     * A peer's `put` ([PER-2]): checked like a server write ([SRV-6], [SRV-7]) against this device's newest head, then
     * opened and checked record by record ([HED-11]) before it is adopted in place ([HED-3]). While this device has
     * changes the agreed head lacks, a newer head that is not the direct successor of this device's is answered
     * with `fork`, so that the peer asks for a pull and this device rebases ([CLI-8]). Returns the records the store lists and the reply. → SyncError `stale`, `fork`, `incomplete` and verification codes. On a failed adopt
     * the store is closed.
     */
    fun acceptPut(
        device: Device,
        account: String,
        storeId: String,
        store: Store,
        records: MutableMap<String, String>,
        body: JSONObject,
    ): Pair<MutableMap<String, String>, JSONObject> = acceptPut(Keys(device), account, storeId, store, records, body)

    /** [acceptPut] with this device's keys of both halves during a master password change ([PW-9]). */
    fun acceptPut(
        keys: Keys,
        account: String,
        storeId: String,
        store: Store,
        records: MutableMap<String, String>,
        body: JSONObject,
    ): Pair<MutableMap<String, String>, JSONObject> {
        val sentHead = body.getJSONObject("head")
        val reply = JSONObject().put("rev", sentHead.get("rev"))
        val local = store.head()
        val head = canon(sentHead)
        if (head == local) return records to reply
        val known = knownEpochs(storeId, local)
        val list = (0 until known.length()).map { known.getJSONObject(it) }.toMutableList()
        val sent = body.optJSONArray("epochs") ?: JSONArray()
        for (i in 0 until sent.length()) {
            val e = sent.getJSONObject(i)
            if (list.none { it.getLong("epoch") == e.getLong("epoch") }) list.add(e)
        }
        val epochs = canon(JSONArray(list.sortedBy { it.getLong("epoch") }))
        try {
            verifyHead(head, local, epochs, account, unb64(storeId))
        } catch (e: CoreException) {
            throw SyncError(e.code())
        }
        // A direct successor ([HED-2] step 1 checked its `prev`) holds everything here; any other newer head may not.
        if (sentHead.getLong("rev") != JSONObject(local).getLong("rev") + 1 && hasPending(storeId, local)) {
            throw SyncError("fork")
        }
        val given = mutableMapOf<String, String>()
        val rr = body.optJSONArray("records") ?: JSONArray()
        for (i in 0 until rr.length()) {
            val r = rr.getJSONObject(i)
            given[r.getString("id")] = canon(r)
        }
        // Check the records with a separate view first ([HED-11]).
        val (probe, opener) = keys.open(head)
        val recs = listedRecords(probe, given, records, close = true)
        store.adopt(head, opener, epochs)
        keys.use(opener)
        agreed(storeId, head, JSONArray(epochs), recs)
        return recs to reply
    }
}

/**
 * A copy of a store this device has not held, checked and ready to keep: `head` verified as a first contact
 * ([HED-2]) and opened with this device's key, and every record the head lists read with its hash ([HED-11]).
 * `creator` is the label of the device that created it ([CLI-15] 5, [HED-12]).
 */
class Copy(
    val store: String,
    val head: String,
    val epochs: String,
    val records: Map<String, String>,
    val name: String,
    val creator: String?,
)

/**
 * Check a copy of a store from the server or a peer (`head`, `epochs`, `records`). Returns null when this device is not
 * enrolled in it, or a record it lists is missing or damaged ([HED-11], [SRV-7]).
 */
fun checkCopy(remote: JSONObject, keys: Keys, account: String): Copy? {
    val sid = remote.getJSONObject("head").getString("store")
    val head = canon(remote.getJSONObject("head"))
    val epochs = canon(remote.optJSONArray("epochs") ?: JSONArray())
    val store = try {
        verifyHead(head, "", epochs, account, unb64(sid)) // first contact ([HED-2])
        keys.open(head).first // with either half during a master password change ([PW-9])
    } catch (_: CoreException) {
        return null // not enrolled in this store (yet)
    }
    try {
        val body = JSONObject(store.body())
        val listed = body.getJSONObject("items")
        val keep = mutableMapOf<String, String>()
        val recs = remote.optJSONArray("records") ?: JSONArray()
        for (j in 0 until recs.length()) {
            val rec = recs.getJSONObject(j)
            if (!listed.has(rec.getString("id"))) continue
            val c = canon(rec)
            store.read(c) // [HED-11]: only records the head lists, with its hash
            keep[rec.getString("id")] = c
        }
        if (keep.size != listed.length()) return null
        return Copy(sid, head, epochs, keep, body.optString("name"), creatorOf(body.getJSONObject("devices")))
    } catch (_: CoreException) {
        return null
    } finally {
        store.erase()
        store.destroy()
    }
}

/**
 * The label of the device that created a store: it names itself as its approver, and devices carried into a new store
 * keep theirs ([CLI-15] 3), so of the devices that do, the one added last ([CLI-15] 5).
 */
internal fun creatorOf(devices: JSONObject): String? = devices.keyList()
    .map { it to devices.getJSONObject(it) }
    .filter { (id, d) -> d.optString("by") == id }
    .maxByOrNull { (_, d) -> d.optLong("added") }
    ?.second?.optString("label")

/** Keep a checked copy: its head is the base of the next sync, with the epoch records that chain to it ([ROT-5]). */
fun keepCopy(db: Kv, c: Copy) {
    val ops = mutableListOf<Kv.Op>()
    for ((id, rec) in c.records) ops.add(Kv.Op("records", "${c.store}/$id", rec))
    ops.add(Kv.Op("heads", c.store, c.head))
    ops.add(Kv.Op("epochs", c.store, chainEpochs(c.head, c.epochs)))
    ops.add(Kv.Op("meta", "base:${c.store}", c.head))
    ops.add(Kv.Op("meta", "dirty:${c.store}", "{}"))
    db.batch(ops)
}
