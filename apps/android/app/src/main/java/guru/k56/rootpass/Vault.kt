package guru.k56.rootpass

import android.app.Activity
import android.content.Context
import android.os.Handler
import android.os.Looper
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import guru.k56.rootpass.core.CoreException
import guru.k56.rootpass.peer.Link
import guru.k56.rootpass.peer.Peers
import guru.k56.rootpass.peer.Rtc
import java.util.concurrent.ConcurrentHashMap
import guru.k56.rootpass.core.compareLogs
import guru.k56.rootpass.core.Device
import guru.k56.rootpass.core.Store
import guru.k56.rootpass.core.enrollmentCodeParse
import guru.k56.rootpass.core.enrollmentMailbox
import guru.k56.rootpass.core.enrollmentOpen
import guru.k56.rootpass.core.exportBuild
import guru.k56.rootpass.core.importParse
import guru.k56.rootpass.core.exportParse
import guru.k56.rootpass.core.exportPlain
import guru.k56.rootpass.core.verifyHead
import guru.k56.rootpass.core.kitBox
import guru.k56.rootpass.core.kitGenerate
import guru.k56.rootpass.core.seedCacheOpen
import guru.k56.rootpass.core.seedCheckPin
import guru.k56.rootpass.core.seedToValue
import guru.k56.rootpass.core.seedFromValue

/** A device entry of the open store's body, for the Devices screen. */
data class DeviceEntry(val id: String, val label: String, val added: Long, val weak: Boolean, val self: Boolean)

/**
 * The unlocked state ([CLI-3]): the device keys, the open store and its decrypted items live only here, in memory,
 * and [lock] erases them. The app locks after [IDLE_MS] without interaction, when the screen turns off, and on demand.
 * The autofill service reads from the same object, so a fill works only while it is unlocked or after an unlock in
 * rootpass's own screen.
 */
object Vault {
    const val IDLE_MS = 5 * 60 * 1000L
    private const val CHECK_MS = 4_000L
    const val DEFAULT_SERVER = "https://pass.56k.guru"

    lateinit var db: Db
        private set
    lateinit var sync: Sync
        private set

    private val mutex = Mutex()
    private val main = Handler(Looper.getMainLooper())
    private val idle = Runnable { lock("Locked after inactivity.") }

    private var device: Device? = null
    private var store: Store? = null
    var storeId: String? = null
        private set
    private var records: MutableMap<String, String> = mutableMapOf()
    @Volatile
    private var api: SyncServer? = null
    private lateinit var appContext: Context

    /** Decrypted items by id, for the UI. Replaced whole on every change. */
    var items by mutableStateOf<Map<String, JSONObject>>(emptyMap())
        private set
    var storeName by mutableStateOf("")
        private set
    var devices by mutableStateOf<List<DeviceEntry>>(emptyList())
        private set

    /** The open store's folders ([FLD-8]), id → name, sorted by name. */
    var folders by mutableStateOf<List<Pair<String, String>>>(emptyList())
        private set
    var unlocked by mutableStateOf(false)
        private set
    var status by mutableStateOf("")
    var syncState by mutableStateOf("")
        private set
    var setUpVersion by mutableIntStateOf(0)

    fun init(context: Context) {
        if (::db.isInitialized) return
        appContext = context.applicationContext
        db = Db(context.applicationContext)
        sync = Sync(db)
    }

    fun meta(): JSONObject? = db.get("meta", "device")?.let(::JSONObject)

    fun isSetUp() = meta() != null && db.all("heads").isNotEmpty()

    fun syncConfig(): JSONObject? = db.get("meta", "sync")?.let(::JSONObject)

    fun account(): String? = meta()?.optString("account")

    /** Reset the idle timer ([CLI-3]); called on every interaction with rootpass's screens. */
    fun touch() {
        main.removeCallbacks(idle)
        if (unlocked) main.postDelayed(idle, IDLE_MS)
    }

    /** Erase the store key, the device keys and every decrypted item ([CLI-3]). */
    fun lock(message: String = "Locked.") {
        main.removeCallbacks(idle)
        stopDirect()
        store?.erase()
        store?.destroy()
        device?.erase()
        device?.destroy()
        store = null
        device = null
        storeId = null
        records = mutableMapOf()
        val a = api
        api = null
        if (a != null) Thread { a.logout() }.start()
        val wasUnlocked = unlocked
        // Kept for the unlock screen, which says why the app locked (no secrets: only this message).
        if (wasUnlocked) runCatching { db.put("meta", "lastLock", "${timeNow()}: $message") }
        main.post {
            items = emptyMap()
            devices = emptyList()
            folders = emptyList()
            storeName = ""
            unlocked = false
            if (wasUnlocked) status = message
        }
    }

    private suspend fun publish() {
        val s = store ?: return
        val body = JSONObject(s.body())
        val decrypted = mutableMapOf<String, JSONObject>()
        for (id in body.getJSONObject("items").keyList()) {
            val rec = records[id] ?: continue
            decrypted[id] = JSONObject(s.read(rec))
        }
        val self = device?.id()?.let(::b64)
        val devs = mutableListOf<DeviceEntry>()
        val d = body.getJSONObject("devices")
        for (id in d.keyList()) {
            val e = d.getJSONObject(id)
            devs.add(DeviceEntry(id, e.optString("label"), e.optLong("added"), e.optBoolean("weak"), id == self))
        }
        val name = body.optString("name")
        val fo = body.optJSONObject("folders") ?: JSONObject()
        val folderList = fo.keyList().map { it to (fo.optJSONObject(it)?.optString("name") ?: "") }.sortedBy { it.second.lowercase() }
        withContext(Dispatchers.Main) {
            items = decrypted
            devices = devs
            folders = folderList
            storeName = name
            unlocked = true
            touch()
        }
    }

    /**
     * Everyday unlock ([UNL-1]): `D` after the system prompt, `R` from the cache (or, in strict mode, from the rootcard
     * vault with `password`, [UNL-2]), the pin check ([RC-4]), the device keys, then the store.
     */
    /**
     * Unlock. `confirmRestore` is asked, on the main thread, before `R` is written back to a rootcard instance that has
     * none ([RC-5]).
     */
    suspend fun unlock(activity: Activity, password: String?, confirmRestore: suspend () -> Boolean = { false }) {
        val meta = meta() ?: throw IllegalStateException("not_set_up")
        if (unlocked || store != null) lock()
        val strict = meta.optBoolean("strict")
        // [RC-6], [UNL-3]: a new instance, a fork, an unconfirmed phone or the interval needs the password.
        // A slow home must not hold the unlock: after a few seconds it counts as offline (only the interval applies).
        val reason = if (strict) {
            null
        } else {
            val check = scope.async(Dispatchers.IO) { passwordDue() ?: "" }
            when (val got = withTimeoutOrNull(CHECK_MS) { check.await() }) {
                null -> Instance.reason(db.get("meta", "rootcard")?.let(::JSONObject), null, null, now())
                "" -> null
                else -> got
            }
        }
        if (reason != null && password.isNullOrEmpty()) throw PasswordNeeded(reason)
        val d = DeviceHalf.open(activity, meta.getString("d"), activity.getString(R.string.prompt_unlock))
        withContext(Dispatchers.IO) {
            mutex.withLock {
                var r: ByteArray? = null
                var session: RootcardSession? = null
                try {
                    val id = unb64(meta.getString("id"))
                    val account = meta.getString("account")
                    r = if (!strict && reason == null && meta.has("cache")) {
                        seedCacheOpen(d, account, id, unb64(meta.getString("cache")))
                    } else {
                        val s = signIn(password ?: throw PasswordNeeded("unconfirmed"))
                        session = s
                        val value = s.seedValue()
                        if (value != null) {
                            seedFromValue(value)
                        } else {
                            restoreSeed(s, meta, d, account, id, confirmRestore)
                        }
                    }
                    seedCheckPin(r, unb64(meta.getString("pin"))) // [RC-4]
                    val dev = Device.derive(r, d, account, id)
                    openStore(dev)
                    session?.let { confirm(it, reason, dev) }
                } finally {
                    session?.close()
                    d.wipe()
                    r?.wipe()
                }
            }
        }
        publish()
        // The sync runs on its own: publishing switches the screen away from the unlock screen, whose coroutine (this
        // one) then ends, and a sync awaited here was cancelled with it, which locked the app again.
        scope.launch { runSync() }
    }

    /**
     * [RC-5]: the current rootcard instance has no `app.rootpass.seed` (a `fresh` instance carries no private data).
     * With `R` cached here, and after the user agrees, write it back with a data update ([RC-3]); the pin is checked
     * first, so only the `R` this phone was set up with is written. Without a cache (strict mode) the stores cannot be
     * opened (AR-P5).
     */
    private suspend fun restoreSeed(
        s: RootcardSession,
        meta: JSONObject,
        d: ByteArray,
        account: String,
        id: ByteArray,
        confirm: suspend () -> Boolean,
    ): ByteArray {
        if (!meta.has("cache")) throw SeedMissing(false)
        val r = seedCacheOpen(d, account, id, unb64(meta.getString("cache")))
        try {
            seedCheckPin(r, unb64(meta.getString("pin"))) // [RC-4]
            if (!withContext(Dispatchers.Main) { confirm() }) throw SeedMissing(true)
            s.writeSeed(seedToValue(r))
            return r
        } catch (e: Exception) {
            r.wipe()
            throw e
        }
    }

    /**
     * Whether this unlock needs the rootcard password ([RC-6], [UNL-3]). Online, the identity's log is fetched from its
     * home and compared with the one this phone confirmed; offline, only the interval applies.
     */
    private fun passwordDue(): String? {
        val confirmed = db.get("meta", "rootcard")?.let(::JSONObject)
        var relation: String? = null
        var instance: String? = null
        try {
            val identity = JSONObject(db.get("meta", "identity") ?: return "unconfirmed")
            val fresh = RootcardSession.fetchLog(identity.getString("home"), identity.getString("account"))
            instance = fresh.instance
            relation = confirmed?.optString("events")?.takeIf { it.isNotEmpty() }?.let { compareLogs(it, fresh.events) }
        } catch (_: Exception) {
            // Offline or the home is unreachable: only the interval applies.
        }
        return Instance.reason(confirmed, relation, instance, now())
    }

    /** Record that the password confirmed this phone in the current instance ([RC-6]). */
    internal fun recordConfirmation(s: RootcardSession) {
        db.put("meta", "rootcard", JSONObject().put("events", canon(s.log())).put("instance", s.instance).put("at", now()).toString())
    }

    /**
     * After the password: record the confirmation, follow the identity to its new home, and after a new instance or a
     * fork register this phone at the sync server again with a rootcard proof ([SRV-4]).
     */
    private fun confirm(s: RootcardSession, reason: String?, dev: Device) {
        recordConfirmation(s)
        val identity = JSONObject(db.get("meta", "identity") ?: return)
        if (identity.optString("home") != s.home) db.put("meta", "identity", identity.put("home", s.home).toString())
        val cfg = syncConfig()
        if (cfg?.optBoolean("registered") == true && (reason == "instance" || reason == "fork")) {
            try {
                val reg = SyncServer(cfg.getString("url"))
                reg.register(s, dev)
                api = reg
            } catch (_: Exception) {
                // The next sync reports the server's answer; the unlock itself stands.
            }
        }
    }

    private fun signIn(password: String): RootcardSession {
        val identity = JSONObject(db.get("meta", "identity") ?: throw IllegalStateException("not_set_up"))
        return RootcardSession.signIn(identity.getString("home"), identity.getString("handle"), password)
    }

    private fun openStore(dev: Device) {
        val heads = db.all("heads")
        val (sid, head) = heads.entries.firstOrNull() ?: throw IllegalStateException("no store")
        val s = try {
            Store.open(head, dev) // [UNL-1] step 4
        } catch (e: Exception) {
            dev.erase()
            dev.destroy()
            throw e
        }
        device = dev
        store = s
        storeId = sid
        records = sync.recordsOf(sid)
    }

    /**
     * After a failed sync, open the store again from the head and records this phone saved, which a sync changes only
     * once it has succeeded; nothing saved here is lost and the next sync tries again. Locks only if even that fails.
     * Call with the mutex held. Returns the sync state to show, or null after locking.
     */
    private fun reopenSaved(code: String): String? {
        val dev = device
        val sid = storeId
        val head = sid?.let { db.get("heads", it) }
        if (dev == null || sid == null || head == null) {
            main.post { lock("Sync failed ($code), so Rootpass locked to be safe. Unlock to try again.") }
            return null
        }
        val fresh = try {
            Store.open(head, dev)
        } catch (e: Exception) {
            main.post { lock("Sync failed ($code), so Rootpass locked to be safe. Unlock to try again.") }
            return null
        }
        store?.let { runCatching { it.erase(); it.destroy() } } // may already be closed by the failed sync
        store = fresh
        records = sync.recordsOf(sid)
        return "Sync failed ($code). Your items on this phone are unchanged; will try again later."
    }

    private fun requireOpen(): Triple<Store, Device, String> {
        val s = store ?: throw IllegalStateException("Locked.")
        val d = device ?: throw IllegalStateException("Locked.")
        return Triple(s, d, storeId ?: throw IllegalStateException("Locked."))
    }

    private fun commitHead() {
        val (s, _, sid) = requireOpen()
        val head = s.commit()
        if (head != null) db.put("heads", sid, head)
    }

    /** Save an item (`id` null for a new one) ([FLD-5]). Returns its id. */
    suspend fun put(id: String?, item: JSONObject): String {
        val newId = withContext(Dispatchers.IO) {
            mutex.withLock {
                val (s, _, sid) = requireOpen()
                val rec = s.putItem(id?.let(::unb64) ?: ByteArray(0), item.toString())
                val rid = JSONObject(rec).getString("id")
                db.put("records", "$sid/$rid", rec)
                commitHead()
                records[rid] = rec
                sync.markDirty(sid, rid)
                rid
            }
        }
        publish()
        scheduleSync()
        return newId
    }

    // -- Plaintext export ([EXP-3], [EXP-7]) and an export on a device that holds the store ([EXP-6]) -------------------

    /**
     * A plaintext file for another password manager, only after the rootcard password ([EXP-3]): `R` from the rootcard
     * vault, checked against this phone's pin ([RC-4]). The caller writes the bytes and erases them.
     */
    suspend fun exportPlain(password: String, format: String): guru.k56.rootpass.core.PlainExport = withContext(Dispatchers.IO) {
        val meta = meta() ?: throw IllegalStateException("not_set_up")
        requireOpen()
        val s = signIn(password)
        var r: ByteArray? = null
        try {
            r = seedFromValue(s.seedValue() ?: throw SeedMissing(true))
            seedCheckPin(r, unb64(meta.getString("pin")))
        } finally {
            r?.wipe()
            s.close()
        }
        mutex.withLock {
            val (st, _, _) = requireOpen()
            val list = JSONArray()
            for (item in items.values) list.put(item)
            val folders = JSONObject(st.body()).optJSONObject("folders") ?: JSONObject()
            exportPlain(list.toString(), folders.toString(), format)
        }
    }

    /** What an own export file means for the open store ([EXP-6]). */
    class ExportPlan(val text: String, val go: String? = null, internal val run: (suspend () -> Unit)? = null)

    /** Whether `bytes` look like rootpass's own export file ([EXP-1]). */
    fun isOwnExport(bytes: ByteArray): Boolean = try {
        JSONObject(String(bytes, Charsets.UTF_8)).optString("kind") == "rootpass-export"
    } catch (_: Exception) {
        false
    }

    /**
     * [EXP-6]: a newer copy of the open store is adopted as a peer's put would be; an older or diverged one is never
     * adopted: it is verified on its own, opened with this device's key, and the items it lists that this device lacks
     * (no copy with the same type and fields) are offered as new items.
     */
    suspend fun readExport(bytes: ByteArray): ExportPlan = withContext(Dispatchers.IO) {
        mutex.withLock {
            val (s, d, sid) = requireOpen()
            val account = account() ?: throw IllegalStateException("not_set_up")
            val file = JSONObject(exportParse(bytes, account))
            val stores = file.getJSONArray("stores")
            val entry = (0 until stores.length()).map { stores.getJSONObject(it) }
                .firstOrNull { it.getJSONObject("head").optString("store") == sid }
                ?: return@withLock ExportPlan("This export holds no copy of the open store.")
            val head = canon(entry.getJSONObject("head"))
            val epochs = canon(entry.getJSONArray("epochs"))
            val local = s.head()
            if (head == local) return@withLock ExportPlan("This phone already holds everything in this export.")
            val order = try {
                verifyHead(head, local, epochs, account, unb64(sid))
                "newer"
            } catch (e: CoreException) {
                e.code()
            }
            val whenMade = java.text.DateFormat.getDateTimeInstance().format(java.util.Date(file.optLong("created") * 1000))
            if (order == "newer") {
                val body = JSONObject().put("head", entry.getJSONObject("head")).put("epochs", entry.getJSONArray("epochs"))
                    .put("records", entry.getJSONArray("items"))
                return@withLock ExportPlan("The export from $whenMade is newer than this phone.", "Update to it") {
                    withContext(Dispatchers.IO) {
                        mutex.withLock {
                            val (st, dv, id) = requireOpen()
                            records = sync.acceptPut(dv, account, id, st, records, body).first
                        }
                    }
                    publish()
                    scheduleSync()
                }
            }
            if (order != "stale" && order != "fork") throw IllegalStateException(order)
            verifyHead(head, "", epochs, account, unb64(sid)) // first contact ([HED-2])
            val old = Store.open(head, d)
            val same = { it: JSONObject -> canon(JSONObject().put("type", it.optString("type")).put("fields", it.optJSONObject("fields") ?: JSONObject())) }
            val here = items.values.map(same).toHashSet()
            val missing = mutableListOf<JSONObject>()
            try {
                val listedThere = JSONObject(old.body()).getJSONObject("items")
                val recs = entry.getJSONArray("items")
                for (i in 0 until recs.length()) {
                    val r = recs.getJSONObject(i)
                    val rid = r.getString("id")
                    if (!listedThere.has(rid) || items.containsKey(rid)) continue
                    val it = JSONObject(old.read(canon(r))) // [HED-11]
                    if (same(it) !in here) missing.add(it)
                }
            } finally {
                old.erase()
                old.destroy()
            }
            if (missing.isEmpty()) return@withLock ExportPlan("The export from $whenMade has no item that this phone lacks.")
            val names = missing.take(10).joinToString(", ") { Items.title(it) } + if (missing.size > 10) ", …" else ""
            val n = missing.size
            ExportPlan(
                "The export from $whenMade is older than this phone. $n item${if (n == 1) " in it is" else "s in it are"} no longer here: " +
                    "$names. Items this phone has are kept as they are.",
                "Restore them",
            ) {
                val list = JSONArray()
                for (it in missing) list.put(it)
                importItems(ImportPlan("rootpass-export", list, 0))
            }
        }
    }

    // -- Folders ([FLD-8]) ---------------------------------------------------------------------------------------------

    /** Add a folder (`id` null) or rename one. Returns its id. → `bad_field`, `too_large` */
    suspend fun setFolder(id: String?, name: String): String {
        val n = name.trim()
        if (n.isEmpty() || n.length > Items.FOLDER_NAME_MAX) throw Items.Invalid("A folder name has 1–${Items.FOLDER_NAME_MAX} characters.")
        val fid = withContext(Dispatchers.IO) {
            mutex.withLock {
                val (s, _, _) = requireOpen()
                val out = b64(s.setFolder(id?.let(::unb64) ?: ByteArray(0), n))
                commitHead()
                out
            }
        }
        publish()
        scheduleSync()
        return fid
    }

    /** Remove a folder; its items stay, shown without a folder. */
    suspend fun removeFolder(id: String) {
        withContext(Dispatchers.IO) {
            mutex.withLock {
                val (s, _, _) = requireOpen()
                s.removeFolder(unb64(id))
                commitHead()
            }
        }
        publish()
        scheduleSync()
    }

    // -- Import from other password managers ([EXP-4], [EXP-5]) ------------------------------------------------------

    /** A parsed import, shown as counts before anything is added. Holds plaintext: drop it after use. */
    class ImportPlan(val format: String, val items: JSONArray, val skipped: Int)

    const val IMPORT_MAX_BYTES = 64 * 1024 * 1024
    private const val STORE_MAX_ITEMS = 10_000

    /** Parse an export of another manager in the core. → `too_large`, `bad_import` */
    suspend fun parseImport(bytes: ByteArray): ImportPlan = withContext(Dispatchers.IO) {
        try {
            if (bytes.size > IMPORT_MAX_BYTES) throw IllegalStateException("too_large")
            val o = JSONObject(importParse(bytes, now()))
            val items = o.getJSONArray("items")
            if (records.size + items.length() > STORE_MAX_ITEMS) throw IllegalStateException("too_large")
            ImportPlan(o.getString("format"), items, o.optInt("skipped"))
        } finally {
            bytes.wipe()
        }
    }

    /** Add the parsed items as new items in one commit. Returns how many were added. */
    suspend fun importItems(plan: ImportPlan): Int {
        val added = withContext(Dispatchers.IO) {
            mutex.withLock {
                val (s, _, sid) = requireOpen()
                var n = 0
                for (i in 0 until plan.items.length()) {
                    val rec = s.putItem(ByteArray(0), plan.items.getJSONObject(i).toString())
                    val rid = JSONObject(rec).getString("id")
                    db.put("records", "$sid/$rid", rec)
                    records[rid] = rec
                    sync.markDirty(sid, rid)
                    n++
                }
                commitHead()
                n
            }
        }
        publish()
        scheduleSync()
        return added
    }

    /**
     * Move several items to `folder` ("" for none) in one commit ([FLD-10]). Items already there are not written.
     * Returns how many moved. → [Items.Invalid] when the folder is gone.
     */
    suspend fun moveItems(ids: Collection<String>, folder: String): Int {
        val moved = withContext(Dispatchers.IO) {
            mutex.withLock {
                val (s, _, sid) = requireOpen()
                val folders = (JSONObject(s.body()).optJSONObject("folders") ?: JSONObject()).keyList().toSet()
                val at = now()
                var n = 0
                try {
                    for (id in ids) {
                        val rec = records[id] ?: continue
                        val next = Items.moveTo(JSONObject(s.read(rec)), folder, folders, at) ?: continue
                        val out = s.putItem(unb64(id), next.toString())
                        db.put("records", "$sid/$id", out)
                        records[id] = out
                        sync.markDirty(sid, id)
                        n++
                    }
                } finally {
                    if (n > 0) commitHead() // one commit for the batch, also for what was written before an error
                }
                n
            }
        }
        publish()
        if (moved > 0) scheduleSync()
        return moved
    }

    /** Delete several items in one commit ([FLD-10]); the caller has asked first. Returns how many went. */
    suspend fun deleteItems(ids: Collection<String>): Int {
        val gone = withContext(Dispatchers.IO) {
            mutex.withLock {
                val (s, _, sid) = requireOpen()
                val removed = mutableListOf<String>()
                try {
                    for (id in ids) {
                        if (records[id] == null) continue
                        s.removeItem(unb64(id))
                        removed.add(id)
                    }
                } finally {
                    if (removed.isNotEmpty()) {
                        commitHead()
                        for (id in removed) {
                            db.del("records", "$sid/$id")
                            records.remove(id)
                            sync.markDirty(sid, id)
                        }
                    }
                }
                removed.size
            }
        }
        publish()
        if (gone > 0) scheduleSync()
        return gone
    }

    suspend fun delete(id: String) {
        withContext(Dispatchers.IO) {
            mutex.withLock {
                val (s, _, sid) = requireOpen()
                s.removeItem(unb64(id))
                commitHead()
                db.del("records", "$sid/$id")
                records.remove(id)
                sync.markDirty(sid, id)
            }
        }
        publish()
        scheduleSync()
    }

    /**
     * Remove a device ([ROT-1]): rotate the key here, then sync, which uploads the new epoch and removes the device at
     * the server ([SRV-4]). Offline, the rotation waits in `revoke:<store>` and is made again if the server moved on.
     */
    suspend fun revoke(deviceId: String) {
        withContext(Dispatchers.IO) {
            mutex.withLock {
                val (s, _, sid) = requireOpen()
                sync.addRevocation(sid, deviceId)
                val rotated = sync.rotate(s, listOf(deviceId), records)
                val head = s.commit()
                for ((rid, r) in rotated) db.put("records", "$sid/$rid", r)
                sync.saveRecords(sid, rotated)
                if (head != null) db.put("heads", sid, head)
                records = rotated
            }
        }
        publish()
        runSync()
    }

    // -- New kit and new store key ([KIT-4], [ROT-3]) ------------------------------------------------------------------

    /** A new kit while it is shown and confirmed. `box` is confidential ([HED-12]): [wipe] it on cancel. */
    class NewKit(kit: String, internal val box: ByteArray) : KitCode(kit) {
        fun wipe() = box.wipe()
    }

    /**
     * Make a new kit ([KIT-4]): `R` comes from the rootcard vault with the password and is checked against this phone's
     * pin ([RC-4]). Nothing changes until [replaceKit].
     */
    suspend fun newKit(password: String): NewKit = withContext(Dispatchers.IO) {
        val meta = meta() ?: throw IllegalStateException("not_set_up")
        requireOpen()
        val s = signIn(password)
        var r: ByteArray? = null
        try {
            r = seedFromValue(s.seedValue() ?: throw SeedMissing(true))
            seedCheckPin(r, unb64(meta.getString("pin")))
            val kit = kitGenerate()
            NewKit(kit, kitBox(kit, r, meta.getString("account")))
        } finally {
            r?.wipe()
            s.close()
        }
    }

    /**
     * Put a confirmed new kit in place: the store key rotates and the kit is wrapped for the new epoch only, so the old
     * kit opens nothing written from now on. Until a sync agrees on it, the kit waits in `kit:<store>` and is applied
     * again on top of a newer head ([CLI-8]).
     */
    suspend fun replaceKit(k: NewKit) {
        try {
            withContext(Dispatchers.IO) {
                mutex.withLock {
                    val (_, _, sid) = requireOpen()
                    db.put("meta", "kit:$sid", b64(k.box))
                    rotateHere(k.box)
                }
            }
        } finally {
            k.wipe()
        }
        publish()
        runSync()
    }

    /** A new store key on request ([ROT-3]). */
    suspend fun newStoreKey() {
        withContext(Dispatchers.IO) { mutex.withLock { rotateHere(null) } }
        publish()
        runSync()
    }

    /** Rotate the store key here ([ROT-1]), with a new kit if `kitBox` is set, and keep the result. Holds [mutex]. */
    private fun rotateHere(kitBox: ByteArray?) {
        val (s, _, sid) = requireOpen()
        val rotated = sync.rotate(s, emptyList(), records)
        if (kitBox != null) s.setKit(kitBox, now())
        val head = s.commit()
        sync.saveRecords(sid, rotated)
        if (head != null) db.put("heads", sid, head)
        records = rotated
    }

    // -- Sync ([CLI-8]) ----------------------------------------------------------------------------------------------

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private val syncLater = Runnable { scope.launch { runSync() } }

    fun scheduleSync(ms: Long = 1500) {
        main.removeCallbacks(syncLater)
        main.postDelayed(syncLater, ms)
    }

    /** The server session: the device signs in with its key once per unlock ([SRV-5]). */
    private fun session(cfg: JSONObject, fresh: Boolean): SyncServer {
        val url = cfg.getString("url")
        var a = api
        if (a == null || a.origin != Http.origin(url)) a = SyncServer(url)
        if (fresh) a.drop()
        if (!a.signedIn) a.login(account() ?: throw IllegalStateException("not_set_up"), requireOpen().second)
        api = a
        return a
    }

    private fun syncFailed(code: String) = when (code) {
        "fetch_failed" -> "Could not reach the server. Will try again later."
        "busy" -> "The server was busy. Will try again later."
        else -> "Sync failed ($code). Will try again later."
    }

    private suspend fun setSyncState(s: String) = withContext(Dispatchers.Main) { syncState = s }

    /**
     * Sync now. Never throws: a sync error is shown as the sync state and never locks or undoes an unlock (an unlock
     * ends with a sync, and an error there used to lock again right after every unlock).
     */
    suspend fun runSync() {
        try {
            syncOnce()
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            setSyncState(syncFailed(e.code()))
        }
    }

    private suspend fun syncOnce() {
        val cfg = syncConfig()
        if (cfg == null || !cfg.optBoolean("registered")) {
            setSyncState("")
            return
        }
        if (store == null) return
        if (refreshMode(cfg) == "direct") {
            runDirect(cfg)
            return
        }
        stopDirect()
        setSyncState("Syncing…")
        val outcome = withContext(Dispatchers.IO) {
            mutex.withLock {
                try {
                    val (s, d, sid) = requireOpen()
                    val account = account() ?: throw IllegalStateException("not_set_up")
                    fun once(fresh: Boolean): Pair<SyncServer, Sync.Result> {
                        val a = session(cfg, fresh)
                        return a to sync.syncStore(a, d, account, sid, s, records) { store = it }
                    }
                    val (a, res) = try {
                        once(false)
                    } catch (e: HttpError) {
                        // The session may have ended at the server (restart, expiry): sign in again once.
                        if (e.code != "unauthorized") throw e
                        once(true)
                    }
                    records = res.records
                    sync.finishRevocations(a, sid)
                    sync.finishKit(sid)
                    val what = when (res.outcome) {
                        "uploaded" -> "Uploaded this phone's copy"
                        "pushed" -> "Sent your changes"
                        "pulled" -> "Got changes from your other devices"
                        "merged" -> "Merged changes from your other devices"
                        else -> "Up to date"
                    }
                    "$what at ${java.text.DateFormat.getTimeInstance(java.text.DateFormat.SHORT).format(java.util.Date())}."
                } catch (e: HttpError) {
                    if (e.code == "unauthorized") {
                        api = null
                        db.put("meta", "sync", JSONObject().put("url", cfg.getString("url")).put("registered", false).toString())
                        "The server no longer knows this phone. Connect again with your rootcard password."
                    } else if (e.code == "direct") {
                        // [SRV-16]: another device switched the identity to direct sync; the server keeps no copy.
                        db.put("meta", "sync", cfg.put("mode", "direct").toString())
                        scheduleSync(0)
                        "Switching to direct sync…"
                    } else {
                        syncFailed(e.code)
                    }
                } catch (e: SyncError) {
                    syncFailed(e.code())
                } catch (e: IllegalStateException) {
                    syncFailed(e.code())
                } catch (e: CoreException) {
                    if (e.code() == "not_enrolled") {
                        lock("This phone was removed from Rootpass on another device.")
                        null
                    } else {
                        // A core error in the middle of a sync can leave the open store unusable: go back to what
                        // this phone saved. Locking instead would lock again after every unlock while the error lasts.
                        reopenSaved(e.code())
                    }
                }
            }
        }
        if (outcome != null) {
            publish()
            setSyncState(outcome)
        }
    }

    // -- Direct sync (SPEC §11.5, [PER-1]–[PER-4]) ----------------------------------------------------------------------

    @Volatile
    private var rtc: Rtc? = null

    @Volatile
    private var net: Peers? = null
    private val links = ConcurrentHashMap<String, Link>()

    @Volatile
    private var directRunning = false

    @Volatile
    private var directAgain = false

    /** The server's mode for this identity ([SRV-16]); offline, the last one known. */
    private suspend fun refreshMode(cfg: JSONObject): String = withContext(Dispatchers.IO) {
        try {
            val mode = serverApi(cfg).call("GET", "/settings").optString("mode", "copy")
            if (mode != cfg.optString("mode", "copy")) db.put("meta", "sync", cfg.put("mode", mode).toString())
            mode
        } catch (_: Exception) {
            cfg.optString("mode", "copy")
        }
    }

    /** The server client that signs in again once if the session ended. */
    private fun serverApi(cfg: JSONObject) = object : StoreApi {
        override fun call(method: String, path: String, body: String?): JSONObject = try {
            session(cfg, false).call(method, path, body)
        } catch (e: HttpError) {
            if (e.code != "unauthorized") throw e
            session(cfg, true).call(method, path, body)
        }
    }

    /** [PER-3]: the peers this device trusts are the other devices of its store, with their auth keys. */
    private fun trusted(): Map<String, String> = try {
        val s = store
        val me = device?.id()?.let(::b64)
        if (s == null || me == null) {
            emptyMap()
        } else {
            val devs = JSONObject(s.body()).getJSONObject("devices")
            devs.keyList().filter { it != me }.associateWith { devs.getJSONObject(it).getString("auth") }
        }
    } catch (_: Exception) {
        emptyMap()
    }

    /** Answer a peer's request ([PER-2], [PER-3]); runs on a link's thread. */
    private fun serve(peer: String, req: JSONObject): JSONObject {
        if (!mutex.tryLock()) throw SyncError("busy")
        var changed = false
        val reply = try {
            val (s, d, sid) = try {
                requireOpen()
            } catch (_: IllegalStateException) {
                throw SyncError("locked")
            }
            if (!JSONObject(s.body()).getJSONObject("devices").has(peer)) throw SyncError("not_enrolled")
            val t = req.optString("t")
            if (t == "stores") {
                val head = JSONObject(s.head())
                val entry = JSONObject().put("store", sid).put("epoch", head.get("epoch")).put("rev", head.get("rev"))
                JSONObject().put("stores", JSONArray().put(entry))
            } else {
                if (req.optString("store") != sid) throw SyncError("not_found")
                val account = account() ?: throw SyncError("locked")
                try {
                    when (t) {
                        "get" -> sync.storeReply(s, sid, records)
                        "put" -> {
                            val (recs, r) = sync.acceptPut(d, account, sid, s, records, req)
                            changed = recs !== records
                            records = recs
                            r
                        }
                        "pull" -> {
                            val l = links[peer]?.takeUnless { it.closed } ?: throw SyncError("closed")
                            val res = sync.syncStore(l, d, account, sid, s, records) { store = it }
                            records = res.records
                            changed = true
                            JSONObject().put("outcome", res.outcome)
                        }
                        else -> throw SyncError("bad_field")
                    }
                } catch (e: CoreException) {
                    // A core error after the store was handed over leaves it unusable: go back to what this phone saved.
                    val msg = reopenSaved(e.code())
                    if (msg != null) scope.launch { publish(); setSyncState(msg) }
                    throw e
                }
            }
        } finally {
            mutex.unlock()
        }
        if (changed) {
            scope.launch {
                publish()
                setSyncState("Got changes directly from another device at ${timeNow()}.")
            }
        }
        return reply
    }

    private fun timeNow() = java.text.DateFormat.getTimeInstance(java.text.DateFormat.SHORT).format(java.util.Date())

    /** Start collecting signals and answering offers; off the main thread. */
    private fun startDirect(cfg: JSONObject): Peers? {
        net?.let { return it }
        val (_, d, _) = try {
            requireOpen()
        } catch (_: IllegalStateException) {
            return null
        }
        val account = account() ?: return null
        val r = rtc ?: Rtc.start(appContext).also { rtc = it }
        val n = Peers(r, d, account, serverApi(cfg), ::trusted, ::serve) { peer, l ->
            links.put(peer, l)?.close()
        }
        net = n
        n.start()
        return n
    }

    private fun stopDirect() {
        net?.stop()
        net = null
        for (l in links.values) l.close()
        links.clear()
        rtc?.destroy()
        rtc = null
    }

    private suspend fun runDirect(cfg: JSONObject) {
        if (directRunning) {
            directAgain = true
            return
        }
        directRunning = true
        try {
            directOnce(cfg)
        } catch (e: CoreException) {
            val msg = withContext(Dispatchers.IO) { mutex.withLock { reopenSaved(e.code()) } }
            if (msg != null) {
                publish()
                setSyncState(msg)
            }
        } finally {
            directRunning = false
        }
        if (directAgain && store != null) {
            directAgain = false
            scheduleSync(0)
        }
    }

    private suspend fun directOnce(cfg: JSONObject) {
        val n = withContext(Dispatchers.IO) {
            try {
                startDirect(cfg)
            } catch (e: SyncError) {
                null
            }
        }
        if (n == null) {
            setSyncState("Direct sync needs Android System WebView, which is missing or turned off.")
            return
        }
        val peers = trusted().keys
        if (peers.isEmpty()) {
            setSyncState("Directly: no other device yet.")
            return
        }
        setSyncState("Looking for your other devices…")
        val done = mutableListOf<String>()
        val away = mutableListOf<String>()
        for (peer in peers) {
            var l: Link? = null
            try {
                l = withContext(Dispatchers.IO) { n.connect(peer) }
                links[peer] = l
                done += syncWithPeer(l)
            } catch (e: SyncError) {
                away += e.code()
            } catch (e: HttpError) {
                away += e.code
            } finally {
                l?.close()
                if (l != null) links.remove(peer, l)
            }
        }
        val sid = storeId ?: return
        withContext(Dispatchers.IO) {
            try {
                sync.finishRevocations(serverApi(cfg), sid)
            } catch (_: Exception) {
            }
            if (done.isNotEmpty() && away.isEmpty()) sync.finishKit(sid)
        }
        // [PER-4]: changes that no device took yet are offered again while unlocked.
        val dirty = (db.get("meta", "dirty:$sid")?.let(::JSONObject)?.length() ?: 0) > 0
        if (away.isNotEmpty() && dirty) scheduleSync(30_000)
        publish()
        setSyncState(
            if (done.isNotEmpty()) {
                "Synced directly with ${done.size} device${if (done.size == 1) "" else "s"} at ${timeNow()}."
            } else {
                "Directly: no other device reachable at ${timeNow()}. Devices sync when both are unlocked."
            },
        )
    }

    /** Sync with one peer over an open link: as with a server, and on a fork let the peer merge onto ours ([PER-2]). */
    private suspend fun syncWithPeer(l: Link): String = withContext(Dispatchers.IO) {
        val sid = storeId ?: throw SyncError("locked")
        val stores = l.ask(JSONObject().put("t", "stores")).optJSONArray("stores") ?: JSONArray()
        if ((0 until stores.length()).none { stores.getJSONObject(it).optString("store") == sid }) return@withContext "not shared"
        val outcome = mutex.withLock {
            val (s, d, _) = requireOpen()
            val account = account() ?: throw SyncError("locked")
            try {
                val res = sync.syncStore(l, d, account, sid, s, records) { store = it }
                records = res.records
                res.outcome
            } catch (e: Exception) {
                val code = if (e is HttpError) e.code else e.code()
                if (code != "stale" && code != "fork") throw e
                null
            }
        }
        if (outcome != null) return@withContext outcome
        l.ask(JSONObject().put("t", "pull").put("store", sid))
        "merged there"
    }

    /** Register this device at a server with the rootcard password ([SRV-3]), then sync. */
    suspend fun connect(url: String, password: String) {
        withContext(Dispatchers.IO) {
            mutex.withLock {
                val (_, d, _) = requireOpen()
                val identity = JSONObject(db.get("meta", "identity") ?: throw IllegalStateException("not_set_up"))
                val reg = SyncServer(url)
                val rc = RootcardSession.signIn(identity.getString("home"), identity.getString("handle"), password)
                try {
                    reg.register(rc, d)
                } finally {
                    rc.close()
                }
                api = reg
                db.put("meta", "sync", JSONObject().put("url", reg.origin).put("registered", true).toString())
            }
        }
        runSync()
    }

    // -- Enrollment of another device ([ENR-3], [ENR-4]) --------------------------------------------------------------

    class Pending(val t: ByteArray, val request: ByteArray, val label: String)

    /** Fetch and decrypt the request for a typed code; the user then confirms its label. */
    suspend fun readEnrollment(code: String): Pending = withContext(Dispatchers.IO) {
        mutex.withLock {
            val cfg = syncConfig() ?: throw IllegalStateException("Connect a sync server first.")
            val t = enrollmentCodeParse(code)
            val a = session(cfg, false)
            val msg = try {
                a.call("GET", "/mailbox/${b64(enrollmentMailbox(t))}").getString("msg")
            } catch (e: HttpError) {
                if (e.code == "not_found") throw IllegalStateException("No request for that code. Check it, or start again on the new device.")
                throw e
            }
            val request = unb64(msg)
            Pending(t, request, enrollmentOpen(t, account() ?: "", request))
        }
    }

    suspend fun approveEnrollment(p: Pending): String {
        val label = withContext(Dispatchers.IO) {
            mutex.withLock {
                try {
                    val (s, d, _) = requireOpen()
                    val label = s.addDevice(p.t, p.request, d.id(), now())
                    commitHead()
                    label
                } finally {
                    p.t.wipe()
                }
            }
        }
        publish()
        runSync()
        return label
    }

    // -- Export ([EXP-1], [EXP-2]) -----------------------------------------------------------------------------------

    /** Every store's head, known epoch records and records, already encrypted. */
    suspend fun export(): ByteArray = withContext(Dispatchers.IO) {
        mutex.withLock {
            val account = account() ?: throw IllegalStateException("not_set_up")
            val stores = JSONArray()
            for ((sid, head) in db.all("heads")) {
                val items = JSONArray()
                for (r in sync.recordsOf(sid).values) items.put(JSONObject(r))
                val epochs = db.get("epochs", sid)?.let(::JSONArray) ?: JSONArray()
                stores.put(JSONObject().put("head", JSONObject(head)).put("epochs", epochs).put("items", items))
            }
            val bytes = exportBuild(account, now(), canon(stores))
            db.put("meta", "lastExport", now().toString())
            bytes
        }
    }

    /** The backup reminder ([EXP-2]): without a server the devices and export files are the only copies. */
    fun backupState(): String {
        val last = db.get("meta", "lastExport")?.toLongOrNull()
        val days = last?.let { (now() - it) / 86400 }
        var s = when (days) {
            null -> "No backup file yet."
            0L -> "Last backup file: today."
            1L -> "Last backup file: yesterday."
            else -> "Last backup file: $days days ago."
        }
        val cfg = syncConfig()
        if (cfg?.optBoolean("registered") != true && (days == null || days > 30)) {
            s += " Sync is off, so this phone has the only copy: export a backup file now."
        } else if (cfg?.optString("mode") == "direct" && (days == null || days > 30)) {
            // [PER-4]: in direct mode no server keeps a copy, and recovery with the kit needs an export file.
            s += " No server keeps a copy (direct sync): export a backup file now."
        }
        return s
    }


    /** Forget this device entirely (after a lost device key). */
    fun reset() {
        lock()
        db.clear()
        DeviceHalf.delete()
        main.post { setUpVersion++ }
    }
}
