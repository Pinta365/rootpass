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
import guru.k56.rootpass.core.compareLogs
import guru.k56.rootpass.core.Device
import guru.k56.rootpass.core.Store
import guru.k56.rootpass.core.enrollmentCodeParse
import guru.k56.rootpass.core.enrollmentMailbox
import guru.k56.rootpass.core.enrollmentOpen
import guru.k56.rootpass.core.exportBuild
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
    private var api: SyncServer? = null

    /** Decrypted items by id, for the UI. Replaced whole on every change. */
    var items by mutableStateOf<Map<String, JSONObject>>(emptyMap())
        private set
    var storeName by mutableStateOf("")
        private set
    var devices by mutableStateOf<List<DeviceEntry>>(emptyList())
        private set
    var unlocked by mutableStateOf(false)
        private set
    var status by mutableStateOf("")
    var syncState by mutableStateOf("")
        private set
    var setUpVersion by mutableIntStateOf(0)

    fun init(context: Context) {
        if (::db.isInitialized) return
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
        main.post {
            items = emptyMap()
            devices = emptyList()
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
        withContext(Dispatchers.Main) {
            items = decrypted
            devices = devs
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
        runSync()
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

    suspend fun runSync() {
        val cfg = syncConfig()
        if (cfg == null || !cfg.optBoolean("registered")) {
            setSyncState("")
            return
        }
        if (store == null) return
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
                        "Your devices now sync directly with each other, which this app cannot do yet. " +
                            "Changes made here stay on this phone: export a backup file."
                    } else {
                        syncFailed(e.code)
                    }
                } catch (e: SyncError) {
                    syncFailed(e.code())
                } catch (e: IllegalStateException) {
                    syncFailed(e.code())
                } catch (e: CoreException) {
                    // A core error in the middle of a sync can leave the open store unusable: lock, unlock to retry.
                    if (e.code() == "not_enrolled") {
                        lock("This phone was removed from Rootpass on another device.")
                    } else {
                        lock("Sync failed (${e.code()}), so Rootpass locked to be safe. Unlock to try again.")
                    }
                    null
                }
            }
        }
        if (outcome != null) {
            publish()
            setSyncState(outcome)
        }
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
        if (syncConfig()?.optBoolean("registered") != true && (days == null || days > 30)) {
            s += " Sync is off, so this phone has the only copy: export a backup file now."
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
