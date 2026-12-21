package guru.k56.rootpass

import android.app.Activity
import android.content.Context
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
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
import guru.k56.rootpass.core.kitAuth
import guru.k56.rootpass.core.kitBox
import guru.k56.rootpass.core.kitGenerate
import guru.k56.rootpass.core.seedCacheOpen
import guru.k56.rootpass.core.seedCheckPin
import guru.k56.rootpass.core.seedFromPassword
import guru.k56.rootpass.core.seedPin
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

    /**
     * Counts locks (review A8). Sync runs under [mutex] but [lock] does not wait for it, so a sync that started before a
     * lock takes nothing it opened after it: [adopt] and [publish] check that no lock came between.
     */
    private val epoch = java.util.concurrent.atomic.AtomicLong()

    /** When rootpass's screens were last used, by the clock that runs in sleep ([lockIfIdle]). */
    @Volatile
    private var lastTouch = 0L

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

    /** The last breach check ([BRE-3]): item id → count and the password it was for. Kept in memory until the lock. */
    var breaches by mutableStateOf<Map<String, Pair<Long, String>>>(emptyMap())
        private set

    /** The breach counts that still hold: a password changed since the check is no longer marked. */
    fun breachCounts(): Map<String, Long> = breaches.filter { (id, b) ->
        items[id]?.optJSONObject("fields")?.opt("password") == b.second
    }.mapValues { it.value.first }

    /** Run the breach check over the logins on this phone ([BRE-1]–[BRE-3]). → how many logins were checked. */
    suspend fun checkBreaches(): Pair<Int, Int> {
        val now = items
        val found = withContext(Dispatchers.IO) { Breach.check(now) }
        breaches = found.mapValues { (id, n) -> n to (now[id]?.optJSONObject("fields")?.optString("password") ?: "") }
        return found.size to found.values.count { it > 0 }
    }

    var storeName by mutableStateOf("")
        private set
    var devices by mutableStateOf<List<DeviceEntry>>(emptyList())
        private set

    /** When each device last signed in at the sync server, id → seconds ([SRV-24]); information, not proof. */
    var seen by mutableStateOf<Map<String, Long>>(emptyMap())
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

    /** Whether this phone's identity takes its first half from a master password ([S1-2]). */
    fun isPassword(): Boolean = S1.isPassword(account())

    /** Reset the idle timer ([CLI-3]); called on every interaction with rootpass's screens. */
    fun touch() {
        lastTouch = SystemClock.elapsedRealtime()
        main.removeCallbacks(idle)
        if (unlocked) main.postDelayed(idle, IDLE_MS)
    }

    /**
     * Lock if the idle time passed while the timer could not run (review A8): a frozen or cached process runs no
     * Handler, so every screen and fill request checks the clock first ([CLI-3]).
     */
    fun lockIfIdle() {
        if (unlocked && idleExpired(lastTouch, SystemClock.elapsedRealtime(), IDLE_MS)) lock("Locked after inactivity.")
    }

    /** Takes a store a sync opened, unless a lock came since `gen`; then it is erased and the sync stops. */
    private fun adopt(gen: Long, fresh: Store) {
        if (epoch.get() != gen) {
            runCatching { fresh.erase(); fresh.destroy() }
            throw IllegalStateException("Locked.")
        }
        store = fresh
    }

    /** Erase the store key, the device keys and every decrypted item ([CLI-3]). */
    fun lock(message: String = "Locked.") {
        epoch.incrementAndGet()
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
            breaches = emptyMap()
            devices = emptyList()
            seen = emptyMap()
            folders = emptyList()
            storeName = ""
            unlocked = false
            if (wasUnlocked) status = message
        }
    }

    private suspend fun publish() {
        val gen = epoch.get()
        val s = store ?: return
        val body = JSONObject(s.body())
        val decrypted = mutableMapOf<String, JSONObject>()
        // A record that does not read under the head (an interrupted write, a damaged disk) does not block unlock
        // (SY5): it is left out here, and the next sync takes it from the server or a peer where they hold it.
        var unreadable = 0
        for (id in body.getJSONObject("items").keyList()) {
            val rec = records[id] ?: continue
            try {
                decrypted[id] = JSONObject(s.read(rec))
            } catch (_: CoreException) {
                records.remove(id)
                unreadable++
            }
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
            // A lock since this began has cleared the screen: do not show the items again (review A8).
            if (epoch.get() != gen) return@withContext
            if (unreadable > 0) {
                status = (if (unreadable == 1) "1 item" else "$unreadable items") +
                    " could not be read on this phone. Sync to restore them from your other copies."
            }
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
        val pw = S1.isPassword(meta.optString("account"))
        // [RC-6], [UNL-3]: a new instance, a fork, an unconfirmed phone or the interval needs the password.
        // A slow home must not hold the unlock: after a few seconds it counts as offline (only the interval applies).
        val reason = if (strict) {
            null
        } else if (pw) {
            // [PW-6], [PW-7]: no instance and no log; only the interval, which keeps the password in the user's memory.
            val at = db.get("meta", "rootcard")?.let(::JSONObject)?.optLong("at") ?: 0L
            if (at > 0 && now() - at <= Instance.REENTRY_DAYS * 86400L) null else "interval"
        } else {
            val check = scope.async(Dispatchers.IO) { passwordDue() ?: "" }
            when (val got = withTimeoutOrNull(CHECK_MS) { check.await() }) {
                null -> Instance.reason(db.get("meta", "rootcard")?.let(::JSONObject), null, null, now())
                "" -> null
                else -> got
            }
        }
        if (reason != null && password.isNullOrEmpty()) throw PasswordNeeded(reason, pw)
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
                    } else if (pw) {
                        // [PW-2]: R from the typed master password. With a cache it must equal the cached R ([PW-4]);
                        // in strict mode a wrong password shows when the store does not open.
                        val typed = seedFromPassword(password ?: throw PasswordNeeded("interval", true), account)
                        if (!strict && meta.has("cache")) {
                            var c: ByteArray? = null
                            try {
                                c = seedCacheOpen(d, account, id, unb64(meta.getString("cache")))
                                seedCheckPin(typed, seedPin(c))
                            } catch (_: CoreException) {
                                typed.wipe()
                                throw IllegalStateException("wrong_password")
                            } finally {
                                c?.wipe()
                            }
                        }
                        typed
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
                    if (!pw) seedCheckPin(r, unb64(meta.getString("pin"))) // [RC-4]
                    val dev = try {
                        Device.derive(r, d, account, id).also { openStore(it) }
                    } catch (e: CoreException) {
                        // A password identity keeps no pin ([PW-4]): a wrong master password shows here.
                        if (pw && !password.isNullOrEmpty() && e.code() in setOf("unlock_failed", "bad_key")) {
                            throw IllegalStateException("wrong_password")
                        }
                        throw e
                    }
                    // The typed master password was checked against the cached R, or opened the store ([UNL-3]).
                    if (pw && (strict || reason != null)) db.put("meta", "rootcard", JSONObject().put("at", now()).toString())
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

    /**
     * `R` from the typed secret while unlocked, for a new kit and the unencrypted export. A rootcard identity reads it
     * from the rootcard vault and checks this phone's pin ([RC-4]); a password identity derives it and checks it against
     * the open store's body ([PW-2], [PW-4]). The caller erases the result.
     */
    private suspend fun secretR(password: String): ByteArray {
        val meta = meta() ?: throw IllegalStateException("not_set_up")
        if (S1.isPassword(meta.optString("account"))) {
            return mutex.withLock { S1.typedR(password, meta.getString("account"), requireOpen().first) }
        }
        requireOpen()
        val s = signIn(password)
        var r: ByteArray? = null
        try {
            r = seedFromValue(s.seedValue() ?: throw SeedMissing(true))
            seedCheckPin(r, unb64(meta.getString("pin")))
            return r
        } catch (e: Exception) {
            r?.wipe()
            throw e
        } finally {
            s.close()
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
        // Earlier versions kept a pending kit's box here in the clear; the mark is enough ([HED-12], #82).
        if (db.get("meta", "kit:$sid")?.let { it != "1" } == true) db.put("meta", "kit:$sid", "1")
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
        if (device !== dev) {
            // Locked while this ran (review A8): keep nothing open.
            runCatching { fresh.erase(); fresh.destroy() }
            return null
        }
        store = fresh
        records = sync.recordsOf(sid)
        return "Sync failed ($code). Your items on this phone are unchanged; will try again later."
    }

    private fun requireOpen(): Triple<Store, Device, String> {
        val s = store ?: throw IllegalStateException("Locked.")
        val d = device ?: throw IllegalStateException("Locked.")
        return Triple(s, d, storeId ?: throw IllegalStateException("Locked."))
    }

    /**
     * Commit the open store and keep the new head together with the item records it changed (`id → record`, or null
     * for a removed item) and their changed-item marks, in one batch (SY5, [CLI-8]).
     */
    private fun commitHead(changed: Map<String, String?> = emptyMap()) {
        val (s, _, sid) = requireOpen()
        val head = s.commit()
        if (head != null || changed.isNotEmpty()) sync.saveChange(sid, head, changed)
    }

    /** Save an item (`id` null for a new one) ([FLD-5]). Returns its id. */
    suspend fun put(id: String?, item: JSONObject): String {
        val newId = withContext(Dispatchers.IO) {
            mutex.withLock {
                val (s, _, _) = requireOpen()
                val rec = s.putItem(id?.let(::unb64) ?: ByteArray(0), item.toString())
                val rid = JSONObject(rec).getString("id")
                commitHead(mapOf(rid to rec))
                records[rid] = rec
                rid
            }
        }
        publish()
        scheduleSync()
        return newId
    }

    // -- Plaintext export ([EXP-3], [EXP-7]) and an export on a device that holds the store ([EXP-6]) -------------------

    /**
     * A plaintext file for another password manager, only after the rootcard or master password ([EXP-3]): see
     * [secretR]. The caller writes the bytes and erases them.
     */
    suspend fun exportPlain(password: String, format: String): guru.k56.rootpass.core.PlainExport = withContext(Dispatchers.IO) {
        secretR(password).wipe()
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
            var order = try {
                verifyHead(head, local, epochs, account, unb64(sid))
                "newer"
            } catch (e: CoreException) {
                e.code()
            }
            // A newer head is not shown to extend this phone's ([HED-2]): with changes here it is read as diverged.
            if (order == "newer" && sync.hasPending(sid, local)) order = "fork"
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
                val (s, _, _) = requireOpen()
                var n = 0
                val changed = mutableMapOf<String, String?>()
                try {
                    for (i in 0 until plan.items.length()) {
                        val rec = s.putItem(ByteArray(0), plan.items.getJSONObject(i).toString())
                        val rid = JSONObject(rec).getString("id")
                        changed[rid] = rec
                        records[rid] = rec
                        n++
                    }
                } finally {
                    if (n > 0) commitHead(changed)
                }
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
                val (s, _, _) = requireOpen()
                val folders = (JSONObject(s.body()).optJSONObject("folders") ?: JSONObject()).keyList().toSet()
                val at = now()
                var n = 0
                val changed = mutableMapOf<String, String?>()
                try {
                    for (id in ids) {
                        val rec = records[id] ?: continue
                        val next = Items.moveTo(JSONObject(s.read(rec)), folder, folders, at) ?: continue
                        val out = s.putItem(unb64(id), next.toString())
                        changed[id] = out
                        records[id] = out
                        n++
                    }
                } finally {
                    if (n > 0) commitHead(changed) // one commit for the batch, also for what was written before an error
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
                val (s, _, _) = requireOpen()
                val removed = mutableListOf<String>()
                try {
                    for (id in ids) {
                        if (records[id] == null) continue
                        s.removeItem(unb64(id))
                        removed.add(id)
                    }
                } finally {
                    if (removed.isNotEmpty()) {
                        commitHead(removed.associateWith { null })
                        for (id in removed) records.remove(id)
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
                val (s, _, _) = requireOpen()
                s.removeItem(unb64(id))
                commitHead(mapOf(id to null))
                records.remove(id)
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
                val head = s.commit() ?: s.head()
                sync.saveRecords(sid, rotated, head) // the new head with every re-encrypted record, at once (SY5)
                records = rotated
            }
        }
        publish()
        runSync()
    }

    // -- New kit and new store key ([KIT-4], [ROT-3]) ------------------------------------------------------------------

    /** A new kit while it is shown and confirmed. `box` is confidential ([HED-12]): [wipe] it on cancel. */
    class NewKit(kit: String, internal val box: ByteArray, account: String? = null, internal val auth: String? = null) : KitCode(kit, account) {
        fun wipe() = box.wipe()
    }

    /**
     * Make a new kit ([KIT-4]): `R` comes from the typed rootcard or master password ([secretR]). A password identity's
     * kit also has an auth key for the server ([KIT-5]). Nothing changes until [replaceKit].
     */
    suspend fun newKit(password: String): NewKit = withContext(Dispatchers.IO) {
        val account = account() ?: throw IllegalStateException("not_set_up")
        val r = secretR(password)
        try {
            var kit = kitGenerate()
            if (!S1.isPassword(account)) return@withContext NewKit(kit, kitBox(kit, r, account))
            var auth: String? = null
            var tries = 0
            while (auth == null) {
                try {
                    auth = b64(kitAuth(kit, r, account))
                } catch (e: CoreException) {
                    // An unusable kit auth seed means another kit.
                    if (e.code() != "bad_key" || tries++ > 8) throw e
                    kit = kitGenerate()
                }
            }
            NewKit(kit, kitBox(kit, r, account), account, auth)
        } finally {
            r.wipe()
        }
    }

    /**
     * Put a confirmed new kit in place: the store key rotates and the kit is wrapped for the new epoch only, so the old
     * kit opens nothing written from now on. Until a sync agrees on it, `kit:<store>` marks it as pending and it is
     * carried from this phone's head onto a newer head ([CLI-8]); its box is never kept in the clear ([HED-12]).
     */
    suspend fun replaceKit(k: NewKit) {
        try {
            withContext(Dispatchers.IO) {
                mutex.withLock {
                    val (_, _, sid) = requireOpen()
                    rotateHere(k.box)
                    // Sent to the server at the next sign-in ([SRV-22]).
                    if (k.auth != null) db.put("meta", "kitauth", JSONObject().put("key", k.auth).toString())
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
        val head = s.commit() ?: s.head()
        // The new head with every re-encrypted record, and the pending kit mark, at once (SY5).
        sync.saveRecords(sid, rotated, head, kit = kitBox != null)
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
        // Both are tried again with the next session if they fail.
        runCatching { pushKitAuth(a) }
        runCatching { registerApproved(a) }
        return a
    }

    /** [SRV-22]: register the devices this phone approved in a password identity, signed with its own key. */
    private fun registerApproved(a: SyncServer) {
        val queue = db.get("meta", "register")?.let(::JSONArray) ?: return
        val account = account() ?: return
        if (!S1.isPassword(account)) return
        val d = requireOpen().second
        while (queue.length() > 0) {
            val e = queue.getJSONObject(0)
            a.registerPassword("approver", account, d, unb64(e.getString("id")), unb64(e.getString("auth")))
            queue.remove(0)
            db.put("meta", "register", queue.toString())
        }
    }

    /** [SRV-22], [KIT-5]: the kit auth key of a password identity, sent once per server after a sign-in. */
    private fun pushKitAuth(a: SyncServer) {
        val ka = db.get("meta", "kitauth")?.let(::JSONObject) ?: return
        val account = account() ?: return
        if (!S1.isPassword(account) || ka.optString("sent") == a.origin) return
        val d = requireOpen().second
        a.registerPassword("kit-key", account, d, d.id(), unb64(ka.getString("key")))
        db.put("meta", "kitauth", JSONObject().put("key", ka.getString("key")).put("sent", a.origin).toString())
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
                    val gen = epoch.get()
                    val (s, d, sid) = requireOpen()
                    val account = account() ?: throw IllegalStateException("not_set_up")
                    fun once(fresh: Boolean): Pair<SyncServer, Sync.Result> {
                        val a = session(cfg, fresh)
                        return a to sync.syncStore(a, d, account, sid, s, records) { adopt(gen, it) }
                    }
                    val (a, res) = try {
                        once(false)
                    } catch (e: HttpError) {
                        // The session may have ended at the server (restart, expiry): sign in again once.
                        if (e.code != "unauthorized") throw e
                        once(true)
                    }
                    records = res.records
                    sync.finishRevocations(a, sid, d, account, a.origin)
                    refreshSeen(a, gen)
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
                        // [CLI-13]: a refused device never registers again by itself; it says why sync is off.
                        db.put("meta", "sync", JSONObject().put("url", cfg.getString("url")).put("registered", false).put("why", REFUSED).toString())
                        forgetKitAuthSent()
                        REFUSED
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

    /**
     * The mode this phone syncs in ([SRV-16], [CLI-13]), from the server's, as [adoptMode] decides: a switch back to
     * `copy` is only offered (review E5). Offline, the last one known.
     */
    private suspend fun refreshMode(cfg: JSONObject): String = withContext(Dispatchers.IO) {
        try {
            val server = serverApi(cfg).call("GET", "/settings").optString("mode", "copy")
            val local = cfg.optString("mode", "copy")
            val wasOffered = cfg.optString("offered") == "copy"
            val (mode, offered) = adoptMode(local, wasOffered, server)
            if (mode != local || offered != wasOffered) {
                cfg.put("mode", mode)
                if (offered) cfg.put("offered", "copy") else cfg.remove("offered")
                db.put("meta", "sync", cfg.toString())
            }
            mode
        } catch (_: Exception) {
            cfg.optString("mode", "copy")
        }
    }

    /**
     * [SRV-24]: when each device last signed in at the sync server, for the Devices screen. A failure leaves the list
     * as it was; a lock since [gen] drops the answer.
     */
    private fun refreshSeen(api: StoreApi, gen: Long) {
        val map = try {
            val list = api.call("GET", "/devices").getJSONArray("devices")
            (0 until list.length()).map { list.getJSONObject(it) }
                .filter { it.has("seen") }
                .associate { it.getString("id") to it.getLong("seen") }
        } catch (_: Exception) {
            return
        }
        main.post { if (epoch.get() == gen) seen = map }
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
            val gen = epoch.get()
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
                            val res = sync.syncStore(l, d, account, sid, s, records) { adopt(gen, it) }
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
                val d = device ?: throw IllegalStateException("locked")
                val account = account() ?: throw IllegalStateException("not_set_up")
                val origin = Http.origin(cfg.getString("url")) ?: throw SyncError("bad_url")
                sync.finishRevocations(serverApi(cfg), sid, d, account, origin)
            } catch (_: Exception) {
            }
            refreshSeen(serverApi(cfg), epoch.get())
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
            val gen = epoch.get()
            val (s, d, _) = requireOpen()
            val account = account() ?: throw SyncError("locked")
            try {
                val res = sync.syncStore(l, d, account, sid, s, records) { adopt(gen, it) }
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

    /** Turning sync on found a server that does not know this phone, and registering needs the rootcard password ([SRV-3]). */
    class RegistrationNeedsPassword : Exception("This server does not know this phone yet. Enter your rootcard password to register it.")

    /** Why sync is off after the server refused this phone ([CLI-13]). */
    const val REFUSED = "Sync is off: the server no longer knows this phone. Sync was turned off for every device, or " +
        "this phone was removed. Choose Sync to turn it on again."

    /**
     * Turn sync on ([CLI-13]): sign in with the device key; only when the server does not know this phone, register it,
     * with the rootcard password ([SRV-3]) or, in a password identity, with the device's own key ([SRV-21]). The first
     * device of a password identity at a server also registers the store's other devices ([SRV-22]), so that they only
     * have to turn sync on. → [RegistrationNeedsPassword] when the password is needed and `password` is empty.
     */
    suspend fun connect(url: String, password: String) {
        withContext(Dispatchers.IO) {
            mutex.withLock {
                val reg = SyncServer(url)
                join(reg, password)
                runCatching { pushKitAuth(reg) }
                api = reg
                db.put("meta", "sync", JSONObject().put("url", reg.origin).put("registered", true).toString())
            }
        }
        runSync()
    }

    /**
     * Join a server as turning sync on does ([CLI-13]). → true when this phone registered there, false when the server
     * already knew it. Holds [mutex].
     */
    private fun join(reg: SyncServer, password: String): Boolean {
        val (s, d, _) = requireOpen()
        val identity = JSONObject(db.get("meta", "identity") ?: throw IllegalStateException("not_set_up"))
        val account = identity.getString("account")
        try {
            reg.login(account, d)
            return false
        } catch (e: HttpError) {
            if (e.code != "unauthorized" && e.code != "not_found") throw e
        }
        if (S1.isPassword(account)) {
            try {
                reg.registerPassword("device", account, d)
            } catch (e: HttpError) {
                if (e.code == "unauthorized") {
                    throw IllegalStateException(
                        "This Rootpass already syncs with that server from another device: add this phone from " +
                            "that device, or set it up again with the emergency kit.",
                    )
                }
                throw e
            }
            val me = b64(d.id())
            val devices = JSONObject(s.body()).getJSONObject("devices")
            for (id in devices.keyList()) {
                if (id == me) continue
                val auth = unb64(devices.getJSONObject(id).getString("auth").substringAfter(':'))
                runCatching { reg.registerPassword("approver", account, d, unb64(id), auth) }
            }
            forgetKitAuthSent()
        } else {
            if (password.isEmpty()) throw RegistrationNeedsPassword()
            val rc = RootcardSession.signIn(identity.getString("home"), identity.getString("handle"), password)
            try {
                reg.register(rc, d)
            } finally {
                rc.close()
            }
        }
        return true
    }

    /**
     * Move to another server ([CLI-14]). Nothing changes on this phone until the new server holds the head it holds
     * (with a copy): sync with the current server, join the new one, give a new identity there this phone's mode before
     * anything is uploaded, sync, check the head, then switch. With `last`, forget the identity at the old server
     * ([SRV-9]) afterwards; a failure there leaves the move done. → the message to show.
     */
    suspend fun moveServer(url: String, password: String, last: Boolean): String {
        val cfg = syncConfig()?.takeIf { it.optBoolean("registered") } ?: throw IllegalStateException("Turn on sync first.")
        val oldUrl = cfg.getString("url")
        val reg = SyncServer(url)
        if (reg.origin == Http.origin(oldUrl)) throw SyncError("same_server")
        if (last && !isPassword() && password.isEmpty()) {
            throw IllegalStateException("Enter your rootcard password: deleting everything on the old server needs it.")
        }
        val mode = cfg.optString("mode", "copy").ifEmpty { "copy" }
        // 1. Up to date with the current server. With no copy there, the other devices bring the rest.
        if (mode == "direct") runCatching { syncOnce() } else syncOnce()
        val old = withContext(Dispatchers.IO) {
            mutex.withLock {
                val gen = epoch.get()
                val (s, d, sid) = requireOpen()
                val account = account() ?: throw IllegalStateException("not_set_up")
                if (mode != "direct" && canon(serverApi(cfg).call("GET", "/stores/$sid").getJSONObject("head")) != s.head()) {
                    throw SyncError("stale")
                }
                // 2. Join the new server; 3. a new identity there gets this phone's mode first (review E5 otherwise).
                val joined = join(reg, password)
                if (!reg.signedIn) reg.login(account, d)
                val newMode = if (joined) {
                    reg.call("PUT", "/settings", JSONObject().put("mode", mode).toString())
                    mode
                } else {
                    reg.call("GET", "/settings").getString("mode").let { if (it == "copy" && mode == "direct") "direct" else it }
                }
                // 4. With a copy, the new server must hold the head this phone holds.
                if (newMode == "copy") {
                    records = sync.syncStore(reg, d, account, sid, s, records) { adopt(gen, it) }.records
                    val held = requireOpen().first.head()
                    if (canon(reg.call("GET", "/stores/$sid").getJSONObject("head")) != held) throw SyncError("stale")
                }
                // 5. Switch.
                val prev = api
                runCatching { pushKitAuth(reg) }
                api = reg
                db.put("meta", "sync", JSONObject().put("url", reg.origin).put("registered", true).put("mode", newMode).toString())
                prev
            }
        }
        stopDirect()
        var note = "Moved to ${reg.origin}. Move each of your other devices the same way."
        withContext(Dispatchers.IO) {
            if (!last) {
                runCatching { old?.logout() }
                return@withContext
            }
            note = try {
                mutex.withLock {
                    val d = requireOpen().second
                    val account = account() ?: throw IllegalStateException("not_set_up")
                    val at = old?.takeIf { it.origin == Http.origin(oldUrl) && it.signedIn }
                        ?: SyncServer(oldUrl).also { it.login(account, d) }
                    if (S1.isPassword(account)) {
                        at.forgetPassword(account, d)
                    } else {
                        val rc = signIn(password)
                        try {
                            at.forget(rc)
                        } finally {
                            rc.close()
                        }
                    }
                }
                "Moved to ${reg.origin}, and the old server deleted everything it held for this Rootpass."
            } catch (e: Exception) {
                "Moved to ${reg.origin}, but the old server could not delete this Rootpass: ${e.message}"
            }
        }
        scheduleSync(0)
        return note
    }

    /** The server may have forgotten the kit `auth` key with the identity: send it again after the next sign-in ([KIT-5]). */
    private fun forgetKitAuthSent() {
        val ka = db.get("meta", "kitauth")?.let(::JSONObject) ?: return
        db.put("meta", "kitauth", JSONObject().put("key", ka.getString("key")).toString())
    }

    /**
     * Turn sync off ([CLI-13]). `forget` false: this phone stops syncing and nothing changes at the server. `forget`
     * true: the server deletes everything it holds for the identity ([SRV-9]), with a fresh rootcard proof (`password`)
     * or, in a password identity, this device's signature; sync then ends on every device.
     */
    suspend fun turnOffSync(forget: Boolean, password: String) {
        withContext(Dispatchers.IO) {
            mutex.withLock {
                val cfg = syncConfig()?.takeIf { it.optBoolean("registered") } ?: throw IllegalStateException("Sync is already off.")
                val (_, d, _) = requireOpen()
                if (forget) {
                    val account = account() ?: throw IllegalStateException("not_set_up")
                    val a = session(cfg, true)
                    if (S1.isPassword(account)) {
                        a.forgetPassword(account, d)
                    } else {
                        val rc = signIn(password)
                        try {
                            a.forget(rc)
                        } finally {
                            rc.close()
                        }
                    }
                    forgetKitAuthSent()
                    db.del("meta", "register")
                } else {
                    api?.logout()
                }
                api = null
                db.put("meta", "sync", JSONObject().put("url", cfg.getString("url")).put("registered", false).toString())
            }
        }
        main.removeCallbacks(syncLater)
        stopDirect()
        setSyncState("")
    }

    /**
     * Choose whether the server keeps a copy of the stores (`copy`) or only introduces the devices (`direct`)
     * ([SRV-16]). Switching to direct first brings this phone up to date, then deletes the server's copy with the head
     * key's signature ([SRV-9]). → SyncError `not_empty` when the server holds a store this phone does not.
     */
    suspend fun setMode(mode: String) {
        val cfg = syncConfig()?.takeIf { it.optBoolean("registered") } ?: throw IllegalStateException("Turn on sync first.")
        if (mode != "copy" && mode != "direct") throw IllegalStateException("bad_field")
        // Keeping direct while another device's switch to copy is offered tells the server again (review E5).
        val offered = cfg.optString("offered") == "copy"
        if (mode == cfg.optString("mode", "copy") && !(mode == "direct" && offered)) return
        if (mode == "direct") syncOnce() // a failure here stops the switch: the server's copy may hold what this phone lacks
        withContext(Dispatchers.IO) {
            mutex.withLock {
                val (s, _, sid) = requireOpen()
                val a = serverApi(cfg)
                if (mode == "direct") {
                    val stores = a.call("GET", "/stores").getJSONArray("stores")
                    for (i in 0 until stores.length()) {
                        val id = stores.getJSONObject(i).getString("store")
                        if (id != sid) throw SyncError("not_empty")
                        // Only a copy this phone fully holds is deleted: the sync above must have agreed on this head.
                        if (canon(a.call("GET", "/stores/$id").getJSONObject("head")) != s.head()) throw SyncError("stale")
                        val body = JSONObject().put("rev", JSONObject(s.head()).get("rev")).put("sig", b64(s.deleteRequest()))
                        a.call("POST", "/stores/$id/delete", body.toString())
                    }
                }
                a.call("PUT", "/settings", JSONObject().put("mode", mode).toString())
                val next = (syncConfig() ?: cfg).put("mode", mode)
                next.remove("offered")
                db.put("meta", "sync", next.toString())
            }
        }
        scheduleSync(0)
    }

    // -- Enrollment of another device ([ENR-3], [ENR-4]) --------------------------------------------------------------

    class Pending(val t: ByteArray, val request: ByteArray, val label: String)

    /** Fetch and decrypt the request for a typed code; the user then confirms its label. */
    suspend fun readEnrollment(code: String): Pending = withContext(Dispatchers.IO) {
        mutex.withLock {
            val cfg = syncConfig() ?: throw IllegalStateException("Connect a sync server first.")
            val t = enrollmentCodeParse(code)
            val msg = try {
                serverApi(cfg).call("GET", "/mailbox/${b64(enrollmentMailbox(t))}").getString("msg")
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
                    val before = JSONObject(s.body()).getJSONObject("devices").keyList().toSet()
                    val label = try {
                        s.addDevice(p.t, p.request, d.id(), now())
                    } catch (e: CoreException) {
                        // [PW-5]: the request carries pin(R) of the master password typed on the new device.
                        if (e.code() == "seed_changed" && isPassword()) {
                            throw IllegalStateException("The master password typed on the new device is not this Rootpass's. Start again on the new device.")
                        }
                        throw e
                    }
                    commitHead()
                    val account = account()
                    if (account != null && S1.isPassword(account)) {
                        // [SRV-22]: a password identity's new device has no proof of its own; this device registers it, signed.
                        val devices = JSONObject(s.body()).getJSONObject("devices")
                        val id = devices.keyList().first { it !in before }
                        // Queued first, so that a failure here is made good at the next sync.
                        val queue = db.get("meta", "register")?.let(::JSONArray) ?: JSONArray()
                        queue.put(JSONObject().put("id", id).put("auth", devices.getJSONObject(id).getString("auth").substringAfter(':')))
                        db.put("meta", "register", queue.toString())
                    }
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
                // Only the epoch records that verify as a chain back from the head go into the file ([ROT-5]).
                val epochs = sync.knownEpochs(sid, head)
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

/** Whether the idle time has passed since `lastTouch` (both from `SystemClock.elapsedRealtime`) ([CLI-3], review A8). */
internal fun idleExpired(lastTouch: Long, now: Long, idleMs: Long): Boolean = lastTouch > 0 && now - lastTouch >= idleMs

/**
 * The mode a phone in `local` mode takes when the server reports `server` ([SRV-16], [CLI-13], review E5), and whether a
 * switch to `copy` stands offered. A switch to `direct` is taken at once: the server keeps less. A switch from direct
 * back to copy would upload the stores, which a server or a stolen session could ask for, so it is only offered: the
 * phone stays direct until the user ticks the box here.
 */
internal fun adoptMode(local: String, offered: Boolean, server: String): Pair<String, Boolean> = when {
    local == "direct" && server == "copy" -> "direct" to true
    else -> server to false
}
