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
import guru.k56.rootpass.core.passwordCheck
import guru.k56.rootpass.core.seedCacheOpen
import guru.k56.rootpass.core.seedCheckPin
import guru.k56.rootpass.core.seedFromPassword
import guru.k56.rootpass.core.chainEpochs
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

    /** At most this many stores per identity ([LIM-1]). */
    const val MAX_STORES = 64
    private const val CHECK_MS = 4_000L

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
    // A master password change (SPEC §3.2), while unlocked: this phone's keys from the change record's other half, the
    // record itself (halves erased on lock), this phone's R, and the keys it signed in with at the sync server (during
    // a change perhaps the old ones, [PW-12]).
    private var others: List<Device> = emptyList()
    private var change: Change.Record? = null
    private var heldR: ByteArray? = null

    @Volatile
    private var serverKey: Device? = null

    @Volatile
    private var settling = false

    /** The master password was changed on another device: the screen asks for the new one ([PW-11]). */
    var rekeyAsked by mutableStateOf(false)
        private set

    /** An open store and the records this phone holds for it. */
    private class Open(var store: Store, var records: MutableMap<String, String>)

    /** Every store this phone holds, opened at unlock ([CLI-15] 1), by id. */
    private val open = ConcurrentHashMap<String, Open>()

    /**
     * Stores this phone holds that did not open at unlock ([CLI-15] 1): left as saved, not synced, not offered, and no
     * password change or move to another server starts while there is one.
     */
    private val unopened: MutableSet<String> = ConcurrentHashMap.newKeySet()

    /** What unlock has to say once the vault is shown. */
    @Volatile
    private var unlockNote: String? = null

    /** The store shown and changed by the screens ([CLI-15] 2). */
    @Volatile
    var storeId: String? = null
        private set
    private val store: Store? get() = storeId?.let { open[it]?.store }
    private val records: MutableMap<String, String>
        get() = storeId?.let { open[it]?.records } ?: mutableMapOf()

    @Volatile
    private var api: SyncServer? = null
    private lateinit var appContext: Context

    /** Decrypted items of the selected store by id, for the UI. Replaced whole on every change. */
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

    /** Decrypted items of every open store by [ref], for autofill ([CLI-15] 1). */
    var allItems by mutableStateOf<Map<String, JSONObject>>(emptyMap())
        private set
    var storeName by mutableStateOf("")
        private set

    /** Every open store, id → name, sorted by name ([CLI-15] 2). */
    var stores by mutableStateOf<List<Pair<String, String>>>(emptyList())
        private set

    /** A store found by sync that this phone has not held, shown for the user to accept ([CLI-15] 5). */
    class Offer(val store: String, val name: String, val creator: String?)

    var offers by mutableStateOf<List<Offer>>(emptyList())
        private set

    /** The checked copies behind [offers]; nothing of them is kept before the user accepts. */
    private val offered = ConcurrentHashMap<String, Copy>()

    /** Stores the user declined until the next unlock. */
    private val dismissed = ConcurrentHashMap.newKeySet<String>()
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
    private fun adopt(gen: Long, sid: String, fresh: Store) {
        val o = open[sid]
        if (epoch.get() != gen || o == null) {
            runCatching { fresh.erase(); fresh.destroy() }
            throw IllegalStateException("Locked.")
        }
        o.store = fresh
    }

    /**
     * Puts a store made under [mutex] among the open ones, and shows it if `show`, unless a lock came since `gen`; then
     * it is erased (review A8, [CLI-3]). [lock] does not wait for the mutex: it counts first and closes what is open
     * after, so a store put here either sees the count and erases itself or is closed by that lock. The store is saved
     * already: after a lock it opens at the next unlock ([AddedLocked]).
     */
    private fun keepOpen(gen: Long, sid: String, o: Open, show: Boolean = false) {
        open[sid] = o
        if (show) storeId = sid
        if (epoch.get() == gen) return
        // Erased here whether or not that lock's closeAll saw it: a second erase only throws, inside runCatching.
        open.remove(sid, o)
        runCatching { o.store.erase(); o.store.destroy() }
        if (show && storeId == sid) storeId = null
        throw AddedLocked()
    }

    /** A store was saved, but the vault locked before it was opened: it opens at the next unlock. */
    class AddedLocked : IllegalStateException("Locked.")

    /**
     * [CLI-15] 4: make a device change for every store that did not reach store `sid` ([Sync.catchUp]). Holds [mutex],
     * or runs at unlock before anything else can.
     */
    private fun catchUp(sid: String) {
        val o = open[sid] ?: return
        sync.catchUp(sid, o.store, o.records) { open[it]?.store }?.let { o.records = it }
    }

    /** The devices that open store `sid` lists. */
    private fun listedIn(sid: String): Set<String> = JSONObject(opened(sid).store.body()).getJSONObject("devices").keyList().toSet()

    /** The open store `sid`, or the selected one. */
    private fun opened(sid: String? = storeId): Open = sid?.let { open[it] } ?: throw IllegalStateException("Locked.")

    /** [CLI-15] 3: the devices that every open store lists, which a new store gets. */
    private fun sharedDevices(): List<String> {
        val all = openIds().map { JSONObject(opened(it).store.body()).getJSONObject("devices") }
        return all.firstOrNull()?.keyList().orEmpty().filter { id -> all.all { it.has(id) } }
    }

    /** The ids of the open stores, the selected one first. */
    private fun openIds(): List<String> {
        val sel = storeId
        return listOfNotNull(sel?.takeIf { open.containsKey(it) }) + open.keys.filter { it != sel }.sorted()
    }

    /** Close every open store and every offer. */
    private fun closeAll() {
        for (o in open.values) runCatching { o.store.erase(); o.store.destroy() }
        open.clear()
        unopened.clear()
        offered.clear()
    }

    /** Erase the store key, the device keys and every decrypted item ([CLI-3]). */
    fun lock(message: String = "Locked.") {
        epoch.incrementAndGet()
        main.removeCallbacks(idle)
        stopDirect()
        closeAll()
        dismissed.clear()
        device?.erase()
        device?.destroy()
        for (o in others) runCatching { o.erase(); o.destroy() }
        others = emptyList()
        change?.wipe()
        change = null
        heldR?.wipe()
        heldR = null
        serverKey = null
        device = null
        storeId = null
        val a = api
        api = null
        if (a != null) Thread { a.logout() }.start()
        val wasUnlocked = unlocked
        // Kept for the unlock screen, which says why the app locked (no secrets: only this message).
        if (wasUnlocked) runCatching { db.put("meta", "lastLock", "${timeNow()}: $message") }
        main.post {
            items = emptyMap()
            breaches = emptyMap()
            allItems = emptyMap()
            stores = emptyList()
            offers = emptyList()
            devices = emptyList()
            seen = emptyMap()
            folders = emptyList()
            storeName = ""
            unlocked = false
            rekeyAsked = false
            if (wasUnlocked) status = message
        }
    }

    /** The items of an open store, and how many of its records did not read. */
    private fun readItems(o: Open): Pair<Map<String, JSONObject>, Int> {
        val body = JSONObject(o.store.body())
        val decrypted = mutableMapOf<String, JSONObject>()
        // A record that does not read under the head (an interrupted write, a damaged disk) does not block unlock
        // (SY5): it is left out here, and the next sync takes it from the server or a peer where they hold it.
        var unreadable = 0
        for (id in body.getJSONObject("items").keyList()) {
            val rec = o.records[id] ?: continue
            try {
                decrypted[id] = JSONObject(o.store.read(rec))
            } catch (_: CoreException) {
                o.records.remove(id)
                unreadable++
            }
        }
        return decrypted to unreadable
    }

    private suspend fun publish() {
        val gen = epoch.get()
        val sel = storeId ?: return
        val s = open[sel]?.store ?: return
        var unreadable = 0
        val every = mutableMapOf<String, JSONObject>()
        var decrypted: Map<String, JSONObject> = emptyMap()
        val names = mutableListOf<Pair<String, String>>()
        // Devices are the identity's: the same in every store ([CLI-15] 4), so the union shows them all.
        val devs = linkedMapOf<String, DeviceEntry>()
        val self = device?.id()?.let(::b64)
        for ((sid, o) in open.entries.toList()) {
            val (its, bad) = try {
                readItems(o)
            } catch (_: Exception) {
                continue // closed by a lock or a failed sync since
            }
            unreadable += bad
            if (sid == sel) decrypted = its
            for ((id, item) in its) every[ref(sid, id)] = item
            val body = JSONObject(o.store.body())
            names.add(sid to body.optString("name"))
            val d = body.getJSONObject("devices")
            for (id in d.keyList()) {
                val e = d.getJSONObject(id)
                devs.getOrPut(id) { DeviceEntry(id, e.optString("label"), e.optLong("added"), e.optBoolean("weak"), id == self) }
            }
        }
        val body = JSONObject(s.body())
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
            unlockNote?.let {
                status = it
                unlockNote = null
            }
            items = decrypted
            allItems = every
            stores = names.sortedBy { it.second.lowercase() }
            devices = devs.values.toList()
            folders = folderList
            storeName = name
            offers = offered.values.sortedBy { it.name.lowercase() }.map { Offer(it.store, it.name, it.creator) }
            unlocked = true
            touch()
        }
    }

    /** Show another open store ([CLI-15] 2); new items, folders and imports go to it. */
    suspend fun select(sid: String) {
        if (!open.containsKey(sid) || sid == storeId) return
        withContext(Dispatchers.IO) {
            mutex.withLock {
                if (!open.containsKey(sid)) return@withLock
                storeId = sid
                db.put("meta", "selected", sid)
            }
        }
        publish()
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
                var typedNew: ByteArray? = null
                var session: RootcardSession? = null
                try {
                    val id = unb64(meta.getString("id"))
                    val account = meta.getString("account")
                    // [PW-9]: the change record, while a master password change is under way or recent.
                    val rec = if (pw) db.get("meta", "change")?.let { Change.Record.open(d, account, it) } else null
                    r = if (!strict && reason == null && meta.has("cache")) {
                        seedCacheOpen(d, account, id, unb64(meta.getString("cache")))
                    } else if (pw) {
                        // [PW-2]: R from the typed master password. With a cache it must equal the cached R ([PW-4]) or,
                        // during a change, its new R ([PW-9]); otherwise it may be the new password of a change made on
                        // another device, checked against the store's seed once it is open ([PW-11]). In strict mode a
                        // wrong password shows when the store does not open.
                        val typed = seedFromPassword(password ?: throw PasswordNeeded("interval", true), account)
                        if (!strict && meta.has("cache")) {
                            val c = seedCacheOpen(d, account, id, unb64(meta.getString("cache")))
                            val known = listOfNotNull(c, rec?.takeIf { it.done == 0L }?.new)
                            if (known.any { same(it, typed) }) {
                                c.wipe()
                                typed
                            } else {
                                // The cached R opens; the typed one is kept for the check below.
                                typedNew = typed
                                c
                            }
                        } else {
                            typed
                        }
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
                    // Each half's keys use the device id the change record gives it (a new one only after an unusable
                    // auth seed, [DEV-5]); D does not depend on the id.
                    fun idFor(x: ByteArray): ByteArray = when {
                        rec != null && same(x, rec.old) -> unb64(rec.oldId)
                        rec != null && same(x, rec.new) -> unb64(rec.newId)
                        else -> id
                    }
                    val dev = try {
                        val own = Device.derive(r, d, account, idFor(r))
                        val more = rec?.let { listOf(it.old, it.new) }.orEmpty().filter { !same(it, r) }.map { Device.derive(it, d, account, idFor(it)) }
                        openStore(own, more)
                        device!!
                    } catch (e: CoreException) {
                        // A password identity keeps no pin ([PW-4]): a wrong master password shows here.
                        if (pw && !password.isNullOrEmpty() && e.code() in setOf("unlock_failed", "bad_key")) {
                            rec?.wipe()
                            throw IllegalStateException(if (strict) "strict_new" else "wrong_password")
                        }
                        rec?.wipe()
                        throw e
                    }
                    change = rec
                    if (pw) {
                        heldR = r.copyOf()
                        val typed = typedNew
                        if (typed != null) {
                            // [PW-11]: a typed password that is not this phone's is accepted only as the store's new one;
                            // then this phone moves to it now, while D is at hand.
                            try {
                                val seed = unb64(JSONObject(store!!.body()).getString("seed"))
                                if (!Change.equal(seedPin(typed), seed)) throw IllegalStateException("wrong_password")
                                startRekey(typed, d)
                            } catch (e: Exception) {
                                lock()
                                throw e
                            }
                        }
                    }
                    // The typed master password was checked against the cached R, or opened the store ([UNL-3]).
                    if (pw && (strict || reason != null)) db.put("meta", "rootcard", JSONObject().put("at", now()).toString())
                    session?.let { confirm(it, reason, dev) }
                } finally {
                    session?.close()
                    d.wipe()
                    r?.wipe()
                    typedNew?.wipe()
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

    /**
     * Open every store this phone holds ([UNL-1] step 4, [CLI-15] 1) with `dev` or, during a master password change, with
     * this phone's keys of the other half ([PW-9]), and select the one shown last.
     */
    private fun openStore(dev: Device, more: List<Device> = emptyList()) {
        val heads = db.all("heads")
        if (heads.isEmpty()) {
            for (k in listOf(dev) + more) runCatching { k.erase(); k.destroy() }
            throw IllegalStateException("no store")
        }
        device = dev
        others = more
        // A store that does not open (damaged, or at a password this phone does not hold) does not lock out the others:
        // it is left as saved and reported. Unlock fails only when none opens.
        var first: Exception? = null
        for ((sid, head) in heads) {
            try {
                val (s, opener) = Keys(device ?: dev, others).open(head)
                open[sid] = Open(s, sync.recordsOf(sid))
                useKeys(opener)
            } catch (e: Exception) {
                if (first == null) first = e
                unopened.add(sid)
            }
        }
        for (sid in heads.keys) {
            // Earlier versions kept a pending kit's box here in the clear; the mark is enough ([HED-12], #82).
            if (db.get("meta", "kit:$sid")?.let { it != "1" } == true) db.put("meta", "kit:$sid", "1")
        }
        // A device change that ended half-way is finished here, also without sync.
        for (sid in open.keys.toList()) {
            try {
                catchUp(sid)
            } catch (_: Exception) {
                // Tried again at the next sync, from what this phone saved.
                val o = open.remove(sid) ?: continue
                runCatching { o.store.erase(); o.store.destroy() }
                try {
                    val (s, opener) = Keys(device ?: dev, others).open(db.get("heads", sid) ?: throw IllegalStateException("no head"))
                    open[sid] = Open(s, sync.recordsOf(sid))
                    useKeys(opener)
                } catch (_: Exception) {
                    unopened.add(sid)
                }
            }
        }
        if (open.isEmpty()) {
            closeAll()
            for (k in listOfNotNull(device) + others) runCatching { k.erase(); k.destroy() }
            device = null
            others = emptyList()
            throw first ?: IllegalStateException("unlock_failed")
        }
        storeId = db.get("meta", "selected")?.takeIf { open.containsKey(it) } ?: open.keys.sorted().first()
        unlockNote = unopened.size.takeIf { it > 0 }?.let { n ->
            (if (n == 1) "One store did not open on this phone and is" else "$n stores did not open on this phone and are") +
                " left as saved. A master password change or a move to another server waits until " +
                (if (n == 1) "it opens." else "they open.")
        }
    }

    /**
     * After a failed sync, open the store again from the head and records this phone saved, which a sync changes only
     * once it has succeeded; nothing saved here is lost and the next sync tries again. Locks only if even that fails.
     * Call with the mutex held. Returns the sync state to show, or null after locking.
     */
    private fun reopenSaved(code: String, sids: Collection<String> = open.keys.toList()): String? {
        val dev = device
        for (sid in sids) {
            val o = open[sid] ?: continue
            val head = db.get("heads", sid)
            val (fresh, opener) = try {
                if (dev == null || head == null) throw IllegalStateException("Locked.")
                Keys(dev, others).open(head) // the keys of either half during a change ([PW-9])
            } catch (e: Exception) {
                main.post { lock("Sync failed ($code), so Rootpass locked to be safe. Unlock to try again.") }
                return null
            }
            runCatching { o.store.erase(); o.store.destroy() } // may already be closed by the failed sync
            if (device !== dev || open[sid] !== o) {
                // Locked while this ran (review A8): keep nothing open.
                runCatching { fresh.erase(); fresh.destroy() }
                return null
            }
            o.store = fresh
            o.records = sync.recordsOf(sid)
            useKeys(opener)
        }
        return "Sync failed ($code). Your items on this phone are unchanged; will try again later."
    }

    /** The selected store, the device and the store's id. */
    private fun requireOpen(): Triple<Store, Device, String> {
        val sid = storeId ?: throw IllegalStateException("Locked.")
        val s = open[sid]?.store ?: throw IllegalStateException("Locked.")
        val d = device ?: throw IllegalStateException("Locked.")
        return Triple(s, d, sid)
    }

    /**
     * Commit an open store (the selected one by default) and keep the new head together with the item records it
     * changed (`id → record`, or null for a removed item) and their changed-item marks, in one batch (SY5, [CLI-8]).
     */
    private fun commitHead(changed: Map<String, String?> = emptyMap(), sid: String? = storeId) {
        val id = sid ?: throw IllegalStateException("Locked.")
        val head = opened(id).store.commit()
        if (head != null || changed.isNotEmpty()) sync.saveChange(id, head, changed)
    }

    /**
     * Save an item (`id` null for a new one) ([FLD-5]) in the store `sid`: the selected one unless an existing item of
     * another store is updated ([CLI-15] 2). Returns its id.
     */
    suspend fun put(id: String?, item: JSONObject, sid: String? = null): String {
        val newId = withContext(Dispatchers.IO) {
            mutex.withLock {
                val o = opened(sid ?: storeId)
                val rec = o.store.putItem(id?.let(::unb64) ?: ByteArray(0), item.toString())
                val rid = JSONObject(rec).getString("id")
                commitHead(mapOf(rid to rec), sid ?: storeId)
                o.records[rid] = rec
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
            requireOpen()
            // [CLI-15] 2: every open store. Folder ids are random, so the stores' folders do not collide.
            val list = JSONArray()
            for (item in allItems.values) list.put(item)
            val folders = JSONObject()
            for (o in open.values) {
                val fo = JSONObject(o.store.body()).optJSONObject("folders") ?: continue
                for (k in fo.keyList()) folders.put(k, fo.get(k))
            }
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
                ?: return@withLock ExportPlan("This export holds no copy of the selected store.")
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
                            val o = opened(sid)
                            o.records = sync.acceptPut(keys(), account, sid, o.store, o.records, body).first
                        }
                    }
                    publish()
                    scheduleSync()
                }
            }
            if (order != "stale" && order != "fork") throw IllegalStateException(order)
            verifyHead(head, "", epochs, account, unb64(sid)) // first contact ([HED-2])
            val old = Keys(d, others).open(head).first // an export from before a password change opens too ([PW-9])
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
                importItems(ImportPlan("rootpass-export", list, 0), sid)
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

    /** Add the parsed items as new items of the selected store (or `sid`) in one commit. Returns how many were added. */
    suspend fun importItems(plan: ImportPlan, sid: String? = null): Int {
        val added = withContext(Dispatchers.IO) {
            mutex.withLock {
                val o = opened(sid ?: storeId)
                var n = 0
                val changed = mutableMapOf<String, String?>()
                try {
                    for (i in 0 until plan.items.length()) {
                        val rec = o.store.putItem(ByteArray(0), plan.items.getJSONObject(i).toString())
                        val rid = JSONObject(rec).getString("id")
                        changed[rid] = rec
                        o.records[rid] = rec
                        n++
                    }
                } finally {
                    if (n > 0) commitHead(changed, sid ?: storeId)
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
                requireOpen()
                // [CLI-15] 4: from every store that lists the device. Every store is marked first, so a removal that
                // ends half-way is made in the rest at the next unlock or sync ([catchUp]).
                val sids = openIds().filter { JSONObject(opened(it).store.body()).getJSONObject("devices").has(deviceId) }
                // Every store this phone holds is marked, also one that does not list the device yet (an approval still
                // waiting to be carried there is then not carried) or did not open here (it loses the device when it
                // opens) ([CLI-15] 1, 4).
                for (sid in openIds() + unopened) sync.addRevocation(sid, deviceId)
                for (sid in sids) rotateHere(sid, listOf(deviceId), null)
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
        // [CLI-15] 4: the old kit would still open a store that did not open here, so a new kit waits for it.
        if (unopened.isNotEmpty()) throw IllegalStateException("A store did not open on this phone. A new kit waits until every store opens.")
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
                    requireOpen()
                    // [CLI-15] 4: the kit opens every store. The first gets the new box; each other store carries it
                    // from the first and is marked for that with the first one's head, so a kit that ends half-way is
                    // carried into the rest at the next unlock or sync ([catchUp]).
                    val sids = openIds()
                    val first = sids.first()
                    rotateHere(first, emptyList(), k.box, ops = sync.kitFromOps(sids.drop(1) + unopened, first))
                    for (sid in sids.drop(1)) rotateHere(sid, emptyList(), kitFrom = opened(first).store)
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

    /** A new store key on request ([ROT-3]), for the selected store ([CLI-15] 4). */
    suspend fun newStoreKey() {
        withContext(Dispatchers.IO) { mutex.withLock { rotateHere(requireOpen().third, emptyList(), null) } }
        publish()
        runSync()
    }

    /**
     * Rotate the key of the store `sid` here ([ROT-1]) without the devices `revoke`, with a new kit if `kitBox` is set or
     * the kit of `kitFrom` carried over ([CLI-15] 4), and keep the result with `ops`. Holds [mutex].
     */
    private fun rotateHere(
        sid: String,
        revoke: List<String>,
        kitBox: ByteArray? = null,
        kitFrom: Store? = null,
        ops: List<Kv.Op> = emptyList(),
    ) {
        val o = opened(sid)
        val rotated = sync.rotate(o.store, revoke, o.records)
        if (kitBox != null) o.store.setKit(kitBox, now())
        if (kitFrom != null) o.store.carryKit(kitFrom)
        val head = o.store.commit() ?: o.store.head()
        val kit = kitBox != null || kitFrom != null
        val done = if (kitFrom != null) listOf(Kv.Op("meta", "kitfrom:$sid", null)) else emptyList()
        // The new head with every re-encrypted record, and the pending kit mark, at once (SY5).
        sync.keep(sid, rotated, head, kit = kit, ops = ops + done)
        o.records = rotated
    }

    // -- Changing the master password (SPEC §3.2) ----------------------------------------------------------------------
    // The phone where it is changed writes one head that rotates the store key, moves its own keys and the kit to the
    // new password and sets the new `seed` ([PW-10]); every other device rekeys itself after the user types the new
    // password there ([PW-11]). The change record ([PW-9]) makes each step repeatable after an interruption; [settle]
    // runs after every unlock and sync and takes the next step ([PW-12], [PW-13]). As the extension's vault.js.

    /** This phone's keys for a sync: the current ones and, during a change, those of the other half ([PW-9]). */
    private fun keys(): Keys {
        val d = requireOpen().second
        val me = b64(d.id())
        return Keys(d, others, others.map { b64(it.id()) }.filter { it != me }.toSet()) { useKeys(it) }
    }

    /** Make `k` (one of this phone's keys) the current keys, keeping the others. */
    private fun useKeys(k: Device) {
        val d = device ?: return
        if (k === d) return
        others = listOf(d) + others.filter { it !== k }
        device = k
    }

    /** Whether two halves are the same `R`, compared by their pins in constant time ([CLI-7]). */
    private fun same(a: ByteArray, b: ByteArray) = Change.equal(seedPin(a), seedPin(b))

    /** This phone's keys from the half `r` among those held now, or null. */
    private fun keysOf(r: ByteArray): Device? {
        val pin = seedPin(r)
        return (listOfNotNull(device) + others).firstOrNull { Change.equal(it.seedPin(), pin) }
    }

    /** The half this phone's current keys come from. */
    private fun currentR(): ByteArray? {
        val pin = device?.seedPin() ?: return null
        return listOfNotNull(heldR, change?.old, change?.new).firstOrNull { Change.equal(seedPin(it), pin) }
    }

    private fun keepChange(rec: Change.Record?) {
        if (rec == null) db.del("meta", "change") else db.put("meta", "change", rec.toJson())
    }

    private fun dropChange(freeOthers: Boolean) {
        change?.wipe()
        change = null
        keepChange(null)
        if (freeOthers) {
            for (o in others) runCatching { o.erase(); o.destroy() }
            others = emptyList()
        }
    }

    /**
     * The keys of `r` on this phone ([DEV-5]): with this phone's id, or, when that gives an unusable auth seed, with a
     * new id. D does not depend on the id. → the keys and their id
     */
    private fun keysFor(r: ByteArray, d: ByteArray, account: String, id: ByteArray): Pair<Device, ByteArray> {
        try {
            return Device.derive(r, d, account, id) to id
        } catch (e: CoreException) {
            if (e.code() != "bad_key") throw e
        }
        val random = java.security.SecureRandom()
        repeat(8) {
            val other = ByteArray(16).also(random::nextBytes)
            try {
                return Device.derive(r, d, account, other) to other
            } catch (e: CoreException) {
                if (e.code() != "bad_key") throw e
            }
        }
        throw IllegalStateException("bad_key")
    }

    /** Take the next step of a change, if there is one ([PW-9]). Never throws: a failure is shown and tried again later. */
    private suspend fun settle(depth: Int = 0) {
        if (!isPassword() || store == null || settling || depth > 3) return
        settling = true
        var next = "none"
        try {
            next = withContext(Dispatchers.IO) { mutex.withLock { settleStep() } }
            if (next == "sync") {
                publish()
                runSync()
            }
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            withContext(Dispatchers.Main) {
                status = "The master password change could not continue (${friendly(e)}). It continues at the next unlock."
            }
            next = "none"
        } finally {
            settling = false
        }
        when (next) {
            "ask" -> withContext(Dispatchers.Main) { rekeyAsked = true }
            "sync", "again" -> settle(depth + 1)
            "done" -> {
                publish()
                withContext(Dispatchers.Main) { rekeyAsked = false }
                scheduleSync(0)
            }
        }
    }

    /** Holds [mutex]. Returns what [settle] does next: `none`, `ask`, `sync` (a head was written), `again` or `done`. */
    private fun settleStep(): String {
        val s = try {
            requireOpen().first
        } catch (_: IllegalStateException) {
            return "none"
        }
        seedOf(s) ?: return "none" // not a password identity
        val c = change
        // [CLI-15] 4: a store still at the old password that the device which made the change did not change (one made
        // meanwhile on a device that had not learned of it) is brought to the new one here.
        if (c != null && (c.done > 0 || c.kitBox == null) && bringStores()) return "sync"
        // [CLI-15] 4: over every open store.
        val steps = openIds().map { sid -> opened(sid).store.let { Change.nextStep(seedOf(it), keysIn(it).seedPin(), c?.pins()) } }
        val step = Change.storesStep(steps)
        return when (step) {
            "change" -> {
                passwordHead()
                "sync"
            }
            "rekey" -> {
                rekeyHead()
                "sync"
            }
            "finish" -> if (finishChange()) "done" else "none"
            "lost", "drop" -> {
                if (c?.kitBox != null && step == "lost") {
                    main.post {
                        status = "The master password was changed on another device at the same time, and that change was " +
                            "kept. The kit this phone showed for your change does not work: destroy it."
                    }
                }
                dropChange(false)
                "again"
            }
            "ask" -> {
                if (c != null && c.done > 0 && c.kitBox != null) {
                    main.post {
                        status = "The master password was changed again on another device. Make a new emergency kit once " +
                            "this phone uses the new password."
                    }
                }
                "ask"
            }
            else -> {
                // [PW-12]: the old half is kept for the re-entry interval only.
                if (c != null && c.done > 0 && now() - c.done > Change.KEEP_OLD_DAYS * 86400L) dropChange(true)
                "none"
            }
        }
    }

    /** A store's `seed`, or null outside a password identity. */
    private fun seedOf(s: Store): ByteArray? = JSONObject(s.body()).optString("seed").ifEmpty { null }?.let(::unb64)

    /** Whether store `s` lists this phone under `keys`. */
    private fun lists(s: Store, keys: Device): Boolean =
        JSONObject(s.body()).getJSONObject("devices").optJSONObject(b64(keys.id()))?.optString("auth") == "ed25519:${b64(keys.authPublic())}"

    /** This phone's keys that store `s` lists, of those held now. */
    private fun keysIn(s: Store): Device {
        val d = device ?: throw IllegalStateException("Locked.")
        return (listOf(d) + others).firstOrNull { lists(s, it) } ?: d
    }

    /**
     * [CLI-15] 4: whether store `s`, at the change's old password with this phone's old keys, can be brought to the new
     * one here ([bringChange]): this phone holds both halves and an open store is at the new password already.
     */
    private fun bringable(s: Store): Boolean {
        val c = change ?: return false
        val oldKeys = keysOf(c.old) ?: return false
        keysOf(c.new) ?: return false
        val seed = seedOf(s) ?: return false
        return Change.equal(seed, c.pins().old) && lists(s, oldKeys) && atNew() != null
    }

    /** An open store at the change's new password that has a kit, to take the kit from. */
    private fun atNew(): Store? {
        val pin = change?.pins()?.new ?: return null
        return openIds().map { opened(it).store }.firstOrNull { st ->
            seedOf(st)?.let { Change.equal(it, pin) } == true && JSONObject(st.body()).optJSONObject("kit") != null
        }
    }

    /**
     * [PW-10], [CLI-15] 4: move store `s` from the change's old password to the new one, as the device that made the
     * change does: this phone's new keys, the kit of a store already at the new password, the new `seed` and a new store
     * key. For a store the device that made the change never held (made elsewhere meanwhile, or found later). Returns
     * the re-encrypted records.
     */
    private fun bringChange(s: Store, records: Map<String, String>): MutableMap<String, String> {
        val c = change ?: throw IllegalStateException("not_enrolled")
        val from = atNew() ?: throw IllegalStateException("not_enrolled")
        val box = unb64(JSONObject(from.body()).getJSONObject("kit").getString("box").substringAfter(':'))
        try {
            val all = JSONArray()
            for (id in JSONObject(s.body()).getJSONObject("items").keyList()) all.put(JSONObject(records[id] ?: throw SyncError("incomplete")))
            val oldKeys = keysOf(c.old) ?: throw IllegalStateException("not_enrolled")
            val newKeys = keysOf(c.new) ?: throw IllegalStateException("not_enrolled")
            val out = JSONArray(s.changePassword(oldKeys, newKeys, box, now(), canon(all)))
            val recs = mutableMapOf<String, String>()
            for (i in 0 until out.length()) recs[out.getJSONObject(i).getString("id")] = canon(out.getJSONObject(i))
            return recs
        } finally {
            box.wipe()
        }
    }

    /**
     * [CLI-15] 4: bring every open store that is [bringable] to the new password. With a server copy only once the
     * server agrees on the store's head, so that this does not race the device that made the change. Holds [mutex].
     * Returns whether a head was written.
     */
    private fun bringStores(): Boolean {
        val cfg = syncConfig()
        val copy = cfg?.optBoolean("registered") == true && cfg.optString("mode", "copy") != "direct"
        var wrote = false
        for (sid in openIds()) {
            val o = opened(sid)
            if (!bringable(o.store)) continue
            if (copy && db.get("meta", "base:$sid") != o.store.head()) continue
            val recs = bringChange(o.store, o.records)
            sync.keep(sid, recs, o.store.commit() ?: o.store.head(), kit = true) // the new head with every record, at once (SY5)
            o.records = recs
            wrote = true
        }
        return wrote
    }

    /**
     * [PW-10], [CLI-15] 4: in every store still at the old password, rotate the store key with this phone's new keys,
     * the new kit and the new `seed`. Each store is kept on its own, so a change that ends half-way goes on with the
     * rest. Holds [mutex].
     */
    private fun passwordHead() {
        val c = change ?: return
        val newKeys = keysOf(c.new) ?: throw IllegalStateException("not_enrolled")
        val oldKeys = keysOf(c.old) ?: throw IllegalStateException("not_enrolled")
        val pin = c.pins().old
        for (sid in openIds()) {
            val o = opened(sid)
            val seed = seedOf(o.store) ?: continue
            if (!Change.equal(seed, pin) || !lists(o.store, oldKeys)) continue // made meanwhile, or not for this change
            val all = JSONArray()
            for (id in JSONObject(o.store.body()).getJSONObject("items").keyList()) {
                all.put(JSONObject(o.records[id] ?: throw SyncError("incomplete")))
            }
            val out = JSONArray(o.store.changePassword(oldKeys, newKeys, c.kitBox ?: throw IllegalStateException("bad_field"), now(), canon(all)))
            val recs = mutableMapOf<String, String>()
            for (i in 0 until out.length()) recs[out.getJSONObject(i).getString("id")] = canon(out.getJSONObject(i))
            sync.saveRecords(sid, recs, o.store.commit() ?: o.store.head()) // the new head with every re-encrypted record, at once (SY5)
            o.records = recs
        }
        useKeys(newKeys)
    }

    /** [PW-11], [CLI-15] 4: move this phone's entry to its keys from the new password, in every store at that password. Holds [mutex]. */
    private fun rekeyHead() {
        val c = change ?: return
        val newKeys = keysOf(c.new) ?: throw IllegalStateException("not_enrolled")
        val pin = c.pins().new
        for (sid in openIds()) {
            val s = opened(sid).store
            val seed = seedOf(s) ?: continue
            if (!Change.equal(seed, pin) || lists(s, newKeys)) continue // not there yet, or made meanwhile
            s.rekey(keysIn(s), newKeys)
            sync.saveChange(sid, s.commit(), emptyMap())
        }
        useKeys(newKeys)
    }

    /**
     * [PW-12]: the store lists this phone's new keys. Once the head is agreed (with the server's copy; at once in direct
     * mode or without sync), cache the new half, give the server the new kit key at the next sign-in, and keep the old
     * half for the re-entry interval (in strict mode only until the server has the new auth key). Holds [mutex].
     */
    private fun finishChange(): Boolean {
        val c = change ?: return false
        requireOpen()
        if (unopened.isNotEmpty()) return false // [PW-12], [CLI-15] 1: complete only once every store lists the new keys
        val cfg = syncConfig()
        val registered = cfg?.optBoolean("registered") == true
        // [CLI-15] 4: once the server agrees on every store's head.
        if (registered && cfg?.optString("mode", "copy") != "direct" &&
            openIds().any { db.get("meta", "base:$it") != opened(it).store.head() }
        ) {
            return false
        }
        val meta = meta() ?: return false
        val strict = meta.optBoolean("strict")
        meta.put("id", c.newId)
        if (!strict) meta.put("cache", c.cache ?: return false)
        c.done = now()
        val drop = strict && !registered
        val ops = mutableListOf(
            Kv.Op("meta", "device", meta.toString()),
            Kv.Op("meta", "rootcard", JSONObject().put("at", now()).toString()), // the new password was just typed ([UNL-3])
            Kv.Op("meta", "change", if (drop) null else c.toJson()),
        )
        // Sent to the server at the next sign-in ([SRV-22], [KIT-5]).
        if (c.kitAuth != null) ops.add(Kv.Op("meta", "kitauth", JSONObject().put("key", c.kitAuth).toString()))
        db.batch(ops)
        val made = c.kitBox != null
        if (drop) {
            change?.wipe()
            change = null
        }
        main.post {
            status = if (made) {
                "The master password was changed. Unlock your other devices once: each asks for the new password."
            } else {
                "This phone now uses the new master password."
            }
        }
        api?.drop() // the next sign-in replaces the auth key at the server
        return true
    }

    /**
     * [PW-12], [SRV-22]: the server still knows this phone by `old`, its keys from the old half: register the current
     * keys in their place, signed by `old`, and sign in again with them. A new id is registered and the old one removed.
     */
    private fun replaceAuth(a: SyncServer, account: String, old: Device) {
        val d = requireOpen().second
        a.registerPassword("approver", account, old, d.id(), d.authPublic())
        if (!old.id().contentEquals(d.id())) {
            runCatching {
                val challenge = a.call("POST", "/challenge", JSONObject().put("account", account).toString()).getString("challenge")
                val sig = old.signRemove(account, old.id(), unb64(challenge), a.origin)
                a.call("POST", "/devices/${b64(old.id())}/remove", JSONObject().put("nonce", challenge).put("sig", b64(sig)).toString())
            }
        }
        a.drop()
        a.login(account, d)
        serverKey = d
        val c = change ?: return
        c.auth = true
        // Strict mode keeps no R once the server has the new key ([PW-9], [PW-12]).
        if (meta()?.optBoolean("strict") == true) dropChange(true) else keepChange(c)
    }

    /** [PW-11]: the new password `r` of a change made elsewhere: keep the record, then rekey. Holds [mutex]. */
    private fun startRekey(r: ByteArray, d: ByteArray) {
        val meta = meta() ?: throw IllegalStateException("not_set_up")
        val account = meta.getString("account")
        val current = device ?: throw IllegalStateException("Locked.")
        val old = currentR() ?: throw IllegalStateException("Locked.")
        val (newKeys, newId) = keysFor(r, d, account, unb64(meta.getString("id")))
        val rec = Change.Record.seal(d, account, unb64(meta.getString("id")), old, r, b64(current.id()), b64(newId), meta.optBoolean("strict"))
        change?.wipe()
        change = rec
        keepChange(rec)
        others = others + newKeys
        rekeyHead()
    }

    /**
     * [PW-11]: the user typed the new master password of a change made on another device. It is checked against the
     * store's `seed`; the screen lock opens D for the new keys. Then the phone rekeys itself and syncs.
     */
    suspend fun rekey(activity: Activity, password: String) {
        val meta = meta() ?: throw IllegalStateException("not_set_up")
        val typed = withContext(Dispatchers.IO) { mutex.withLock { S1.typedR(password, meta.getString("account"), requireOpen().first) } }
        try {
            val d = DeviceHalf.open(activity, meta.getString("d"), activity.getString(R.string.prompt_unlock))
            try {
                withContext(Dispatchers.IO) { mutex.withLock { startRekey(typed, d) } }
            } finally {
                d.wipe()
            }
        } finally {
            typed.wipe()
        }
        withContext(Dispatchers.Main) { rekeyAsked = false }
        publish()
        runSync() // [PW-12]: the change completes once the server holds the head
    }

    /** Keep the old keys for now; the phone asks again at the next unlock. */
    fun rekeyLater() {
        rekeyAsked = false
        status = "This phone keeps working with its old keys and asks again at the next unlock."
    }

    /** A master password change while its new kit is shown ([PW-8]). [wipe] it on cancel. */
    class PasswordChange internal constructor(
        kit: String,
        account: String,
        internal val r: ByteArray,
        internal val r2: ByteArray,
        internal val box: ByteArray,
        internal val auth: String,
    ) : KitCode(kit, account) {
        fun wipe() {
            r.wipe()
            r2.wipe()
            box.wipe()
        }
    }

    /**
     * [PW-8]: check the current master password and the new one, and make the new kit. Only on a phone that uses the
     * current password, with the newest head (synced first). Nothing changes until [changePassword].
     */
    suspend fun preparePasswordChange(current: String, next: String, again: String): PasswordChange {
        if (next != again) throw IllegalStateException("The new passwords are not the same.")
        runSync()
        return withContext(Dispatchers.IO) {
            mutex.withLock {
                val (s, d, _) = requireOpen()
                val account = account() ?: throw IllegalStateException("not_set_up")
                if (change?.let { it.done == 0L } == true) {
                    throw IllegalStateException("An earlier change is still being finished. Sync and try again.")
                }
                if (unopened.isNotEmpty()) {
                    throw IllegalStateException("A store did not open on this phone. The change waits until every store opens.")
                }
                // [CLI-15] 4: in every store.
                if (openIds().any { sid -> seedOf(opened(sid).store)?.let { !Change.equal(d.seedPin(), it) } != false }) {
                    throw IllegalStateException("This phone does not use the current master password yet. Enter the new one first.")
                }
                val r = S1.typedR(current, account, s) // [PW-4]: checked against `seed`
                try {
                    passwordCheck(next) // [PW-3]
                    val r2 = seedFromPassword(next, account)
                    if (same(r, r2)) {
                        r2.wipe()
                        throw IllegalStateException("The new password is the same as the current one.")
                    }
                    var kit = kitGenerate()
                    var auth: String? = null
                    var tries = 0
                    while (auth == null) {
                        try {
                            auth = b64(kitAuth(kit, r2, account)) // [KIT-5]: an unusable auth seed means another kit
                        } catch (e: CoreException) {
                            if (e.code() != "bad_key" || tries++ > 8) throw e
                            kit = kitGenerate()
                        }
                    }
                    PasswordChange(kit, account, r, r2, kitBox(kit, r2, account), auth)
                } catch (e: Exception) {
                    r.wipe()
                    throw e
                }
            }
        }
    }

    /**
     * [PW-9], [PW-10]: after the new kit is confirmed, keep the change record (the screen lock opens D to seal it), write
     * the password head and sync. Every later step repeats itself after an interruption ([settle]).
     */
    suspend fun changePassword(activity: Activity, p: PasswordChange) {
        try {
            val meta = meta() ?: throw IllegalStateException("not_set_up")
            val d = DeviceHalf.open(activity, meta.getString("d"), activity.getString(R.string.prompt_unlock))
            try {
                withContext(Dispatchers.IO) {
                    mutex.withLock {
                        val current = requireOpen().second
                        val account = meta.getString("account")
                        val id = unb64(meta.getString("id"))
                        val (newKeys, newId) = keysFor(p.r2, d, account, id)
                        val rec = Change.Record.seal(
                            d, account, id, p.r, p.r2, b64(current.id()), b64(newId), meta.optBoolean("strict"), p.box, p.auth,
                        )
                        change?.wipe()
                        change = rec
                        keepChange(rec) // from here on every step can be repeated
                        others = others + newKeys
                        passwordHead()
                    }
                }
            } finally {
                d.wipe()
            }
        } finally {
            p.wipe()
        }
        publish()
        runSync() // the change completes once the head is agreed ([PW-12])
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
        if (!a.signedIn) {
            val account = account() ?: throw IllegalStateException("not_set_up")
            // [PW-12]: during a master password change the server knows one of this phone's two auth keys. The current
            // keys first, then the others; a sign-in is refused only when every one is.
            val all = listOf(requireOpen().second) + others
            var signer: Device? = null
            for ((i, k) in all.withIndex()) {
                try {
                    a.login(account, k)
                    signer = k
                    break
                } catch (e: HttpError) {
                    if (e.code == "unauthorized" && i != all.lastIndex) continue
                    e.refused = e.code == "unauthorized"
                    throw e
                }
            }
            serverKey = signer
            if (signer != null && signer !== device && (change?.done ?: 0L) > 0L) replaceAuth(a, account, signer)
        }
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
        val d = serverKey ?: requireOpen().second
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
        val d = serverKey ?: requireOpen().second
        a.registerPassword("kit-key", account, d, d.id(), unb64(ka.getString("key")))
        db.put("meta", "kitauth", JSONObject().put("key", ka.getString("key")).put("sent", a.origin).toString())
    }

    /** [SRV-10]: the server is full, or holds no more for this identity; the stores it refused were not synced. */
    private fun quotaNote(n: Int) = (if (n == 1) "1 store was" else "$n stores were") +
        " not synced: the sync server is full, or keeps no more for this identity. Your changes stay on this phone until it has room."

    /** [SRV-28], [PER-2]: stores of more than a device sends or reads whole. */
    private fun tooLargeNote(n: Int) = (if (n == 1) "1 store is" else "$n stores are") +
        " too large to sync: delete some items. Your changes stay on this phone until then."

    private fun syncFailed(code: String) = when (code) {
        "fetch_failed" -> "Could not reach the server. Will try again later."
        "busy" -> "The server was busy. Will try again later."
        "not_allowed" -> friendly(SyncError(code))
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
        settle() // a master password change takes its next step ([PW-9])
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
                    val d = device ?: throw IllegalStateException("Locked.")
                    val account = account() ?: throw IllegalStateException("not_set_up")
                    val done = mutableListOf<String>()
                    var seenAt: SyncServer? = null
                    var failed: String? = null
                    // [CLI-15] 1: every open store, each on its own; a core error in one leaves the others, and so does
                    // a store the server refuses over its quota, or that is too large.
                    val refused = eachStore(openIds()) { sid ->
                        val o = open[sid] ?: return@eachStore
                        fun once(fresh: Boolean): Pair<SyncServer, Sync.Result> {
                            val a = session(cfg, fresh)
                            return a to sync.syncStore(a, keys(), account, sid, o.store, o.records) { adopt(gen, sid, it) }
                        }
                        try {
                            catchUp(sid)
                            val (a, res) = try {
                                once(false)
                            } catch (e: HttpError) {
                                // The session may have ended at the server (restart, expiry): sign in again once.
                                if (e.code != "unauthorized" || e.refused) throw e
                                once(true)
                            }
                            o.records = res.records
                            sync.finishRevocations(a, sid, serverKey ?: d, account, a.origin, listedIn(sid))
                            seenAt = a
                            sync.finishKit(sid)
                            done += res.outcome
                        } catch (e: CoreException) {
                            if (e.code() == "not_enrolled") throw e
                            // A core error in the middle of a sync can leave the store unusable: go back to what this
                            // phone saved. Locking instead would lock again after every unlock while the error lasts.
                            failed = reopenSaved(e.code(), listOf(sid)) ?: return@withLock null
                        }
                    }
                    if (refused.isNotEmpty()) {
                        val large = refused.values.count { it == "too_large" }
                        val notes = listOfNotNull(
                            (refused.size - large).takeIf { it > 0 }?.let(::quotaNote),
                            large.takeIf { it > 0 }?.let(::tooLargeNote),
                        )
                        failed = failed ?: notes.joinToString(" ")
                    }
                    // A store refused did not upload its rotation, but a device removed from it is removed
                    // at the server now; its mark stays until the rotation is uploaded ([CLI-15] 1, [SRV-4]).
                    for (sid in refused.keys) {
                        runCatching {
                            val a = session(cfg, false)
                            sync.finishRevocations(a, sid, serverKey ?: d, account, a.origin, listedIn(sid), keepMarks = true)
                        }
                    }
                    // [CLI-15] 5: a store the server holds and this phone does not is offered, never kept unasked.
                    try {
                        val listed = serverApi(cfg).call("GET", "/stores").getJSONArray("stores")
                        for (i in 0 until listed.length()) {
                            val sid = listed.getJSONObject(i).getString("store")
                            if (wanted(sid)) offer(gen, serverApi(cfg).call("GET", "/stores/$sid"), d, account)
                        }
                    } catch (_: Exception) {
                        // Best effort: a store that cannot be offered now is tried again at the next sync.
                    }
                    seenAt?.let { refreshSeen(it, gen) }
                    failed ?: run {
                        val what = done.distinct().filter { it != "current" }.map {
                            when (it) {
                                "uploaded" -> "Uploaded this phone's copy"
                                "pushed" -> "Sent your changes"
                                "pulled" -> "Got changes from your other devices"
                                "merged" -> "Merged changes from your other devices"
                                else -> "Up to date"
                            }
                        }.ifEmpty { listOf("Up to date") }.joinToString("; ")
                        "$what at ${java.text.DateFormat.getTimeInstance(java.text.DateFormat.SHORT).format(java.util.Date())}."
                    }
                } catch (e: HttpError) {
                    if (e.code == "unauthorized") {
                        signInRefused(cfg)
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

    // -- Several stores ([CLI-15]) -------------------------------------------------------------------------------------

    /** Whether a store found by sync is one to check and offer: not held, offered or declined since unlock. */
    private fun wanted(sid: String) = !open.containsKey(sid) && !offered.containsKey(sid) && sid !in dismissed &&
        db.get("heads", sid) == null

    /**
     * [CLI-15] 5, [HED-12]: a copy of a store this phone has not held, from the server or a peer. It is verified as a
     * first contact ([HED-2]) and checked record by record ([HED-11]); nothing is kept until the user accepts it. A
     * store this phone is not enrolled in, or an incomplete copy, is not offered.
     */
    private fun offer(gen: Long, remote: JSONObject, d: Device, account: String) {
        val c = checkCopy(remote, Keys(d, others), account) ?: return
        if (epoch.get() != gen || !wanted(c.store)) return
        // [CLI-15] 5: a password identity's store at another master password is offered only when this phone can bring
        // it to the current one ([bringable]); otherwise it waits until the devices agree on the password.
        val sel = store ?: return
        val current = seedOf(sel)
        if (current != null) {
            val s = Keys(d, others).open(c.head).first
            try {
                val seed = seedOf(s)
                if (!(seed != null && Change.equal(seed, current)) && !bringable(s)) return
            } finally {
                s.erase()
                s.destroy()
            }
        }
        offered[c.store] = c
    }

    /** Keep an offered store and open it ([CLI-15] 5). Returns its name. */
    suspend fun acceptOffer(sid: String): String {
        val name = withContext(Dispatchers.IO) {
            mutex.withLock {
                val gen = epoch.get()
                val d = device ?: throw IllegalStateException("Locked.")
                val c = offered.remove(sid) ?: throw IllegalStateException("The store is no longer offered.")
                if (open.size >= MAX_STORES) throw IllegalStateException("An identity holds at most $MAX_STORES stores.")
                val s = Keys(d, others).open(c.head).first // either half during a change ([PW-9]), as checkCopy
                var recs = c.records.toMutableMap()
                try {
                    // [CLI-15] 5: in line with the open stores before it is kept. A store at the old password of a
                    // change this phone holds is brought to the new one first ([PW-10]); then the devices and the kit
                    // follow the open stores. What changes here is uploaded at the next sync.
                    val sel = requireOpen().first
                    var kit = false
                    val current = seedOf(sel)
                    val seed = seedOf(s)
                    if (current != null && !(seed != null && Change.equal(seed, current))) {
                        if (!bringable(s)) throw IllegalStateException("It is at another master password. It is offered again once the devices agree.")
                        recs = bringChange(s, recs)
                        s.commit()
                        kit = true
                    }
                    val aligned = try {
                        sync.align(s, recs, sel, sharedDevices(), rekeyed = kit)
                    } catch (e: SyncError) {
                        if (e.message != "newer_kit") throw e
                        throw IllegalStateException("It has another emergency kit than your open stores. It is offered again after the next sync.")
                    }
                    recs = aligned.records
                    kit = kit || aligned.kit
                    val head = s.commit() ?: s.head()
                    // The server's head is the base of the next sync, with the epoch records that chain to it ([ROT-5]).
                    sync.keep(sid, recs, head, base = c.head, dirty = "{}", epochs = chainEpochs(c.head, c.epochs), kit = kit)
                } catch (e: Exception) {
                    s.erase()
                    s.destroy()
                    throw e
                }
                keepOpen(gen, sid, Open(s, recs))
                c.name
            }
        }
        publish()
        scheduleSync()
        return name
    }

    /** Not now: the store is not kept, and offered again after the next unlock. */
    suspend fun dismissOffer(sid: String) {
        offered.remove(sid)
        dismissed.add(sid)
        publish()
    }

    /** Rename the selected store ([CLI-15] 2). → `bad_field` outside 1–64 characters */
    suspend fun rename(name: String) {
        val n = name.trim()
        if (n.isEmpty() || n.length > Items.FOLDER_NAME_MAX) throw Items.Invalid("A store name has 1–${Items.FOLDER_NAME_MAX} characters.")
        withContext(Dispatchers.IO) {
            mutex.withLock {
                requireOpen().first.rename(n)
                commitHead()
            }
        }
        publish()
        scheduleSync()
    }

    /**
     * Add a store ([CLI-15] 3): a new id and key, this phone's own device entry, every other device that every open
     * store lists carried over unchanged, and the kit. Its first head is the base of its first sync ([CLI-8]). It is
     * shown once made.
     */
    suspend fun addStore(name: String) {
        val n = name.trim()
        if (n.isEmpty() || n.length > Items.FOLDER_NAME_MAX) throw Items.Invalid("A store name has 1–${Items.FOLDER_NAME_MAX} characters.")
        // [CLI-15] 3: a new store starts from the identity's current devices and kit. It waits for a password change and
        // for a store that did not open; a sync comes first, then the device changes this phone still owes its stores.
        if (change?.let { it.done == 0L } == true) throw IllegalStateException("A master password change is still being finished. Sync and try again.")
        if (unopened.isNotEmpty()) throw IllegalStateException("A store did not open on this phone. Unlock again once it opens.")
        runSync()
        withContext(Dispatchers.IO) {
            mutex.withLock {
                val gen = epoch.get()
                requireOpen()
                for (sid in openIds()) catchUp(sid)
                if (sync.pendingMarks(openIds())) {
                    throw IllegalStateException("A device change has not reached every store yet. Try again after Sync now.")
                }
                val cfg = syncConfig()
                if (cfg?.optBoolean("registered") == true && cfg.optString("mode", "copy") != "direct" &&
                    openIds().any { db.get("meta", "base:$it") != opened(it).store.head() }
                ) {
                    throw IllegalStateException("The server does not hold every store as this phone does yet. Try again after Sync now.")
                }
                val (s, d, _) = requireOpen()
                if (open.size >= MAX_STORES) throw IllegalStateException("An identity holds at most $MAX_STORES stores.")
                val account = account() ?: throw IllegalStateException("not_set_up")
                val body = JSONObject(s.body())
                val me = b64(d.id())
                val self = body.getJSONObject("devices").getJSONObject(me)
                val made = Store.create(account, n, d, self.optString("label"), self.optBoolean("weak"), ByteArray(0), now())
                try {
                    // [CLI-15] 3: every device that every open store lists, and the kit, carried over unchanged. A
                    // device that only some stores list (one found in a store accepted by mistake, AR-P7) is not passed on.
                    for (id in sharedDevices()) if (id != me) made.carryDevice(s, id)
                    made.carryKit(s)
                    val head = made.commit() ?: made.head()
                    val sid = JSONObject(head).getString("store")
                    db.batch(
                        listOf(
                            Kv.Op("heads", sid, head),
                            Kv.Op("meta", "base:$sid", head),
                            Kv.Op("meta", "dirty:$sid", "{}"),
                            Kv.Op("meta", "selected", sid),
                        ),
                    )
                    keepOpen(gen, sid, Open(made, mutableMapOf()), show = true)
                } catch (e: Exception) {
                    runCatching { made.erase(); made.destroy() }
                    throw e
                }
            }
        }
        publish()
        scheduleSync()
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

    /** [CLI-13]: a phone whose sign-in is refused never registers again by itself; it says why sync is off. */
    private fun signInRefused(cfg: JSONObject): String {
        api = null
        db.put("meta", "sync", JSONObject().put("url", cfg.getString("url")).put("registered", false).put("why", REFUSED).toString())
        forgetKitAuthSent()
        return REFUSED
    }

    /** The server client that signs in again once if the session ended, not when the sign-in itself was refused. */
    private fun serverApi(cfg: JSONObject) = object : StoreApi {
        override fun call(method: String, path: String, body: String?): JSONObject = try {
            session(cfg, false).call(method, path, body)
        } catch (e: HttpError) {
            if (e.code != "unauthorized" || e.refused) throw e
            session(cfg, true).call(method, path, body)
        }
    }

    /** [PER-3]: the peers this device trusts are the other devices of its stores, with their auth keys. */
    private fun trusted(): Map<String, String> = try {
        val me = device?.id()?.let(::b64)
        val out = mutableMapOf<String, String>()
        if (me != null) {
            for (o in open.values.toList()) {
                val devs = JSONObject(o.store.body()).getJSONObject("devices")
                for (id in devs.keyList()) if (id != me) out.getOrPut(id) { devs.getJSONObject(id).getString("auth") }
            }
        }
        out
    } catch (_: Exception) {
        emptyMap()
    }

    /** Answer a peer's request ([PER-2], [PER-3]); runs on a link's thread. */
    private fun serve(peer: String, req: JSONObject): JSONObject {
        if (!mutex.tryLock()) throw SyncError("busy")
        var changed = false
        val reply = try {
            val gen = epoch.get()
            val d = device ?: throw SyncError("locked")
            if (open.isEmpty()) throw SyncError("locked")
            val lists = { o: Open -> JSONObject(o.store.body()).getJSONObject("devices").has(peer) }
            val t = req.optString("t")
            if (t == "stores") {
                // [CLI-15] 1: every store the peer is a device of.
                val list = JSONArray()
                for (sid in openIds()) {
                    val o = open[sid] ?: continue
                    if (!lists(o)) continue
                    val head = JSONObject(o.store.head())
                    list.put(JSONObject().put("store", sid).put("epoch", head.get("epoch")).put("rev", head.get("rev")))
                }
                if (list.length() == 0) throw SyncError("not_enrolled")
                JSONObject().put("stores", list)
            } else {
                val sid = req.optString("store")
                val o = open[sid] ?: throw SyncError("not_found")
                if (!lists(o)) throw SyncError("not_enrolled")
                val account = account() ?: throw SyncError("locked")
                try {
                    when (t) {
                        "get" -> sync.storeReply(o.store, sid, o.records)
                        "put" -> {
                            val (recs, r) = sync.acceptPut(keys(), account, sid, o.store, o.records, req)
                            changed = recs !== o.records
                            o.records = recs
                            r
                        }
                        "pull" -> {
                            val l = links[peer]?.takeUnless { it.closed } ?: throw SyncError("closed")
                            val res = sync.syncStore(l, keys(), account, sid, o.store, o.records) { adopt(gen, sid, it) }
                            o.records = res.records
                            changed = true
                            JSONObject().put("outcome", res.outcome)
                        }
                        else -> throw SyncError("bad_field")
                    }
                } catch (e: CoreException) {
                    // A core error after the store was handed over leaves it unusable: go back to what this phone saved.
                    val msg = reopenSaved(e.code(), listOf(sid))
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
                settle() // perhaps a master password change made there ([PW-11])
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
        // [PER-1]: during a change the signals go out under the keys of both halves ([PW-13]).
        lateinit var n: Peers
        val onRefused: () -> Unit = {
            scope.launch {
                if (net !== n) return@launch
                stopDirect()
                val why = withContext(Dispatchers.IO) { mutex.withLock { signInRefused(cfg) } }
                publish()
                setSyncState(why)
            }
        }
        n = Peers(r, { listOfNotNull(device ?: d) + if (change != null) others else emptyList() }, account, serverApi(cfg), ::trusted, ::serve, onRefused) { peer, l ->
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
        // [CLI-15] 4: a device change that ended half-way is finished before the peers get the stores.
        withContext(Dispatchers.IO) { mutex.withLock { for (sid in openIds()) catchUp(sid) } }
        val peers = trusted().keys
        if (peers.isEmpty()) {
            setSyncState("Directly: no other device yet.")
            return
        }
        setSyncState("Looking for your other devices…")
        val done = mutableListOf<String>()
        val away = mutableListOf<String>()
        val large = mutableSetOf<String>()
        for (peer in peers) {
            var l: Link? = null
            try {
                l = withContext(Dispatchers.IO) { n.connect(peer) }
                links[peer] = l
                done += syncWithPeer(l, large)
            } catch (e: SyncError) {
                away += e.code()
            } catch (e: HttpError) {
                away += e.code
            } finally {
                l?.close()
                if (l != null) links.remove(peer, l)
            }
        }
        if (storeId == null) return
        val sids = openIds()
        withContext(Dispatchers.IO) {
            for (sid in sids) {
                // The marks are read and written while no edit or sync of the store runs.
                mutex.withLock {
                    try {
                        val d = device ?: throw IllegalStateException("locked")
                        val account = account() ?: throw IllegalStateException("not_set_up")
                        val origin = Http.origin(cfg.getString("url")) ?: throw SyncError("bad_url")
                        sync.finishRevocations(serverApi(cfg), sid, serverKey ?: d, account, origin, listedIn(sid))
                    } catch (_: Exception) {
                        // Tried again at the next sync.
                    }
                    if (done.isNotEmpty() && away.isEmpty() && sid !in large) sync.finishKit(sid)
                }
            }
            refreshSeen(serverApi(cfg), epoch.get())
        }
        if (net !== n) return // the server refused this phone meanwhile: that is what the sync state says
        // [PER-4]: changes that no device took yet are offered again while unlocked.
        val dirty = sids.any { (db.get("meta", "dirty:$it")?.let(::JSONObject)?.length() ?: 0) > 0 }
        if (away.isNotEmpty() && dirty) scheduleSync(30_000)
        publish()
        setSyncState(
            if (done.isNotEmpty()) {
                "Synced directly with ${done.size} device${if (done.size == 1) "" else "s"} at ${timeNow()}." +
                    if (large.isEmpty()) "" else " " + tooLargeNote(large.size)
            } else {
                "Directly: no other device reachable at ${timeNow()}. Devices sync when both are unlocked."
            },
        )
    }

    /**
     * Sync with one peer over an open link: each store both hold, as with a server, and on a fork let the peer merge
     * onto ours ([PER-2]). A store too large to send does not stop the others ([CLI-15] 1) and is added to `large`. A
     * store the peer holds and this phone does not is offered ([CLI-15] 5).
     */
    private suspend fun syncWithPeer(l: Link, large: MutableSet<String>): String = withContext(Dispatchers.IO) {
        val stores = l.ask(JSONObject().put("t", "stores")).optJSONArray("stores") ?: JSONArray()
        val theirs = (0 until stores.length()).map { stores.getJSONObject(it).optString("store") }
        val outcomes = mutableListOf<String>()
        for (sid in openIds().filter { it in theirs }) {
            val outcome = mutex.withLock {
                val gen = epoch.get()
                val o = open[sid] ?: throw SyncError("locked")
                val d = device ?: throw SyncError("locked")
                val account = account() ?: throw SyncError("locked")
                try {
                    val res = sync.syncStore(l, keys(), account, sid, o.store, o.records) { adopt(gen, sid, it) }
                    o.records = res.records
                    res.outcome
                } catch (e: Exception) {
                    val code = if (e is HttpError) e.code else e.code()
                    if (code == "too_large" && !l.closed) large += sid else if (code != "stale" && code != "fork") throw e
                    null
                }
            }
            if (outcome != null) {
                outcomes += outcome
            } else if (sid !in large) {
                try {
                    l.ask(JSONObject().put("t", "pull").put("store", sid))
                    outcomes += "merged there"
                } catch (e: HttpError) {
                    if (e.code != "too_large" || l.closed) throw e
                    large += sid
                }
            }
        }
        for (sid in theirs) {
            if (!wanted(sid)) continue
            runCatching {
                val remote = l.ask(JSONObject().put("t", "get").put("store", sid))
                val gen = epoch.get()
                val d = device ?: return@runCatching
                offer(gen, remote, d, account() ?: return@runCatching)
            }
        }
        outcomes.distinct().joinToString(", ").ifEmpty { "not shared" }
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
        // [PW-12]: during a master password change the server may know this phone by its other key; once the change is
        // complete, the current key takes its place.
        for (k in listOf(d) + others) {
            try {
                reg.login(account, k)
                serverKey = k
                if (k !== d && (change?.done ?: 0L) > 0L) replaceAuth(reg, account, k)
                return false
            } catch (e: HttpError) {
                if (e.code != "unauthorized" && e.code != "not_found") throw e
            }
        }
        serverKey = d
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
        if (unopened.isNotEmpty()) throw SyncError("unopened") // [CLI-15] 1: it would not reach the new server
        if (last && !isPassword() && password.isEmpty()) {
            throw IllegalStateException("Enter your rootcard password: deleting everything on the old server needs it.")
        }
        val mode = cfg.optString("mode", "copy").ifEmpty { "copy" }
        // 1. Up to date with the current server. With no copy there, the other devices bring the rest.
        if (mode == "direct") runCatching { syncOnce() } else syncOnce()
        var oldKey: Device? = null
        val old = withContext(Dispatchers.IO) {
            mutex.withLock {
                val gen = epoch.get()
                val d = requireOpen().second
                val account = account() ?: throw IllegalStateException("not_set_up")
                // [CLI-15] 1: every store. The old server's copy is deleted only if it holds no store this phone lacks.
                if (mode != "direct") {
                    for (sid in openIds()) {
                        val held = opened(sid).store.head()
                        if (canon(serverApi(cfg).call("GET", "/stores/$sid").getJSONObject("head")) != held) throw SyncError("stale")
                    }
                    if (last) {
                        val listed = serverApi(cfg).call("GET", "/stores").getJSONArray("stores")
                        val missing = (0 until listed.length()).map { listed.getJSONObject(it).getString("store") }.filter { !open.containsKey(it) }
                        if (missing.isNotEmpty()) {
                            throw IllegalStateException("The old server holds a store this phone does not have yet. Add it first, or move without deleting.")
                        }
                    }
                }
                // 2. Join the new server; 3. a new identity there gets this phone's mode first (review E5 otherwise).
                oldKey = serverKey ?: d // the key the old server knows ([PW-12])
                val joined = join(reg, password)
                if (!reg.signedIn) reg.login(account, serverKey ?: d)
                val newMode = if (joined) {
                    reg.call("PUT", "/settings", JSONObject().put("mode", mode).toString())
                    mode
                } else {
                    reg.call("GET", "/settings").getString("mode").let { if (it == "copy" && mode == "direct") "direct" else it }
                }
                // 4. With a copy, the new server must hold the head this phone holds.
                if (newMode == "copy") {
                    for (sid in openIds()) {
                        val o = opened(sid)
                        o.records = sync.syncStore(reg, keys(), account, sid, o.store, o.records) { adopt(gen, sid, it) }.records
                        if (canon(reg.call("GET", "/stores/$sid").getJSONObject("head")) != opened(sid).store.head()) throw SyncError("stale")
                    }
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
                    val d = oldKey ?: requireOpen().second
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
                        a.forgetPassword(account, serverKey ?: d)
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
                requireOpen()
                val a = serverApi(cfg)
                if (mode == "direct") {
                    val stores = a.call("GET", "/stores").getJSONArray("stores")
                    val ids = (0 until stores.length()).map { stores.getJSONObject(it).getString("store") }
                    // [CLI-15] 4: every store this phone holds; one it does not hold may hold what no device has.
                    if (ids.any { !open.containsKey(it) }) throw SyncError("not_empty")
                    for (id in ids) {
                        val s = opened(id).store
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
                    val (s, d, sel) = requireOpen()
                    val before = JSONObject(s.body()).getJSONObject("devices").keyList().toSet()
                    // [ENR-4]: the new device is approved in the selected store.
                    val label = try {
                        s.addDevice(p.t, p.request, d.id(), now())
                    } catch (e: CoreException) {
                        // [PW-5]: the request carries pin(R) of the master password typed on the new device.
                        if (e.code() == "seed_changed" && isPassword()) {
                            throw IllegalStateException("The master password typed on the new device is not this Rootpass's. Start again on the new device.")
                        }
                        throw e
                    }
                    val devices = JSONObject(s.body()).getJSONObject("devices")
                    val id = devices.keyList().first { it !in before }
                    // [CLI-15] 4: and carried into every other store. The others are marked with the head, so an
                    // approval that ends half-way is carried into the rest at the next unlock or sync ([catchUp]).
                    val rest = openIds().filter { it != sel }
                    db.batch(listOfNotNull(s.commit()?.let { Kv.Op("heads", sel, it) }) + sync.carryOps(rest + unopened, id, sel))
                    for (sid in rest) catchUp(sid)
                    val account = account()
                    if (account != null && S1.isPassword(account)) {
                        // [SRV-22]: a password identity's new device has no proof of its own; this device registers it, signed.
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

/** An item of an open store, by store id and item id ([CLI-15] 1): the key of [Vault.allItems]. */
fun ref(store: String, id: String) = "$store/$id"

/** The store id and item id of a [ref]. */
fun unref(r: String): Pair<String, String> = r.substringBefore('/') to r.substringAfter('/')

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
