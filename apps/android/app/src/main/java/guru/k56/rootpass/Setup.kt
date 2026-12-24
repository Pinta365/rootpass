package guru.k56.rootpass

import android.app.Activity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import guru.k56.rootpass.core.CoreException
import guru.k56.rootpass.core.Device
import guru.k56.rootpass.core.Store
import guru.k56.rootpass.core.chainEpochs
import guru.k56.rootpass.core.accountGenerate
import guru.k56.rootpass.core.accountParse
import guru.k56.rootpass.core.kitAuth
import guru.k56.rootpass.core.passwordCheck
import guru.k56.rootpass.core.seedFromPassword
import guru.k56.rootpass.core.enrollmentCode
import guru.k56.rootpass.core.enrollmentCodeText
import guru.k56.rootpass.core.enrollmentMailbox
import guru.k56.rootpass.core.exportParse
import guru.k56.rootpass.core.kitBox
import guru.k56.rootpass.core.kitGenerate
import guru.k56.rootpass.core.seedCacheSeal
import guru.k56.rootpass.core.seedFromValue
import guru.k56.rootpass.core.seedGenerate
import guru.k56.rootpass.core.seedPin
import guru.k56.rootpass.core.seedToValue
import guru.k56.rootpass.core.verifyHead
import guru.k56.rootpass.peer.Link
import guru.k56.rootpass.peer.Peers
import guru.k56.rootpass.peer.Rtc
import java.security.SecureRandom

enum class SetupMode { NEW, JOIN, RECOVER }

/** What the user typed on the setup screen. */
data class SetupForm(
    val base: String,
    val handle: String,
    val password: String,
    val label: String,
    val mode: SetupMode,
    val strict: Boolean,
    /** The sync server; for a new rootpass, empty when it stays only on this device ([CLI-13]). */
    val server: String,
    val kit: String,
    val file: ByteArray?,
    /** [S1-1]: the first half comes from a master password (then `password` is it) instead of rootcard. */
    val master: Boolean = false,
    /** The master password typed again, for a new identity ([PW-3]). */
    val confirm: String = "",
    /** The password identity's account id, to join or recover ([PW-1]). */
    val accountId: String = "",
)

/**
 * A kit code shown once, with the two groups the user retypes to show it was written down ([KIT-2]): one of groups 1–7
 * and one of 8–13. A password identity's kit (`account` set) is shown with its account id and is not retyped: the
 * master password was typed twice instead ([PW-3]).
 */
open class KitCode(val kit: String, val account: String? = null) {
    /** Whether two groups are retyped. */
    val check get() = account == null

    /** What is shown and written down. */
    val text get() = if (account == null) kit else S1.kitSheet(kit, account)

    val first: Int
    val second: Int

    init {
        val rnd = SecureRandom()
        first = 2 + rnd.nextInt(7)
        second = 9 + rnd.nextInt(6)
    }

    /** Numbered as the kit is written: `RP1` is group 1, so the two asked are never the prefix. */
    private val groups = kit.split("-")

    fun matches(a: String, b: String) = !check ||
        a.trim().uppercase() == groups.getOrNull(first - 1) && b.trim().uppercase() == groups.getOrNull(second - 1)
}

/** The kit to show and confirm before the first store exists ([KIT-2]). */
class KitStep(
    kit: String,
    internal val device: Device,
    internal val kitBox: ByteArray,
    internal val owner: String,
    internal val label: String,
    password: Boolean = false,
    /** Whether this device already registered at a sync server ([CLI-13]). */
    val sync: Boolean = false,
) : KitCode(kit, if (password) owner else null)

/**
 * Setting up this device, like the extension's setup.js: sign in to rootcard, read or write `R` ([RC-2], [RC-3]), make
 * the device half under the Keystore ([DEV-4]) and the device keys ([DEV-5]), then start a new rootpass, join one
 * through the mailbox ([ENR-1]–[ENR-3]) or recover with the kit ([UNL-4]).
 */
class Setup(private val db: Kv) {
    /**
     * Run the setup up to the point where the user is needed again. Returns a [KitStep] for a new rootpass, or a
     * message when done. `showCode` shows the enrollment code while a join waits for approval.
     */
    suspend fun run(activity: Activity, f: SetupForm, progress: (String) -> Unit, showCode: (String?) -> Unit): Any {
        startOver()
        if (f.master) return runPassword(activity, f, progress, showCode)
        var session: RootcardSession? = null
        var r: ByteArray? = null
        try {
            progress("Signing in to rootcard (this takes a few seconds)…")
            val rcs = withContext(Dispatchers.IO) { RootcardSession.signIn(f.base.trim().trimEnd('/'), f.handle.trim(), f.password) }
            session = rcs
            val value = rcs.seedValue()
            if (value == null && f.mode != SetupMode.NEW) {
                // Joining or recovering needs the R the stores were made with; never write a new one here ([RC-3]).
                throw IllegalStateException("This rootcard identity has no Rootpass data yet. Choose Start a new Rootpass.")
            }
            val seed = if (value == null) {
                val fresh = seedGenerate()
                withContext(Dispatchers.IO) { rcs.writeSeed(seedToValue(fresh)) } // [RC-3]
                fresh
            } else {
                seedFromValue(value) // [RC-1]
            }
            r = seed
            progress("Confirm with your fingerprint, face or screen lock…")
            val device = setUpDevice(activity, rcs.account, seed, f.label.trim(), f.strict)
            db.put("meta", "identity", JSONObject().put("account", rcs.account).put("handle", f.handle.trim()).put("home", rcs.home).toString())
            // [RC-6]: the sign-in confirms this phone in the identity's current instance.
            db.put("meta", "rootcard", JSONObject().put("events", canon(rcs.log())).put("instance", rcs.instance).put("at", now()).toString())
            val account = rcs.account

            when (f.mode) {
                SetupMode.RECOVER -> {
                    val kit = f.kit.trim()
                    kitBox(kit, seed, account) // [KIT-1]: a mistyped kit fails here, before any write
                    var api: SyncServer? = null
                    val copies: List<JSONObject>
                    if (f.file != null) {
                        // [EXP-1]: an export file is opened like a server copy.
                        val parsed = JSONObject(exportParse(f.file, account))
                        val s = parsed.getJSONArray("stores")
                        copies = (0 until s.length()).map {
                            val x = s.getJSONObject(it)
                            JSONObject().put("head", x.get("head")).put("epochs", x.get("epochs")).put("records", x.get("items"))
                        }
                    } else {
                        if (f.server.isBlank()) throw IllegalStateException("Choose the sync server or an export file.")
                        val a = SyncServer(f.server.trim())
                        api = a
                        copies = withContext(Dispatchers.IO) {
                            a.register(rcs, device) // [SRV-3]
                            db.put("meta", "sync", JSONObject().put("url", a.origin).put("registered", true).toString())
                            val stores = a.call("GET", "/stores").getJSONArray("stores")
                            if (stores.length() == 0 && a.call("GET", "/settings").optString("mode") == "direct") {
                                // [PER-4]: in direct mode the server keeps no copy.
                                throw IllegalStateException("The server keeps no copy of your stores (direct sync). Recover from an export file.")
                            }
                            (0 until stores.length()).map { a.call("GET", "/stores/${stores.getJSONObject(it).getString("store")}") }
                        }
                    }
                    withContext(Dispatchers.IO) { rcs.close() } // [RC-7]
                    session = null
                    progress("Recovering your stores…")
                    val done = withContext(Dispatchers.IO) { Recovery(db).run(api, copies, device, account, f.label.trim(), kit, seed) }
                    withContext(Dispatchers.IO) { api?.logout() }
                    device.erase()
                    return done.text("this kit")
                }
                SetupMode.JOIN -> {
                    val a = SyncServer(f.server.trim())
                    withContext(Dispatchers.IO) {
                        a.register(rcs, device) // [SRV-3]
                        db.put("meta", "sync", JSONObject().put("url", a.origin).put("registered", true).toString())
                        rcs.close() // [RC-7]: the account key is not needed while waiting
                    }
                    session = null
                    seed.wipe()
                    val n = join(activity, a, device, account, f.label.trim(), progress, showCode)
                    withContext(Dispatchers.IO) { a.logout() }
                    device.erase()
                    return "Rootpass is set up with $n store${if (n == 1) "" else "s"}."
                }
                SetupMode.NEW -> {
                    val sync = startSync(f, device, account, progress) { it.register(rcs, device) } // [SRV-3]
                    // [KIT-2]: show the kit once and have two groups retyped before the store exists.
                    val kit = kitGenerate()
                    val box = kitBox(kit, seed, account)
                    return KitStep(kit, device, box, account, f.label.trim(), sync = sync)
                }
            }
        } finally {
            r?.wipe()
            val s = session
            if (s != null) withContext(Dispatchers.IO) { s.close() }
        }
    }

    /**
     * Set up with a master password instead of rootcard (SPEC §3.1). A new identity confirms the password first
     * ([PW-3]); joining and recovering need the identity's account id ([PW-1]). Nothing that depends on the password
     * alone is stored or sent ([PW-4]).
     */
    private suspend fun runPassword(activity: Activity, f: SetupForm, progress: (String) -> Unit, showCode: (String?) -> Unit): Any {
        var r: ByteArray? = null
        try {
            if (f.mode == SetupMode.NEW && f.password != f.confirm) throw IllegalStateException("The two master passwords are not the same.")
            passwordCheck(f.password) // [PW-3]
            val account = if (f.mode == SetupMode.NEW) accountGenerate() else accountParse(f.accountId)
            progress("Deriving your key from the master password…")
            val seed = withContext(Dispatchers.Default) { seedFromPassword(f.password, account) } // [PW-2]
            r = seed
            progress("Confirm with your fingerprint, face or screen lock…")
            val device = setUpDevice(activity, account, seed, f.label.trim(), f.strict)
            db.put("meta", "identity", JSONObject().put("account", account).toString())
            db.put("meta", "rootcard", JSONObject().put("at", now()).toString()) // when the master password was last typed ([UNL-3])
            val label = f.label.trim()

            when (f.mode) {
                SetupMode.RECOVER -> {
                    val kit = f.kit.trim()
                    kitBox(kit, seed, account) // [KIT-1]: a mistyped kit fails here, before any write
                    var api: SyncServer? = null
                    val copies: List<JSONObject>
                    if (f.file != null) {
                        val parsed = JSONObject(exportParse(f.file, account))
                        val s = parsed.getJSONArray("stores")
                        copies = (0 until s.length()).map {
                            val x = s.getJSONObject(it)
                            JSONObject().put("head", x.get("head")).put("epochs", x.get("epochs")).put("records", x.get("items"))
                        }
                    } else {
                        if (f.server.isBlank()) throw IllegalStateException("Choose the sync server or an export file.")
                        val a = SyncServer(f.server.trim())
                        api = a
                        copies = withContext(Dispatchers.IO) {
                            try {
                                a.registerWithKit(account, device, kit, seed) // [SRV-21]
                            } catch (e: HttpError) {
                                if (e.code == "unauthorized") {
                                    throw IllegalStateException("The server does not know this account id with this kit and master password.")
                                }
                                throw e
                            }
                            db.put("meta", "sync", JSONObject().put("url", a.origin).put("registered", true).toString())
                            db.put("meta", "kitauth", JSONObject().put("key", b64(kitAuth(kit, seed, account))).put("sent", a.origin).toString())
                            val stores = a.call("GET", "/stores").getJSONArray("stores")
                            if (stores.length() == 0 && a.call("GET", "/settings").optString("mode") == "direct") {
                                throw IllegalStateException("The server keeps no copy of your stores (direct sync). Recover from an export file.")
                            }
                            (0 until stores.length()).map { a.call("GET", "/stores/${stores.getJSONObject(it).getString("store")}") }
                        }
                    }
                    progress("Recovering your stores…")
                    val done = withContext(Dispatchers.IO) { Recovery(db).run(api, copies, device, account, label, kit, seed) }
                    withContext(Dispatchers.IO) { api?.logout() }
                    device.erase()
                    return done.text("this kit and master password")
                }
                SetupMode.JOIN -> {
                    val a = SyncServer(f.server.trim())
                    db.put("meta", "sync", JSONObject().put("url", a.origin).put("registered", true).toString())
                    seed.wipe()
                    val n = join(activity, a, device, account, label, progress, showCode, true)
                    withContext(Dispatchers.IO) { a.logout() }
                    device.erase()
                    return "Rootpass is set up with $n store${if (n == 1) "" else "s"}."
                }
                SetupMode.NEW -> {
                    // [KIT-2], [KIT-5]: the kit with the account id; an unusable kit auth seed means another kit.
                    var kit = kitGenerate()
                    var auth: String? = null
                    var tries = 0
                    while (auth == null) {
                        try {
                            auth = b64(kitAuth(kit, seed, account))
                        } catch (e: CoreException) {
                            if (e.code() != "bad_key" || tries++ > 8) throw e
                            kit = kitGenerate()
                        }
                    }
                    db.put("meta", "kitauth", JSONObject().put("key", auth).toString())
                    val sync = startSync(f, device, account, progress) { it.registerPassword("device", account, device) } // [SRV-21]
                    return KitStep(kit, device, kitBox(kit, seed, account), account, label, true, sync)
                }
            }
        } catch (e: HttpError) {
            if (e.code == "not_found") throw IllegalStateException("The server does not know that account id.")
            throw e
        } finally {
            r?.wipe()
        }
    }

    /**
     * Forget what an earlier, unfinished setup left (a device, a sync server, a kit auth key, records without a head),
     * so that a new attempt starts clean, as the extension's setup page does. A phone that holds a store is set up and
     * is never touched here.
     */
    internal fun startOver() {
        check(db.all("heads").isEmpty()) { "Rootpass is already set up on this phone." }
        for (table in listOf("meta", "records", "epochs")) for (key in db.all(table).keys) db.del(table, key)
    }

    /**
     * [CLI-13]: a new rootpass that syncs from the start registers this device before the kit is shown, so that a
     * wrong address or a refusal ends the setup while nothing exists yet. The first unlock sends the store. `register`
     * signs the device in at the server for the first time.
     */
    private suspend fun startSync(
        f: SetupForm, device: Device, account: String, progress: (String) -> Unit, register: (SyncServer) -> Unit,
    ): Boolean {
        if (f.server.isBlank()) return false
        progress("Connecting to the sync server…")
        withContext(Dispatchers.IO) {
            val a = SyncServer(f.server.trim())
            register(a)
            claimServer(a, a.origin, account, device)
            db.put("meta", "sync", JSONObject().put("url", a.origin).put("registered", true).toString())
            a.logout()
        }
        return true
    }

    /**
     * [CLI-13]: a new rootpass starts at a server only where the identity has none yet; a second one beside it would
     * share nothing with it. Otherwise this device's registration is taken back ([SRV-23]) and the user is told what to
     * choose. As the extension's sync.js.
     */
    internal fun claimServer(api: StoreApi, origin: String, account: String, device: Device) {
        // [SRV-16]: in direct mode the server keeps no copy, so other devices are the only sign of a rootpass in use.
        val taken = api.call("GET", "/stores").getJSONArray("stores").length() > 0 ||
            (api.call("GET", "/settings").optString("mode") == "direct" && api.call("GET", "/devices").getJSONArray("devices").length() > 1)
        if (!taken) return
        try {
            val challenge = api.call("POST", "/challenge", JSONObject().put("account", account).toString()).getString("challenge")
            val sig = device.signRemove(account, device.id(), unb64(challenge), origin)
            api.call("POST", "/devices/${b64(device.id())}/remove", JSONObject().put("nonce", challenge).put("sig", b64(sig)).toString())
        } catch (_: Exception) {
            // The registration of a key that no longer exists opens nothing.
        }
        throw IllegalStateException("This server already has a Rootpass for this identity. Choose Add this phone, or set up without sync.")
    }

    /** Create the first store once the kit is confirmed ([HED-2]). */
    fun finish(k: KitStep) {
        val store = Store.create(k.owner, "Personal", k.device, k.label, false, k.kitBox, now())
        val head = store.head()
        db.put("heads", JSONObject(head).getString("store"), head)
        // Every later head of the store extends this one: the base a first rebase starts from ([CLI-8]).
        db.put("meta", "base:${JSONObject(head).getString("store")}", head)
        store.erase()
        store.destroy()
        k.device.erase()
        k.kitBox.wipe()
    }

    /** The device half and keys, and the device meta with the cached `R` unless strict ([DEV-4], [DEV-5], [UNL-1]). */
    private suspend fun setUpDevice(activity: Activity, account: String, r: ByteArray, label: String, strict: Boolean): Device {
        val (d, stored) = withContext(Dispatchers.Main) { DeviceHalf.create(activity, activity.getString(R.string.prompt_setup)) }
        try {
            val device = Device.create(r, d, account)
            val id = device.id()
            val meta = JSONObject()
                .put("account", account)
                .put("id", b64(id))
                .put("label", label)
                .put("strict", strict)
                .put("d", stored)
            // [RC-4]: the pin of a rootcard identity's R. A password identity stores none: it would test guesses ([PW-4]).
            if (!S1.isPassword(account)) meta.put("pin", b64(seedPin(r)))
            if (!strict) meta.put("cache", b64(seedCacheSeal(d, account, id, r)))
            db.put("meta", "device", meta.toString())
            return device
        } finally {
            d.wipe()
        }
    }

    /**
     * Join an existing rootpass ([ENR-1]–[ENR-3]): post an enrollment request to the mailbox of a fresh code, show
     * the code, and wait until a store lists this device.
     */
    private suspend fun join(
        context: android.content.Context,
        api: SyncServer,
        device: Device,
        account: String,
        label: String,
        progress: (String) -> Unit,
        showCode: (String?) -> Unit,
        password: Boolean = false,
    ): Int {
        val t = enrollmentCode()
        withContext(Dispatchers.IO) {
            val request = device.enrollmentRequest(t, account, label, false)
            // [SRV-22]: a password identity's new device has no session until it is approved, so it posts by the account id.
            val box = if (password) "/accounts/$account/mailbox/" else "/mailbox/"
            api.call("PUT", "$box${b64(enrollmentMailbox(t))}", JSONObject().put("msg", b64(request)).toString())
        }
        showCode(enrollmentCodeText(t))
        t.wipe()
        progress("Waiting for approval…")
        val deadline = System.currentTimeMillis() + 10 * 60 * 1000
        var net: Peers? = null
        var rtc: Rtc? = null
        val known = java.util.concurrent.ConcurrentHashMap<String, String>()
        var round = 0
        try {
            while (System.currentTimeMillis() < deadline) {
                delay(2000)
                val joined = withContext(Dispatchers.IO) {
                    if (!api.signedIn) {
                        // The approver registers this device ([SRV-22]); until then the sign-in is refused. Sign-ins
                        // count against this address's rate limit ([SRV-10]): try only every fourth round.
                        if (round++ % 4 != 0) return@withContext 0
                        try {
                            api.login(account, device)
                        } catch (e: HttpError) {
                            if (e.code == "unauthorized" || e.code == "rate_limited") return@withContext 0
                            throw e
                        }
                    }
                    if (api.call("GET", "/settings").optString("mode") == "direct") {
                        if (net == null) {
                            rtc = Rtc.start(context)
                            net = Peers(rtc!!, { listOf(device) }, account, api, { known.toMap() }, { _, _ -> throw SyncError("not_enrolled") })
                                .also { it.start() }
                        }
                        pullDirect(net!!, api, device, account, known)
                    } else {
                        pull(api, device, account)
                    }
                }
                if (joined > 0) return joined
            }
        } finally {
            showCode(null)
            net?.stop()
            rtc?.destroy()
        }
        throw IllegalStateException("The code expired. Start again.")
    }

    internal fun pull(api: SyncServer, device: Device, account: String): Int {
        val stores = api.call("GET", "/stores").getJSONArray("stores")
        val copies = (0 until stores.length()).map { api.call("GET", "/stores/${stores.getJSONObject(it).getString("store")}") }
        return adopt(copies, device, account)
    }

    /**
     * [PER-3]: in direct mode ([SRV-16]) the server keeps no store, so a joining device asks the other devices. Before it
     * holds a store it trusts the devices registered at the server; what it receives is still checked as a head that
     * opens with its own box key. It serves nothing itself.
     */
    internal fun pullDirect(net: Peers, api: SyncServer, device: Device, account: String, known: MutableMap<String, String>): Int {
        val me = b64(device.id())
        val devices = api.call("GET", "/devices").getJSONArray("devices")
        known.clear()
        for (i in 0 until devices.length()) {
            val d = devices.getJSONObject(i)
            if (d.getString("id") != me) known[d.getString("id")] = d.getString("auth")
        }
        val copies = mutableListOf<JSONObject>()
        for (peer in known.keys.toList()) {
            var l: Link? = null
            try {
                l = net.connect(peer)
                val stores = l.ask(JSONObject().put("t", "stores")).getJSONArray("stores")
                for (i in 0 until stores.length()) {
                    copies.add(l.ask(JSONObject().put("t", "get").put("store", stores.getJSONObject(i).getString("store"))))
                }
            } catch (_: Exception) {
                // Not approved yet, or not unlocked: the next round tries again.
            } finally {
                l?.close()
            }
        }
        return adopt(copies, device, account)
    }

    /** Keep every store copy that lists this device ([ENR-4]); returns how many. */
    private fun adopt(copies: List<JSONObject>, device: Device, account: String): Int {
        var joined = 0
        for (remote in copies) {
            if (db.get("heads", remote.getJSONObject("head").getString("store")) != null) continue
            // Not enrolled in this store (yet), or a damaged or missing record: not adopted ([HED-11], [SRV-7]).
            val c = checkCopy(remote, Keys(device), account) ?: continue
            keepCopy(db, c)
            joined++
        }
        return joined
    }
}

/** The outcome of [Recovery.run]: stores recovered, with another kit, and damaged, incomplete or refused by the server. */
data class Recovered(val n: Int, val other: Int, val failed: Int) {
    /** What the user is told; throws when no store was recovered. `opens`: what should have opened it. */
    fun text(opens: String): String {
        fun stores(k: Int) = "$k store${if (k == 1) "" else "s"}"
        val notes = mutableListOf<String>()
        if (other > 0) notes += "${stores(other)} did not open with $opens."
        if (failed > 0) {
            notes += "${stores(failed)} could not be recovered: the copy is damaged or incomplete, or the server refused it. " +
                "Keep the kit and any export file, and try another copy."
        }
        if (n == 0) throw IllegalStateException(if (notes.isEmpty()) "There is no store in that copy." else notes.joinToString(" "))
        return (listOf("Recovered ${stores(n)}.") + notes + "Remove the lost devices under Devices.").joinToString(" ")
    }
}

/**
 * Recovery with the kit ([UNL-4]): open every store of `copies` (from the server or an export file) with `K ‖ R`
 * ([KIT-3]), enroll this device in it ([ENR-4]) and, with a server, upload the new head. Each store on its own, so that
 * one that cannot be recovered does not keep the user from the others; losing the server ends the recovery. As the
 * extension's recover.js.
 */
class Recovery(private val db: Kv) {
    fun run(api: StoreApi?, copies: List<JSONObject>, device: Device, account: String, label: String, kit: String, r: ByteArray): Recovered {
        var n = 0
        var other = 0
        var failed = 0
        for (copy in copies) {
            try {
                one(api, copy, device, account, label, kit, r)
                n++
            } catch (e: CoreException) {
                // A store without a kit, or with another kit ([KIT-4]); any other code is a copy that fails its checks.
                if (e.code() == "not_enrolled" || e.code() == "unlock_failed") other++ else failed++
            } catch (_: JSONException) {
                failed++
            } catch (_: Incomplete) {
                failed++
            } catch (e: HttpError) {
                // The server's answer about this store; without an answer, or signed out, no other store would get further.
                if (e.status == 0 || e.code == "unauthorized") throw e
                failed++
            }
        }
        return Recovered(n, other, failed)
    }

    private class Incomplete : Exception()

    private fun one(api: StoreApi?, copy: JSONObject, device: Device, account: String, label: String, kit: String, r: ByteArray) {
        val headObj = copy.getJSONObject("head")
        val head = canon(headObj)
        val sid = headObj.getString("store")
        val epochs = copy.getJSONArray("epochs")
        verifyHead(head, "", canon(epochs), account, unb64(sid)) // first contact ([HED-2])
        val store = Store.openWithKit(head, kit, r.copyOf(), account)
        try {
            val listed = JSONObject(store.body()).getJSONObject("items")
            val records = mutableMapOf<String, String>()
            val recs = copy.getJSONArray("records")
            for (j in 0 until recs.length()) {
                val rec = recs.getJSONObject(j)
                if (!listed.has(rec.getString("id"))) continue
                val c = canon(rec)
                store.read(c) // [HED-11]
                records[rec.getString("id")] = c
            }
            if (records.size != listed.length()) throw Incomplete()
            // Enroll this device as after an approval, without an approver ([ENR-4]: `by` empty after a kit unlock).
            val t = enrollmentCode()
            store.addDevice(t, device.enrollmentRequest(t, account, label, false), ByteArray(0), now())
            t.wipe()
            val next = store.commit() ?: head
            val chain = chainEpochs(next, epochs.toString()) // [ROT-5]
            if (api != null) {
                api.call("PUT", "/stores/$sid", "{\"head\":$next,\"present\":${JSONArray(listed.keyList())},\"records\":[]}")
                db.put("meta", "base:$sid", next)
            }
            for ((id, c) in records) db.put("records", "$sid/$id", c)
            db.put("epochs", sid, chain)
            db.put("meta", "dirty:$sid", "{}")
            db.put("heads", sid, next)
        } finally {
            store.erase()
            store.destroy()
        }
    }
}
