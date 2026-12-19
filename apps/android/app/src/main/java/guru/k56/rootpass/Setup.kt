package guru.k56.rootpass

import android.app.Activity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import guru.k56.rootpass.core.CoreException
import guru.k56.rootpass.core.Device
import guru.k56.rootpass.core.Store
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
    val server: String,
    val kit: String,
    val file: ByteArray?,
)

/**
 * A kit code shown once, with the two groups the user retypes to show it was written down ([KIT-2]): one of groups 1–7
 * and one of 8–13.
 */
open class KitCode(val kit: String) {
    val first: Int
    val second: Int

    init {
        val rnd = SecureRandom()
        first = 1 + rnd.nextInt(7)
        second = 8 + rnd.nextInt(6)
    }

    private val groups = kit.split("-").drop(1)

    fun matches(a: String, b: String) =
        a.trim().uppercase() == groups.getOrNull(first - 1) && b.trim().uppercase() == groups.getOrNull(second - 1)
}

/** The kit to show and confirm before the first store exists ([KIT-2]). */
class KitStep(
    kit: String,
    internal val device: Device,
    internal val kitBox: ByteArray,
    internal val account: String,
    internal val label: String,
) : KitCode(kit)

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
                            (0 until stores.length()).map { a.call("GET", "/stores/${stores.getJSONObject(it).getString("store")}") }
                        }
                    }
                    withContext(Dispatchers.IO) { rcs.close() } // [RC-7]
                    session = null
                    progress("Recovering your stores…")
                    val n = withContext(Dispatchers.IO) { recover(api, copies, device, account, f.label.trim(), kit, seed) }
                    withContext(Dispatchers.IO) { api?.logout() }
                    device.erase()
                    if (n == 0) throw IllegalStateException("No store in that copy opens with this kit.")
                    return "Recovered $n store${if (n == 1) "" else "s"}. Remove the lost devices under Devices."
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
                    // [KIT-2]: show the kit once and have two groups retyped before the store exists.
                    val kit = kitGenerate()
                    val box = kitBox(kit, seed, account)
                    return KitStep(kit, device, box, account, f.label.trim())
                }
            }
        } finally {
            r?.wipe()
            val s = session
            if (s != null) withContext(Dispatchers.IO) { s.close() }
        }
    }

    /** Create the first store once the kit is confirmed ([HED-2]). */
    fun finish(k: KitStep) {
        val store = Store.create(k.account, "Personal", k.device, k.label, false, k.kitBox, now())
        val head = store.head()
        db.put("heads", JSONObject(head).getString("store"), head)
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
                .put("pin", b64(seedPin(r)))
                .put("label", label)
                .put("strict", strict)
                .put("d", stored)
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
    ): Int {
        val t = enrollmentCode()
        withContext(Dispatchers.IO) {
            val request = device.enrollmentRequest(t, account, label, false)
            api.call("PUT", "/mailbox/${b64(enrollmentMailbox(t))}", JSONObject().put("msg", b64(request)).toString())
        }
        showCode(enrollmentCodeText(t))
        t.wipe()
        progress("Waiting for approval…")
        val deadline = System.currentTimeMillis() + 10 * 60 * 1000
        var net: Peers? = null
        var rtc: Rtc? = null
        val known = java.util.concurrent.ConcurrentHashMap<String, String>()
        try {
            while (System.currentTimeMillis() < deadline) {
                delay(2000)
                val joined = withContext(Dispatchers.IO) {
                    if (api.call("GET", "/settings").optString("mode") == "direct") {
                        if (net == null) {
                            rtc = Rtc.start(context)
                            net = Peers(rtc!!, device, account, api, { known.toMap() }, { _, _ -> throw SyncError("not_enrolled") })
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
            val sid = remote.getJSONObject("head").getString("store")
            if (db.get("heads", sid) != null) continue
            val head = canon(remote.getJSONObject("head"))
            val epochs = canon(remote.getJSONArray("epochs"))
            val store = try {
                verifyHead(head, "", epochs, account, unb64(sid)) // first contact ([HED-2])
                Store.open(head, device)
            } catch (_: CoreException) {
                continue // not enrolled in this store (yet)
            }
            val keep = mutableMapOf<String, String>()
            try {
                val listed = JSONObject(store.body()).getJSONObject("items")
                val recs = remote.getJSONArray("records")
                for (j in 0 until recs.length()) {
                    val rec = recs.getJSONObject(j)
                    if (!listed.has(rec.getString("id"))) continue
                    val c = canon(rec)
                    store.read(c) // [HED-11]: only records the head lists, with its hash
                    keep[rec.getString("id")] = c
                }
            } finally {
                store.erase()
                store.destroy()
            }
            for ((id, c) in keep) db.put("records", "$sid/$id", c)
            db.put("heads", sid, head)
            db.put("epochs", sid, epochs)
            db.put("meta", "base:$sid", head)
            db.put("meta", "dirty:$sid", "{}")
            joined++
        }
        return joined
    }

    /**
     * Recover with the kit ([UNL-4]): open every store of `copies` (from the server or an export file) with `K ‖ R`
     * ([KIT-3]), enroll this device in it ([ENR-4]) and, with a server, upload the new head.
     */
    private fun recover(
        api: SyncServer?,
        copies: List<JSONObject>,
        device: Device,
        account: String,
        label: String,
        kit: String,
        r: ByteArray,
    ): Int {
        var n = 0
        for (copy in copies) {
            val headObj = copy.getJSONObject("head")
            val head = canon(headObj)
            val sid = headObj.getString("store")
            val epochs = copy.getJSONArray("epochs")
            verifyHead(head, "", canon(epochs), account, unb64(sid)) // first contact ([HED-2])
            val store = try {
                Store.openWithKit(head, kit, r.copyOf(), account)
            } catch (e: CoreException) {
                if (e.code() == "not_enrolled") continue // a store without a kit
                throw e
            }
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
                if (records.size != listed.length()) throw IllegalStateException("The copy is incomplete.")
                // Enroll this device as after an approval, without an approver ([ENR-4]: `by` empty after a kit unlock).
                val t = enrollmentCode()
                store.addDevice(t, device.enrollmentRequest(t, account, label, false), ByteArray(0), now())
                t.wipe()
                val next = store.commit() ?: head
                if (api != null) {
                    api.call("PUT", "/stores/$sid", "{\"head\":$next,\"present\":${JSONArray(listed.keyList())},\"records\":[]}")
                    db.put("meta", "base:$sid", next)
                }
                for ((id, c) in records) db.put("records", "$sid/$id", c)
                db.put("heads", sid, next)
                db.put("epochs", sid, canon(epochs))
                db.put("meta", "dirty:$sid", "{}")
                n++
            } finally {
                store.erase()
                store.destroy()
            }
        }
        return n
    }
}
