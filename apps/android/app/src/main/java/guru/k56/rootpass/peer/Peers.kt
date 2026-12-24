package guru.k56.rootpass.peer

import guru.k56.rootpass.HttpError
import guru.k56.rootpass.StoreApi
import guru.k56.rootpass.SyncError
import guru.k56.rootpass.b64
import guru.k56.rootpass.canon
import guru.k56.rootpass.core.Device
import guru.k56.rootpass.core.verifySignal
import guru.k56.rootpass.now
import guru.k56.rootpass.unb64
import org.json.JSONArray
import org.json.JSONObject
import java.security.SecureRandom
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

/**
 * Direct connections for this device ([PER-1]–[PER-4]), as the extension's `peers()` in peer.js. `api` is a signed-in
 * server client (signals and ICE servers only), `trusted()` returns the peers' auth keys `{ "<device id>": "ed25519:…" }`
 * ([PER-3]), `serve(peer, request)` answers a peer's requests and `onLink(peer, link)` receives each connection this
 * device answered. `onRefused()` is called once, and collecting ends, when the server refuses this device's sign-in: it
 * was removed or the identity forgotten ([CLI-13]). Blocking calls: use them off the main thread.
 */
class Peers(
    private val rtc: Rtc,
    /**
     * This device's current keys first; during a master password change also its keys from the other half with the
     * same id, so that a peer that has not yet seen the change verifies one of the two signals ([PER-1], [PW-13]).
     */
    private val signers: () -> List<Device>,
    private val account: String,
    private val api: StoreApi,
    private val trusted: () -> Map<String, String>,
    private val serve: (String, JSONObject) -> JSONObject,
    private val onRefused: () -> Unit = {},
    private val onLink: (String, Link) -> Unit = { _, l -> l.close() },
) {
    companion object {
        const val ANSWER_MS = 20_000L
        const val OPEN_MS = 15_000L
        const val POLL_MS = 2000L

        /**
         * After failed polls the wait doubles up to this, so that a client that cannot sign in stays far below the
         * server's sign-in limit, which every device behind its address shares ([SRV-10]).
         */
        const val POLL_MAX_MS = 30_000L

        /**
         * The wait before the next poll, after one that waited `last` and ended with `error` (null: it worked). Null:
         * no more polls, the server refuses this device ([CLI-13]).
         */
        fun nextPoll(last: Long, error: Exception?): Long? = when {
            error == null -> POLL_MS
            error is HttpError && error.refused -> null
            else -> minOf(last * 2, POLL_MAX_MS)
        }

        /** [PER-4]: whether device id `a` is lower than `b`, by bytes. */
        fun lower(a: String, b: String): Boolean {
            val x = unb64(a)
            val y = unb64(b)
            for (i in 0 until minOf(x.size, y.size)) {
                if (x[i] != y[i]) return (x[i].toInt() and 0xff) < (y[i].toInt() and 0xff)
            }
            return x.size < y.size
        }
    }

    private class Offer(val sid: String) {
        val answer = CompletableFuture<String>()

        @Volatile
        var conn: Rtc.Conn? = null

        @Volatile
        var answered = false
    }

    private val me get() = b64(signers().first().id())
    private val offers = ConcurrentHashMap<String, Offer>()
    private val work = Executors.newCachedThreadPool()
    private val timer = Executors.newSingleThreadScheduledExecutor()
    @Volatile
    private var polling: ScheduledFuture<*>? = null
    private var ice: JSONArray? = null

    @Volatile
    private var stopped = false

    private fun iceServers(): JSONArray {
        ice?.let { return it }
        val s = try {
            api.call("GET", "/ice").optJSONArray("servers") ?: JSONArray()
        } catch (_: Exception) {
            JSONArray()
        }
        ice = s
        return s
    }

    private fun signal(to: String, sid: String, kind: String, sdp: String) {
        if (stopped) throw SyncError("closed") // the device keys may be gone after a lock
        val keys = signers()
        val first = keys.first()
        val msg = first.signSignal(account, unb64(to), unb64(sid), kind, sdp, now())
        api.call("POST", "/signals/$to", JSONObject().put("msg", b64(msg)).toString())
        for (k in keys.drop(1)) {
            // Another id is another registration: the server would not pass it.
            if (!k.id().contentEquals(first.id())) continue
            val second = k.signSignal(account, unb64(to), unb64(sid), kind, sdp, now())
            runCatching { api.call("POST", "/signals/$to", JSONObject().put("msg", b64(second)).toString()) }
        }
    }

    private fun peerTrust(): String {
        val o = JSONObject()
        for ((id, key) in trusted()) o.put(id, key)
        return canon(o)
    }

    private fun answer(from: String, sid: String, sdp: String) {
        val mine = offers[from]
        // [PER-4]: two offers at once; the lower device id keeps its own. An offer already answered is kept too.
        if (mine != null && (mine.answered || lower(me, from))) return
        if (mine != null) {
            offers.remove(from)
            mine.conn?.close()
            mine.answer.completeExceptionally(SyncError("glare"))
        }
        val (conn, local) = rtc.answer(sdp, iceServers())
        try {
            signal(from, sid, "answer", local)
            val (pipe, label) = conn.open(OPEN_MS)
            if (label != "rootpass/1") throw SyncError("bad_field")
            onLink(from, Link(pipe, work) { serve(from, it) })
        } catch (_: Exception) {
            conn.close()
        }
    }

    private fun handle(from: String, msg: String) {
        val s = try {
            JSONObject(verifySignal(unb64(msg), account, unb64(me), now(), peerTrust()))
        } catch (_: Exception) {
            return // [PER-1]: not for us, too old, or from a device we do not trust
        }
        if (s.getString("from") != from) return
        if (s.getString("kind") == "offer") {
            work.execute {
                try {
                    answer(from, s.getString("sid"), s.getString("sdp"))
                } catch (_: Exception) {
                }
            }
        } else {
            val o = offers[from]
            if (o != null && o.sid == s.getString("sid") && !o.answered) {
                o.answered = true
                o.answer.complete(s.getString("sdp"))
            }
        }
    }

    private fun poll(last: Long) {
        if (stopped) return
        val error = try {
            val signals = api.call("GET", "/signals").optJSONArray("signals") ?: JSONArray()
            for (i in 0 until signals.length()) {
                val x = signals.getJSONObject(i)
                handle(x.optString("from"), x.optString("msg"))
            }
            null
        } catch (e: Exception) {
            e
        }
        if (stopped) return
        val wait = nextPoll(last, error)
        if (wait == null) onRefused() else schedule(wait, wait)
    }

    private fun schedule(delay: Long, wait: Long) {
        polling = try {
            timer.schedule({ poll(wait) }, delay, TimeUnit.MILLISECONDS)
        } catch (_: RejectedExecutionException) {
            null // stopped meanwhile
        }
    }

    /** Collect signals until stopped ([PER-4]). */
    fun start() {
        stopped = false
        polling?.cancel(false)
        schedule(0, POLL_MS)
    }

    fun stop() {
        stopped = true
        polling?.cancel(false)
        for (o in offers.values) {
            o.conn?.close()
            o.answer.completeExceptionally(SyncError("closed"))
        }
        offers.clear()
        timer.shutdown()
        work.shutdown()
    }

    /** Connect to `peer`; the link serves the peer's requests too. → SyncError `unreachable` when it does not answer. */
    fun connect(peer: String): Link {
        if (stopped) throw SyncError("closed")
        val sid = ByteArray(16).also { SecureRandom().nextBytes(it) }
        val entry = Offer(b64(sid))
        if (offers.putIfAbsent(peer, entry) != null) throw SyncError("busy")
        var conn: Rtc.Conn? = null
        try {
            val (c, local) = rtc.offer(iceServers())
            conn = c
            entry.conn = c
            if (entry.answer.isCompletedExceptionally) throw SyncError("glare")
            signal(peer, entry.sid, "offer", local)
            val sdp = try {
                entry.answer.get(ANSWER_MS, TimeUnit.MILLISECONDS)
            } catch (_: TimeoutException) {
                throw SyncError("unreachable")
            } catch (e: ExecutionException) {
                throw e.cause ?: SyncError("unreachable")
            }
            c.accept(sdp)
            val (pipe, _) = c.open(OPEN_MS)
            return Link(pipe, work) { serve(peer, it) }
        } catch (e: Exception) {
            conn?.close()
            throw if (e is SyncError) e else SyncError("unreachable")
        } finally {
            offers.remove(peer, entry)
        }
    }
}
