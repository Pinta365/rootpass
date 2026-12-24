package guru.k56.rootpass.peer

import android.annotation.SuppressLint
import android.content.Context
import android.net.Uri
import android.os.Handler
import android.os.Looper
import android.util.Log
import android.webkit.WebMessage
import android.webkit.WebMessagePort
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import guru.k56.rootpass.SyncError
import org.json.JSONArray
import org.json.JSONObject
import java.util.Base64
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicInteger

/** One end of a data channel: frames out, frames in. */
interface Pipe {
    /** Blocks while the channel has much waiting to be sent: off the main thread. → SyncError `closed`, `timeout` */
    fun send(frame: ByteArray)
    fun close()

    /** Set once, before the first frame can arrive: called on the main thread. */
    var onFrame: (ByteArray) -> Unit
    var onClose: () -> Unit
}

/**
 * WebRTC for direct sync (SPEC §11.5) through a hidden WebView that runs the app's own `assets/rtc.html`, the same
 * Chromium WebRTC as the extension's. The page loads nothing (network loads are blocked, no navigation, no JavaScript
 * interface) and talks only over a message port. It makes and takes session descriptions and moves data-channel
 * frames; signing and checking the descriptions ([PER-1]) and everything on the channel ([PER-2]) stay in the app.
 * Blocking calls: use them off the main thread.
 */
class Rtc private constructor(private val web: WebView, private val port: WebMessagePort) {
    private val main = Handler(Looper.getMainLooper())
    private val next = AtomicInteger(1)
    private val sdps = ConcurrentHashMap<Int, CompletableFuture<String>>()
    private val opened = ConcurrentHashMap<Int, CompletableFuture<String>>()
    private val pipes = ConcurrentHashMap<Int, RtcPipe>()

    companion object {
        private const val ORIGIN = "https://rtc.rootpass.invalid"
        private const val READY_MS = 10_000L

        /** Frames handed to the page that the channel has not taken yet, at most: 1 MiB. */
        private const val WINDOW = 64

        /** Start the page; call off the main thread. → SyncError `unavailable` without a working WebView. */
        fun start(context: Context): Rtc {
            val made = CompletableFuture<Rtc>()
            Handler(Looper.getMainLooper()).post {
                try {
                    create(context.applicationContext, made)
                } catch (e: Exception) {
                    made.completeExceptionally(e)
                }
            }
            return try {
                made.get(READY_MS, TimeUnit.MILLISECONDS)
            } catch (_: Exception) {
                throw SyncError("unavailable")
            }
        }

        @SuppressLint("SetJavaScriptEnabled")
        private fun create(context: Context, made: CompletableFuture<Rtc>) {
            val web = WebView(context)
            web.settings.apply {
                javaScriptEnabled = true
                blockNetworkLoads = true
                allowFileAccess = false
                allowContentAccess = false
                domStorageEnabled = false
                setGeolocationEnabled(false)
            }
            web.webViewClient = object : WebViewClient() {
                override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest) = true

                override fun onPageFinished(view: WebView, url: String?) {
                    if (made.isDone) return
                    val (mine, theirs) = view.createWebMessageChannel()
                    val rtc = Rtc(view, mine)
                    mine.setWebMessageCallback(object : WebMessagePort.WebMessageCallback() {
                        override fun onMessage(port: WebMessagePort, message: WebMessage) {
                            val m = try {
                                JSONObject(message.data ?: return)
                            } catch (_: Exception) {
                                return
                            }
                            if (m.optString("ev") == "ready") made.complete(rtc) else rtc.event(m)
                        }
                    }, Handler(Looper.getMainLooper()))
                    view.postWebMessage(WebMessage("rootpass-rtc", arrayOf(theirs)), Uri.parse(ORIGIN))
                }
            }
            val html = context.assets.open("rtc.html").use { String(it.readBytes(), Charsets.UTF_8) }
            web.loadDataWithBaseURL("$ORIGIN/", html, "text/html", "utf-8", null)
        }
    }

    private fun post(m: JSONObject) {
        main.post { port.postMessage(WebMessage(m.toString())) }
    }

    /** A page event, on the main thread: an error in handling it closes that connection, never the app. */
    private fun event(m: JSONObject) {
        val cid = m.optInt("cid")
        try {
            handle(cid, m)
        } catch (_: Exception) {
            sdps.remove(cid)?.completeExceptionally(SyncError("unreachable"))
            opened.remove(cid)?.completeExceptionally(SyncError("unreachable"))
            pipes.remove(cid)?.let { p -> runCatching { p.onClose() } }
        }
    }

    private fun handle(cid: Int, m: JSONObject) {
        when (m.optString("ev")) {
            "sdp" -> sdps.remove(cid)?.complete(m.getString("sdp"))
            "open" -> opened[cid]?.complete(m.optString("label"))
            "sent" -> pipes[cid]?.taken()
            "data" -> pipes[cid]?.onFrame?.invoke(Base64.getDecoder().decode(m.getString("data")))
            "error", "closed" -> {
                // The operation and the exception's name only: no description, address or data.
                if (m.optString("ev") == "error") Log.w("rootpass", "rtc: ${m.optString("op")} failed: ${m.optString("msg")}")
                sdps.remove(cid)?.completeExceptionally(SyncError("unreachable"))
                opened.remove(cid)?.completeExceptionally(SyncError("unreachable"))
                pipes.remove(cid)?.onClose?.invoke()
            }
        }
    }

    private fun <T> wait(f: CompletableFuture<T>, ms: Long): T = try {
        f.get(ms, TimeUnit.MILLISECONDS)
    } catch (_: TimeoutException) {
        throw SyncError("unreachable")
    } catch (e: java.util.concurrent.ExecutionException) {
        throw e.cause ?: SyncError("unreachable")
    }

    /** A connection in progress or open. */
    inner class Conn internal constructor(val cid: Int) {
        /** Wait until the data channel is open; returns its pipe and label. */
        fun open(ms: Long): Pair<Pipe, String> {
            val f = opened.getOrPut(cid) { CompletableFuture() }
            val p = pipes.getOrPut(cid) { RtcPipe(cid) }
            val label = wait(f, ms)
            opened.remove(cid)
            return p to label
        }

        /** Take the other device's answer to this offer. */
        fun accept(sdp: String) = post(JSONObject().put("op", "accept").put("cid", cid).put("sdp", sdp))

        fun close() = post(JSONObject().put("op", "close").put("cid", cid))
    }

    private inner class RtcPipe(val cid: Int) : Pipe {
        // Frames that arrive before the link is attached are kept for it, in order, and so is a close. The lock keeps
        // the order between the held frames and new ones.
        private val lock = Any()
        private val early = ArrayList<ByteArray>()
        private var frames: ((ByteArray) -> Unit)? = null
        private var closes: (() -> Unit)? = null
        @Volatile
        private var ended = false
        private val window = Semaphore(WINDOW)

        override var onFrame: (ByteArray) -> Unit
            get() = ::deliver
            set(f) = synchronized(lock) {
                frames = f
                for (x in early) f(x)
                early.clear()
            }

        override var onClose: () -> Unit
            get() = ::end
            set(f) {
                val now = synchronized(lock) {
                    closes = f
                    ended
                }
                if (now) f()
            }

        private fun deliver(frame: ByteArray) = synchronized(lock) {
            val f = frames
            if (f == null) early.add(frame) else f(frame)
        }

        private fun end() {
            val f = synchronized(lock) {
                ended = true
                closes
            }
            window.release(WINDOW) // whoever waits to send sees that it ended
            f?.invoke()
        }

        /** The channel took a frame. */
        fun taken() = window.release()

        override fun send(frame: ByteArray) {
            if (!window.tryAcquire(Link.QUIET_MS, TimeUnit.MILLISECONDS)) throw SyncError("timeout")
            if (ended) throw SyncError("closed")
            post(JSONObject().put("op", "send").put("cid", cid).put("data", Base64.getEncoder().encodeToString(frame)))
        }

        override fun close() = post(JSONObject().put("op", "close").put("cid", cid))
    }

    private fun begin(m: JSONObject, ms: Long): Pair<Conn, String> {
        val cid = next.getAndIncrement()
        val f = CompletableFuture<String>()
        sdps[cid] = f
        opened[cid] = CompletableFuture()
        pipes[cid] = RtcPipe(cid)
        post(m.put("cid", cid))
        val c = Conn(cid)
        return try {
            c to wait(f, ms)
        } catch (e: Exception) {
            c.close()
            throw e
        }
    }

    /** A new connection with a data channel `rootpass/1`: returns it and its offer. */
    fun offer(ice: JSONArray, ms: Long = 10_000): Pair<Conn, String> = begin(JSONObject().put("op", "offer").put("ice", ice), ms)

    /** Answer an offer: returns the connection and the answer. */
    fun answer(sdp: String, ice: JSONArray, ms: Long = 10_000): Pair<Conn, String> =
        begin(JSONObject().put("op", "answer").put("sdp", sdp).put("ice", ice), ms)

    /** Close every connection and the page. */
    fun destroy() {
        main.post {
            port.close()
            web.destroy()
        }
        for (f in sdps.values) f.completeExceptionally(SyncError("closed"))
        for (f in opened.values) f.completeExceptionally(SyncError("closed"))
        for (p in pipes.values) p.onClose()
        sdps.clear()
        opened.clear()
        pipes.clear()
    }
}
