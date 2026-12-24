package guru.k56.rootpass.peer

import guru.k56.rootpass.HttpError
import guru.k56.rootpass.StoreApi
import guru.k56.rootpass.SyncError
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.charset.CodingErrorAction
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executor
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicInteger

/**
 * A request/reply link over an open data channel ([PER-2]), as the extension's `link()` in peer.js. Messages are JSON,
 * split into frames of at most 16 KiB: one byte (1 = more follows, 0 = last) and the data; at most 64 MiB in all.
 * `serve` answers the other side's requests on `exec`; an exception becomes the reply `{code}`.
 */
class Link(
    private val pipe: Pipe,
    private val exec: Executor,
    private val quietMs: Long = QUIET_MS,
    private val serve: (JSONObject) -> JSONObject,
) : StoreApi {
    companion object {
        const val CHUNK = 16 * 1024
        const val MAX_MESSAGE = 64 * 1024 * 1024 // a whole store ([LIM-1])

        /** A call fails when nothing has moved on its channel for this long. */
        const val QUIET_MS = 60_000L

        /** A larger message is read off the thread its frames arrive on, which is the app's main thread. */
        private const val INLINE_MAX = 256 * 1024

        /** The frames of one message, each made when it is taken. */
        fun frames(bytes: ByteArray): Sequence<ByteArray> {
            if (bytes.size > MAX_MESSAGE) throw SyncError("too_large")
            return sequence {
                var i = 0
                do {
                    val end = minOf(i + CHUNK, bytes.size)
                    val f = ByteArray(end - i + 1)
                    f[0] = if (end < bytes.size) 1 else 0
                    System.arraycopy(bytes, i, f, 1, end - i)
                    yield(f)
                    i = end
                } while (i < bytes.size)
            }
        }

        /** Strict UTF-8, checked in pieces: a store as one `CharBuffer` would take twice its size. */
        private fun text(bytes: ByteArray): String {
            val decoder = Charsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
            val from = ByteBuffer.wrap(bytes)
            val piece = CharBuffer.allocate(8192)
            do {
                piece.clear()
                val r = decoder.decode(from, piece, true)
                if (r.isError) r.throwException()
            } while (r.isOverflow)
            return String(bytes, Charsets.UTF_8)
        }
    }

    private var parts = ByteArrayOutputStream()
    private val next = AtomicInteger(1)
    private val waiting = ConcurrentHashMap<Int, CompletableFuture<JSONObject>>()
    private val sending = Any() // messages go out one after the other, never mixed

    /** When a frame last went out or came in, by `System.nanoTime`. */
    @Volatile
    private var moved = System.nanoTime()

    @Volatile
    var closed = false
        private set

    init {
        pipe.onClose = { fail("closed") }
        pipe.onFrame = ::frame
    }

    private fun fail(code: String) {
        closed = true
        for (w in waiting.values) w.completeExceptionally(SyncError(code))
        waiting.clear()
    }

    private fun send(value: JSONObject) {
        val frames = frames(value.toString().toByteArray(Charsets.UTF_8))
        synchronized(sending) {
            try {
                for (f in frames) {
                    if (closed) throw SyncError("closed")
                    pipe.send(f)
                    moved = System.nanoTime()
                }
            } catch (e: SyncError) {
                close() // the other side holds half a message
                throw e
            }
        }
    }

    private fun frame(f: ByteArray) {
        if (f.isEmpty() || closed) return
        moved = System.nanoTime()
        val bytes = try {
            if (parts.size() + f.size - 1 > MAX_MESSAGE) return tooLarge()
            parts.write(f, 1, f.size - 1)
            if (f[0].toInt() == 1) return
            parts.toByteArray()
        } catch (_: OutOfMemoryError) {
            return tooLarge()
        }
        parts = ByteArrayOutputStream() // a reset one would keep the room of the largest message
        if (bytes.size > INLINE_MAX) exec.execute { message(bytes) } else message(bytes)
    }

    private fun message(bytes: ByteArray) {
        val msg = try {
            JSONObject(text(bytes))
        } catch (_: Exception) {
            return
        } catch (_: OutOfMemoryError) {
            return tooLarge()
        }
        receive(msg)
    }

    /** A message over the limit, or more than this phone can hold: the link ends, and the app goes on. */
    private fun tooLarge() {
        parts = ByteArrayOutputStream()
        pipe.close()
        fail("too_large")
    }

    private fun receive(msg: JSONObject) {
        if (!msg.has("id")) return
        val id = msg.optInt("id")
        val req = msg.optJSONObject("req")
        if (req != null) {
            exec.execute {
                val reply = try {
                    serve(req)
                } catch (e: HttpError) {
                    JSONObject().put("code", e.code)
                } catch (e: Exception) {
                    JSONObject().put("code", e.message ?: "failed")
                } catch (_: OutOfMemoryError) {
                    JSONObject().put("code", "too_large")
                }
                try {
                    val large = try {
                        send(JSONObject().put("id", id).put("reply", reply))
                        false
                    } catch (e: SyncError) {
                        if (e.message != "too_large") throw e
                        true
                    } catch (_: OutOfMemoryError) {
                        true
                    }
                    if (large) send(JSONObject().put("id", id).put("reply", JSONObject().put("code", "too_large")))
                } catch (_: SyncError) {
                    // The link closed: the asker sees that too.
                }
            }
        } else {
            val w = waiting.remove(id) ?: return
            val reply = msg.optJSONObject("reply") ?: JSONObject()
            val code = reply.optString("code")
            if (code.isNotEmpty()) w.completeExceptionally(HttpError(code, 409, reply.toString())) else w.complete(reply)
        }
    }

    /** Ask the other device; blocks. → [HttpError] with the other side's code, [SyncError] `timeout` or `closed`. */
    fun ask(req: JSONObject): JSONObject {
        if (closed) throw SyncError("closed")
        val id = next.getAndIncrement()
        val f = CompletableFuture<JSONObject>()
        waiting[id] = f
        try {
            send(JSONObject().put("id", id).put("req", req))
            moved = System.nanoTime()
            // A large store may take minutes on a slow connection: only silence ends the call.
            while (true) {
                val left = quietMs - TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - moved)
                if (left <= 0) throw SyncError("timeout")
                try {
                    return f.get(left, TimeUnit.MILLISECONDS)
                } catch (_: TimeoutException) {
                    // Look again at when something last moved.
                }
            }
        } catch (e: ExecutionException) {
            throw e.cause ?: SyncError("closed")
        } catch (_: OutOfMemoryError) {
            throw SyncError("too_large")
        } finally {
            waiting.remove(id)
        }
    }

    /** The other device as a sync server ([PER-2]): `GET`/`PUT /stores/<store>` become `get`/`put`. */
    override fun call(method: String, path: String, body: String?): JSONObject {
        val p = path.split("/")
        if (p.size != 3 || p[1] != "stores" || p[2].isEmpty()) throw HttpError("not_found", 404)
        return when (method) {
            "GET" -> ask(JSONObject().put("t", "get").put("store", p[2]))
            "PUT" -> ask(JSONObject(body ?: "{}").put("t", "put").put("store", p[2]))
            else -> throw HttpError("not_found", 404)
        }
    }

    fun close() {
        closed = true
        pipe.close()
        fail("closed")
    }
}
