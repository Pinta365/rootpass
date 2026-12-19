package guru.k56.rootpass.peer

import guru.k56.rootpass.HttpError
import guru.k56.rootpass.StoreApi
import guru.k56.rootpass.SyncError
import org.json.JSONObject
import java.io.ByteArrayOutputStream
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
 * split into frames of at most 16 KiB: one byte (1 = more follows, 0 = last) and the data; at most 16 MiB in all.
 * `serve` answers the other side's requests on `exec`; an exception becomes the reply `{code}`.
 */
class Link(
    private val pipe: Pipe,
    private val exec: Executor,
    private val serve: (JSONObject) -> JSONObject,
) : StoreApi {
    companion object {
        const val CHUNK = 16 * 1024
        const val MAX_MESSAGE = 16 * 1024 * 1024
        const val CALL_MS = 60_000L

        /** The frames of one message. */
        fun frames(bytes: ByteArray): List<ByteArray> {
            if (bytes.size > MAX_MESSAGE) throw SyncError("too_large")
            val out = ArrayList<ByteArray>()
            var i = 0
            do {
                val end = minOf(i + CHUNK, bytes.size)
                val f = ByteArray(end - i + 1)
                f[0] = if (end < bytes.size) 1 else 0
                System.arraycopy(bytes, i, f, 1, end - i)
                out.add(f)
                i = end
            } while (i < bytes.size)
            return out
        }
    }

    private val parts = ByteArrayOutputStream()
    private val next = AtomicInteger(1)
    private val waiting = ConcurrentHashMap<Int, CompletableFuture<JSONObject>>()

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
        for (f in frames(value.toString().toByteArray(Charsets.UTF_8))) pipe.send(f)
    }

    private fun frame(f: ByteArray) {
        if (f.isEmpty() || closed) return
        if (parts.size() + f.size - 1 > MAX_MESSAGE) {
            parts.reset()
            pipe.close()
            fail("too_large")
            return
        }
        parts.write(f, 1, f.size - 1)
        if (f[0].toInt() == 1) return
        val bytes = parts.toByteArray()
        parts.reset()
        val msg = try {
            val text = Charsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(java.nio.ByteBuffer.wrap(bytes)).toString()
            JSONObject(text)
        } catch (_: Exception) {
            return
        }
        receive(msg)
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
                }
                if (!closed) {
                    try {
                        send(JSONObject().put("id", id).put("reply", reply))
                    } catch (_: SyncError) {
                        send(JSONObject().put("id", id).put("reply", JSONObject().put("code", "too_large")))
                    }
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
        send(JSONObject().put("id", id).put("req", req))
        return try {
            f.get(CALL_MS, TimeUnit.MILLISECONDS)
        } catch (_: TimeoutException) {
            waiting.remove(id)
            throw SyncError("timeout")
        } catch (e: ExecutionException) {
            throw e.cause ?: SyncError("closed")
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
