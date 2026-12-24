package guru.k56.rootpass.peer

import guru.k56.rootpass.HttpError
import guru.k56.rootpass.SyncError
import guru.k56.rootpass.b64
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/** [PER-2]: the link's framing, requests and replies, errors and limits; [PER-4]: the glare rule. */
class LinkTest {
    /** Two pipes joined in memory. */
    private class Mem : Pipe {
        lateinit var other: Mem
        override var onFrame: (ByteArray) -> Unit = {}
        override var onClose: () -> Unit = {}
        val sent = mutableListOf<ByteArray>()

        /** How long a frame takes; a negative time loses it. */
        @Volatile
        var delayMs = 0L

        override fun send(frame: ByteArray) {
            if (delayMs < 0) return
            if (delayMs > 0) Thread.sleep(delayMs)
            sent.add(frame)
            other.onFrame(frame)
        }

        override fun close() {
            onClose()
            other.onClose()
        }
    }

    private val exec = Executors.newCachedThreadPool()

    private fun pair(quietMs: Long = Link.QUIET_MS, serveB: (JSONObject) -> JSONObject): Triple<Link, Link, Mem> {
        val a = Mem()
        val b = Mem()
        a.other = b
        b.other = a
        val la = Link(a, exec, quietMs) { throw SyncError("not_enrolled") }
        val lb = Link(b, exec, quietMs, serveB)
        return Triple(la, lb, a)
    }

    @Test
    fun framesSplitAt16KiB() {
        val f = Link.frames(ByteArray(40_000) { 7 }).toList()
        assertEquals(3, f.size)
        assertEquals(1, f[0][0].toInt())
        assertEquals(Link.CHUNK + 1, f[0].size)
        assertEquals(0, f[2][0].toInt())
        assertEquals(1, Link.frames(ByteArray(0)).count())
        try {
            Link.frames(ByteArray(Link.MAX_MESSAGE + 1))
            fail()
        } catch (e: SyncError) {
            assertEquals("too_large", e.message)
        }
    }

    @Test
    fun askAndServeLargeMessages() {
        val big = "x".repeat(100_000)
        val (a, _, pipe) = pair { req -> JSONObject().put("echo", req.optString("v")).put("t", req.getString("t")) }
        val reply = a.ask(JSONObject().put("t", "get").put("v", big))
        assertEquals(big, reply.getString("echo"))
        assertTrue(pipe.sent.size >= 7)
        // The other side as a server ([PER-2]).
        assertEquals("get", a.call("GET", "/stores/abc", null).getString("t"))
        assertEquals("put", a.call("PUT", "/stores/abc", "{\"v\":\"1\"}").getString("t"))
        try {
            a.call("GET", "/signals", null)
            fail()
        } catch (e: HttpError) {
            assertEquals("not_found", e.code)
        }
    }

    /** #158: a store of more than 16 MiB, both ways; one over 64 MiB is refused, and the link goes on. */
    @Test
    fun aLargeStoreGoesBothWays() {
        val size = 20 * 1024 * 1024
        val (a, b, _) = pair { req -> if (req.has("v")) req else JSONObject().put("v", "x".repeat(Link.MAX_MESSAGE)) }
        assertEquals(size, a.ask(JSONObject().put("v", "x".repeat(size))).getString("v").length)
        try {
            a.ask(JSONObject().put("t", "get"))
            fail()
        } catch (e: HttpError) {
            assertEquals("too_large", e.code)
        }
        assertFalse(a.closed || b.closed)
    }

    /** Messages sent at the same time from several threads arrive whole. */
    @Test
    fun messagesAreNotMixed() {
        val (a, _, pipe) = pair { it }
        pipe.delayMs = 1
        val asked = ('a'..'d').map { c ->
            val v = c.toString().repeat(100_000)
            v to exec.submit<String> { a.ask(JSONObject().put("v", v)).getString("v") }
        }
        for ((v, reply) in asked) assertEquals(v, reply.get(20, TimeUnit.SECONDS))
    }

    /** A call lasts as long as frames move, and ends when nothing does. */
    @Test
    fun onlySilenceEndsACall() {
        val (a, _, pipe) = pair(300) { JSONObject().put("size", it.getString("v").length) }
        pipe.delayMs = 20
        val started = System.nanoTime()
        assertEquals(800_000, a.ask(JSONObject().put("v", "x".repeat(800_000))).getInt("size"))
        assertTrue(System.nanoTime() - started > 600_000_000)
        pipe.delayMs = -1
        try {
            a.ask(JSONObject().put("v", "x"))
            fail()
        } catch (e: SyncError) {
            assertEquals("timeout", e.message)
        }
    }

    @Test
    fun errorsComeBackAsCodes() {
        val (a, b, _) = pair { throw SyncError("stale") }
        try {
            a.ask(JSONObject().put("t", "put"))
            fail()
        } catch (e: HttpError) {
            assertEquals("stale", e.code) // syncStore reads it as the server's answer
        }
        try {
            b.ask(JSONObject().put("t", "get"))
            fail()
        } catch (e: HttpError) {
            assertEquals("not_enrolled", e.code)
        }
        a.close()
        assertTrue(a.closed && b.closed)
        try {
            a.ask(JSONObject())
            fail()
        } catch (e: SyncError) {
            assertEquals("closed", e.message)
        }
    }

    @Test
    fun badFramesAreIgnored() {
        val a = Mem()
        val b = Mem()
        a.other = b
        b.other = a
        var served = 0
        Link(b, exec) { served++; JSONObject() }
        a.send(byteArrayOf(0, 0xff.toByte(), 0xfe.toByte())) // not UTF-8
        a.send(byteArrayOf(0) + "[1]".toByteArray()) // not an object
        a.send(ByteArray(0))
        Thread.sleep(100)
        assertEquals(0, served)
    }

    @Test
    fun lowerIdKeepsItsOffer() {
        val x = b64(ByteArray(16) { 1 })
        val y = b64(ByteArray(16) { if (it == 15) 2 else 1 })
        val z = b64(ByteArray(16) { if (it == 0) 0x80.toByte() else 1 })
        assertTrue(Peers.lower(x, y))
        assertFalse(Peers.lower(y, x))
        assertTrue(Peers.lower(x, z)) // bytes compare unsigned
        assertFalse(Peers.lower(x, x))
    }
}
