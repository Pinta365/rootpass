package guru.k56.rootpass

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import guru.k56.rootpass.peer.Link
import guru.k56.rootpass.peer.Rtc
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.util.concurrent.CompletableFuture
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Direct sync's transport on the device (SPEC §11.5): two hidden WebViews running the app's rtc.html connect over
 * loopback with a data channel `rootpass/1`, and a link ([PER-2]) carries requests of several frames, one larger than
 * a channel buffers, and their replies.
 */
@RunWith(AndroidJUnit4::class)
class RtcTest {
    /**
     * Now and then (about 1 in 500 connections) Chromium leaves the answering side's channel unable to send; rtc.html
     * then closes the connection, and the app connects again at its next sync (#160). So does this test, once, and only
     * for `closed`. The log has the failed operation (`rtc: … failed`).
     */
    @Test
    fun twoWebViewsTalkOverADataChannel() {
        try {
            talk()
        } catch (e: SyncError) {
            if (e.message != "closed") throw e
            talk()
        }
    }

    private fun talk() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val exec = Executors.newCachedThreadPool()
        val a = Rtc.start(context)
        val b = Rtc.start(context)
        try {
            val (ca, offer) = a.offer(JSONArray())
            assertTrue(offer.contains("webrtc-datachannel"))
            val (cb, answer) = b.answer(offer, JSONArray())
            ca.accept(answer)
            val served = CompletableFuture<Link>()
            exec.execute {
                runCatching {
                    val (pipe, label) = cb.open(15_000)
                    assertEquals("rootpass/1", label)
                    Link(pipe, exec) { req -> JSONObject().put("size", req.getString("data").length) }
                }.fold({ served.complete(it) }, { served.completeExceptionally(it) })
            }
            val (pipe, label) = ca.open(15_000)
            assertEquals("rootpass/1", label)
            val link = Link(pipe, exec) { JSONObject() }
            served.get(20, TimeUnit.SECONDS)
            val reply = link.ask(JSONObject().put("t", "get").put("data", "y".repeat(50_000)))
            assertEquals(50_000, reply.getInt("size"))
            // More than Chromium lets wait on a channel (16 MiB): the frames go out as it drains (#158).
            val large = 17 * 1024 * 1024
            assertEquals(large, link.ask(JSONObject().put("t", "put").put("data", "y".repeat(large))).getInt("size"))
            link.close()
        } finally {
            a.destroy()
            b.destroy()
        }
    }
}
