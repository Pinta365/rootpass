package guru.k56.rootpass.peer

import guru.k56.rootpass.HttpError
import guru.k56.rootpass.SyncError
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** How often direct sync asks the server for signals ([PER-4], #177). */
class PollTest {
    @Test
    fun aRefusedSignInEndsTheCollectingOfSignals() { // [CLI-13]
        assertNull(Peers.nextPoll(Peers.POLL_MS, HttpError("unauthorized", 401).apply { refused = true }))
        assertEquals(4000L, Peers.nextPoll(Peers.POLL_MS, HttpError("unauthorized", 401))) // only a session that ended
    }

    @Test
    fun failedPollsGetRarerAndAGoodOneBringsBackThePace() { // [SRV-10]
        val limited = HttpError("rate_limited", 429)
        val waits = generateSequence(Peers.POLL_MS) { Peers.nextPoll(it, limited) }.take(6).toList()
        assertEquals(listOf(2000L, 4000L, 8000L, 16_000L, 30_000L, 30_000L), waits)
        assertEquals(4000L, Peers.nextPoll(Peers.POLL_MS, SyncError("timeout")))
        assertEquals(Peers.POLL_MS, Peers.nextPoll(Peers.POLL_MAX_MS, null))
    }
}
