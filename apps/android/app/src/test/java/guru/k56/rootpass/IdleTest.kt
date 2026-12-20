package guru.k56.rootpass

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** The idle lock by the clock, for when its timer could not run ([CLI-3], review A8). */
class IdleTest {
    private val idle = 5 * 60 * 1000L

    @Test
    fun expiresAfterTheIdleTime() {
        assertTrue(idleExpired(lastTouch = 1_000, now = 1_000 + idle, idleMs = idle))
        assertTrue(idleExpired(lastTouch = 1_000, now = 1_000 + 3 * idle, idleMs = idle))
    }

    @Test
    fun notBefore() {
        assertFalse(idleExpired(lastTouch = 1_000, now = 1_000 + idle - 1, idleMs = idle))
    }

    @Test
    fun neverTouchedIsNotExpired() {
        // Before the first touch (just unlocked, the timer runs) the clock says nothing.
        assertFalse(idleExpired(lastTouch = 0, now = 10 * idle, idleMs = idle))
    }
}
