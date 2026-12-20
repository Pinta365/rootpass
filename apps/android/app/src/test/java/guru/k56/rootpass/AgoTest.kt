package guru.k56.rootpass

import org.junit.Assert.assertEquals
import org.junit.Test

/** The "last seen" text of the Devices screen ([SRV-24]). */
class AgoTest {
    private val at = 1_800_000_000L

    @Test
    fun hoursThenDays() {
        assertEquals("within the hour", ago(at - 3599, at))
        assertEquals("within the hour", ago(at + 10, at))
        assertEquals("1 hour ago", ago(at - 3600, at))
        assertEquals("47 hours ago", ago(at - 47 * 3600, at))
        assertEquals("2 days ago", ago(at - 48 * 3600, at))
        assertEquals("30 days ago", ago(at - 30 * 86400, at))
    }
}
