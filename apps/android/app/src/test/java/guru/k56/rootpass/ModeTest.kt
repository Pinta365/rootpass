package guru.k56.rootpass

import org.junit.Assert.assertEquals
import org.junit.Test

/** Which mode a phone takes from the server ([SRV-16], [CLI-13], review E5). Before the fix it took any. */
class ModeTest {
    @Test
    fun switchToDirectIsTakenAtOnce() {
        assertEquals("direct" to false, adoptMode("copy", false, "direct"))
    }

    @Test
    fun switchBackToCopyIsOnlyOffered() {
        assertEquals("direct" to true, adoptMode("direct", false, "copy"))
        assertEquals("direct" to true, adoptMode("direct", true, "copy"))
    }

    @Test
    fun theOfferEndsWhenTheServerIsDirectAgain() {
        assertEquals("direct" to false, adoptMode("direct", true, "direct"))
    }

    @Test
    fun sameModeStays() {
        assertEquals("copy" to false, adoptMode("copy", false, "copy"))
        assertEquals("direct" to false, adoptMode("direct", false, "direct"))
    }
}
