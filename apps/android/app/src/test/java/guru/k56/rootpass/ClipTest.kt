package guru.k56.rootpass

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** When the clipboard clear may clear ([CLI-4], review A2). The background case runs on the emulator (ClipboardTest). */
class ClipTest {
    @Test
    fun unreadableClipboardIsCleared() {
        // Android 10+ hides the clipboard from an app that is not in front: the usual case after copy and switch.
        assertTrue(clipStillOurs(readable = false, label = null, plainText = false))
    }

    @Test
    fun ownClipIsCleared() {
        assertTrue(clipStillOurs(readable = true, label = "Rootpass", plainText = true))
    }

    @Test
    fun anotherAppsClipStays() {
        assertFalse(clipStillOurs(readable = true, label = "Notes", plainText = true))
        assertFalse(clipStillOurs(readable = true, label = null, plainText = true))
        assertFalse(clipStillOurs(readable = true, label = "Rootpass", plainText = false))
    }
}
