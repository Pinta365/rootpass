package guru.k56.rootpass

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class CrashNoteTest {
    @Test
    fun `the note names the error and its place, never its message`() {
        val note = crashNote(IllegalStateException("Value hunter2 cannot be converted"))
        assertTrue(note, note.startsWith("IllegalStateException (CrashNoteTest.kt:"))
        assertEquals(false, "hunter2" in note)
    }
}
