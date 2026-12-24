package guru.k56.rootpass

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/** A file the user picks is read up to its limit and no further ([LIM-1]). */
class ReadCappedTest {
    @Test
    fun aFileAtTheLimitIsReadWhole() {
        val bytes = ByteArray(200_000) { (it % 251).toByte() }
        assertArrayEquals(bytes, readCapped(bytes.inputStream(), bytes.size))
        assertEquals(0, readCapped(ByteArray(0).inputStream(), 10).size)
    }

    @Test
    fun aFilePastTheLimitIsRefused() {
        val bytes = ByteArray(200_001)
        val e = assertThrows(IllegalStateException::class.java) { readCapped(bytes.inputStream(), 200_000) }
        assertEquals("too_large", e.message)
    }
}
