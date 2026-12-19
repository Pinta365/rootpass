package guru.k56.rootpass

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** [ENR-2]: the enrollment code as a QR code, drawn and read back; anything else in a QR code is ignored. */
class QrTest {
    @Test
    fun drawsAndReadsTheCode() {
        val code = "0123456789ABCDEFGHJKMNPQRS"
        val m = Qr.matrix(code)
        // Render the modules 4 pixels each, dark 0 on light 255, as a camera's luminance plane would show them.
        val scale = 4
        val w = m.width * scale
        val h = m.height * scale
        val y = ByteArray(w * h) { i -> if (m.get((i % w) / scale, (i / w) / scale)) 0 else 255.toByte() }
        val read = Qr.read(y, w, h)
        assertEquals(code, read)
        assertEquals(code, Qr.enrollmentCode(read!!))
    }

    @Test
    fun onlyAnEnrollmentCodeIsAccepted() {
        assertEquals("0123456789ABCDEFGHJKMNPQRS", Qr.enrollmentCode(" 01234-56789abcdefghjkmnpqrs "))
        assertNull(Qr.enrollmentCode("https://evil.example/0123456789ABCDEFGHJKMNPQRS"))
        assertNull(Qr.enrollmentCode("0123456789ABCDEFGHJKMNPQR")) // 25
        assertNull(Qr.enrollmentCode("0123456789ABCDEFGHJKMNPQRU")) // U is not Crockford
        assertNull(Qr.read(ByteArray(100) { 127 }, 10, 10))
    }
}
