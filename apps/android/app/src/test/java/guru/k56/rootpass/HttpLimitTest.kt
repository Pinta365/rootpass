package guru.k56.rootpass

import com.sun.net.httpserver.HttpServer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.net.InetSocketAddress

/** A response larger than [LIM-1] allows is refused before it is held whole (review A6). */
class HttpLimitTest {
    @Test
    fun readStopsAtTheLimit() {
        assertEquals("abcd", Http.read("abcd".byteInputStream(), 4))
        val e = assertThrows(HttpError::class.java) { Http.read("abcde".byteInputStream(), 4) }
        assertEquals("too_large", e.code)
    }

    @Test
    fun callRefusesAnOversizedResponseByDefault() {
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/") { ex ->
            ex.sendResponseHeaders(200, 0)
            ex.responseBody.use { out ->
                val chunk = ByteArray(1 shl 20) { 'a'.code.toByte() }
                // Stops when the client hangs up after the limit.
                runCatching { repeat(Http.RESPONSE_LIMIT / chunk.size + 2) { out.write(chunk) } }
            }
        }
        server.start()
        Http.loopbackForTests = true
        try {
            val e = assertThrows(HttpError::class.java) {
                Http.call("http://127.0.0.1:${server.address.port}/big", "GET")
            }
            assertEquals("too_large", e.code)
        } finally {
            Http.loopbackForTests = false
            server.stop(0)
        }
    }
}
