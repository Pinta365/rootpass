package guru.k56.rootpass

import guru.k56.rootpass.core.CoreException
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File
import java.security.MessageDigest

/** [BRE-1]–[BRE-3]: the same cases as the extension's test/breach.test.mjs. No network: the range is a stand-in. */
class BreachTest {
    private fun hostLib() = File(System.getProperty("jna.library.path") ?: "", "librootpass_ffi.so").exists()

    private fun sha1(s: String) = MessageDigest.getInstance("SHA-1").digest(s.toByteArray()).joinToString("") { "%02X".format(it) }

    private fun login(password: String) = JSONObject().put("type", "login").put("fields", JSONObject().put("password", password))

    @Test
    fun onlyPrefixesLeaveThePhoneOncePerPrefix() {
        assumeTrue(hostLib())
        val items = mapOf(
            "a" to login("password"), "b" to login("password"), "c" to login("correct horse battery staple"),
            "n" to JSONObject().put("type", "note").put("fields", JSONObject().put("note", "password")), "e" to login(""),
        )
        val hit = sha1("password")
        val asked = mutableListOf<String>()
        val out = Breach.check(items) { prefix ->
            asked += prefix
            if (prefix == hit.take(5)) {
                "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n${hit.drop(5).lowercase()}:10434004\r\n00D4F6E8FA6EECAD2A3AA415EEC418D38EC:0\r\n"
            } else {
                "0018A45C4D1DEF81644B54AB7F969B88D65:0\r\n"
            }
        }
        assertEquals(setOf(hit.take(5), sha1("correct horse battery staple").take(5)), asked.toSet())
        assertEquals(2, asked.size)
        assertTrue(asked.all { Regex("[0-9A-F]{5}").matches(it) })
        assertEquals(mapOf("a" to 10434004L, "b" to 10434004L, "c" to 0L), out)
        val h = Health.of(items, 0, out)
        assertEquals(10434004L, h["a"]?.breached)
        assertEquals("Found 10,434,004 times in data breaches", Health.labels(h["a"]).first())
        assertEquals("Found in a data breach", Health.labels(Health.Status(false, 0, false, 1)).first())
    }

    @Test
    fun aMalformedOrFailedRangeFailsTheCheck() {
        assumeTrue(hostLib())
        val items = mapOf("a" to login("password"))
        try {
            Breach.check(items) { "<html>blocked</html>" }
            fail("accepted a malformed range")
        } catch (e: CoreException) {
            assertEquals("bad_breach_range", e.code())
        }
        try {
            Breach.check(items) { throw HttpError("fetch_failed", 0) }
            fail("a failed request passed")
        } catch (e: HttpError) {
            assertEquals("fetch_failed", e.code)
        }
    }
}
