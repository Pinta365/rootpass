package guru.k56.rootpass

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** [FLD-9]: the same cases as the extension's test/health.test.mjs. */
class HealthTest {
    private val day = 86400L

    private fun login(password: String, created: Long = 0, changed: Long? = null): JSONObject {
        val f = JSONObject().put("title", "t").put("password", password)
        if (changed != null) f.put("password_changed", changed)
        return JSONObject().put("v", 1).put("type", "login").put("created", created).put("modified", created).put("fields", f)
    }

    @Test
    fun strength() {
        for (pw in listOf("", "password", "Password123!", "Summer2024!", "qwerty2024", "Lösenord1", "aaaaaaaaaaaaaaaaaaaa",
            "abcdefghijklmnop", "1234567890123", "Tr0ub4dor")) {
            assertTrue(pw, Health.strengthBits(pw) < Health.WEAK_BITS)
        }
        for (pw in listOf("xK9#mQ2\$vL7!pR4w", "correct-horse-battery-staple", "Gx7vQm2LpR4wZt9K")) {
            assertTrue(pw, Health.strengthBits(pw) >= Health.WEAK_BITS)
        }
    }

    @Test
    fun weakReusedOld() {
        val now = 1000 * day
        val strong = "xK9#mQ2\$vL7!pR4w"
        val items = mapOf(
            "a" to login("password", now - day),
            "b" to login(strong, now - day),
            "c" to login(strong, now - day),
            "d" to login("Gx7vQm2LpR4wZt9K", 0, now - (Health.OLD_DAYS + 1) * day),
            "e" to login("Hy8wRn3MqS5xAu0L", 0, now - day),
            "f" to JSONObject().put("type", "note").put("fields", JSONObject().put("title", "n").put("password", "password")),
            "g" to login("", 0),
        )
        val h = Health.of(items, now)
        assertEquals(setOf("a", "b", "c", "d"), h.keys)
        assertEquals(Health.Status(true, 0, false), h["a"])
        assertEquals(Health.Status(false, 1, false), h["b"])
        assertEquals(Health.Status(false, 0, true), h["d"])
        assertEquals(listOf("Reused in 1 other login"), Health.labels(h["b"]))
        assertEquals(listOf("Not changed for over a year"), Health.labels(h["d"]))
        assertEquals(5L, Health.passwordChanged(login("one", 5)))
        // [BRE-3]: a breach count from the last check marks a login that has no other problem.
        assertEquals(Health.Status(false, 0, false, 3), Health.of(items, now, mapOf("e" to 3L))["e"])
        assertEquals(listOf("Found 3 times in data breaches"), Health.labels(Health.of(items, now, mapOf("e" to 3L))["e"]))
    }
}
