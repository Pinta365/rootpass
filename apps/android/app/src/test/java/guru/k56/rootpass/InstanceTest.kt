package guru.k56.rootpass

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** [RC-6], [UNL-3]: the same cases as the extension's test/instance.test.mjs. */
class InstanceTest {
    private val now = 1_800_000_000L
    private val confirmed = JSONObject().put("events", "[]").put("instance", "I1").put("at", now - 86400)

    @Test
    fun reasons() {
        assertEquals("unconfirmed", Instance.reason(null, "same", "I1", now))
        assertEquals("unconfirmed", Instance.reason(JSONObject(), "same", "I1", now))
        assertNull(Instance.reason(confirmed, "same", "I1", now))
        assertNull(Instance.reason(confirmed, "newer", "I1", now)) // a new event in the same instance
        assertEquals("instance", Instance.reason(confirmed, "newer", "I2", now))
        assertEquals("fork", Instance.reason(confirmed, "fork", "I1", now))
        assertNull(Instance.reason(confirmed, "older", "I0", now)) // a stale copy changes nothing
        assertNull(Instance.reason(confirmed, null, null, now)) // offline, within the interval
        val old = JSONObject(confirmed.toString()).put("at", now - 31 * 86400L)
        assertEquals("interval", Instance.reason(old, null, null, now))
        assertEquals("interval", Instance.reason(old, "same", "I1", now))
    }
}
