package guru.k56.rootpass.autofill

import guru.k56.rootpass.Items
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

class SaveTest {
    private fun login(url: String, user: String, pw: String, title: String = "x") = JSONObject()
        .put("v", 1).put("type", "login").put("created", 1).put("modified", 1)
        .put("fields", JSONObject().put("title", title).put("username", user).put("password", pw).put("totp", "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP")
            .put("urls", JSONArray().put(JSONObject().put("url", url).put("match", "origin"))))

    private val items = mapOf(
        "a" to login("https://www.npmjs.com/", "hexagon", "old"),
        "b" to login("https://example.com/", "hexagon", "same"),
    )

    @Test
    fun plansNewUpdateOrNothing() {
        assertEquals(SavePlan.Update("a"), Save.plan(items, Captured("com.android.chrome", "https://www.npmjs.com", "hexagon", "new")))
        assertEquals(SavePlan.Same("b"), Save.plan(items, Captured("com.android.chrome", "https://example.com", "hexagon", "same")))
        assertEquals(SavePlan.New, Save.plan(items, Captured("com.android.chrome", "https://www.npmjs.com", "other", "new")))
        // Another origin, even of the same site, is a new login ([ITM-4]).
        assertEquals(SavePlan.New, Save.plan(items, Captured("com.android.chrome", "https://npmjs.com", "hexagon", "new")))
        // An app has no origin, so nothing matches by address.
        assertEquals(SavePlan.New, Save.plan(items, Captured("com.example.app", null, "hexagon", "same")))
    }

    @Test
    fun titlesAndValues() {
        val web = Captured("com.android.chrome", "https://www.npmjs.com", "hexagon", "pw")
        assertEquals("npmjs.com", Save.title(web, "Chrome"))
        assertEquals("Example", Save.title(Captured("com.example.app", null, "u", "pw"), "Example"))
        val built = Items.build("login", Save.values(web, "npm", null), 2, null)
        val f = built.getJSONObject("fields")
        assertEquals("https://www.npmjs.com/", f.getJSONArray("urls").getJSONObject(0).getString("url"))
        assertEquals("pw", f.getString("password"))
        // An update keeps everything but the password.
        val updated = Items.build("login", Save.values(web, "ignored", items.getValue("a")), 3, items.getValue("a")).getJSONObject("fields")
        assertEquals("x", updated.getString("title"))
        assertEquals("pw", updated.getString("password"))
        assertFalse(updated.optString("totp").isEmpty())
        assertFalse(Captured("p", null, "u", "secret").toString().contains("secret"))
    }
}
