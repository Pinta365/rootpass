package guru.k56.rootpass

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/** The item rules of docs/ITEMS.md as the app applies them; the same cases as the extension's items.test.mjs. */
class ItemsTest {
    private fun login(url: String) = JSONObject()
        .put("v", 1).put("type", "login").put("created", 1).put("modified", 1)
        .put("fields", JSONObject().put("title", "x").put("urls", JSONArray().put(JSONObject().put("url", url).put("match", "origin"))))

    @Test
    fun buildsAndKeepsUnknownFields() {
        val prev = JSONObject().put("v", 1).put("type", "login").put("created", 5).put("modified", 5)
            .put("fields", JSONObject().put("title", "Old").put("custom_x", "keep").put("conflict", JSONObject().put("of", "a").put("at", 1)))
        val item = Items.build("login", mapOf("title" to " Mail ", "username" to " me ", "password" to " pw ", "url" to "https://Example.com"), 9, prev)
        val f = item.getJSONObject("fields")
        assertEquals("Mail", f.getString("title"))
        assertEquals("me", f.getString("username"))
        assertEquals(" pw ", f.getString("password")) // [FLD-1]: secrets are not trimmed
        assertEquals("https://example.com/", f.getJSONArray("urls").getJSONObject(0).getString("url"))
        assertEquals("keep", f.getString("custom_x")) // [FLD-1]
        assertFalse(f.has("conflict")) // [FLD-6]
        assertEquals(5, item.getLong("created")) // [FLD-5]
        assertEquals(9, item.getLong("modified"))
    }

    /** Regression: "npmjs.org" was refused, and the message was below the fold. */
    @Test
    fun addressWithoutSchemeMeansHttps() {
        assertEquals("https://npmjs.org/", Items.checkUrl("npmjs.org"))
        assertEquals("https://example.com:8443/login", Items.checkUrl(" example.com:8443/login "))
        assertEquals("http://example.com/", Items.checkUrl("http://example.com"))
        assertThrows(Items.Invalid::class.java) { Items.checkUrl("mailto:a@example.com") }
        assertThrows(Items.Invalid::class.java) { Items.checkUrl("javascript:alert(1)") }
        assertThrows(Items.Invalid::class.java) { Items.checkUrl("https://exa mple.com") }
        assertThrows(Items.Invalid::class.java) { Items.checkUrl("https://u:p@example.com") }
        val built = Items.build("login", mapOf("title" to "npm", "url" to "npmjs.org"), 1, null)
        assertEquals("https://npmjs.org/", built.getJSONObject("fields").getJSONArray("urls").getJSONObject(0).getString("url"))
    }

    /** [FLD-2]: SSH and PKI keys, as in the extension's items.js. */
    @Test
    fun keyTypes() {
        val pk = "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n"
        val ssh = Items.build("ssh_key", mapOf("title" to "server", "public_key" to "ssh-ed25519 AAAAC3Nz me@host", "private_key" to pk,
            "fingerprint" to "SHA256:abc"), 1, null).getJSONObject("fields")
        assertEquals(pk, ssh.getString("private_key")) // a secret block is kept byte for byte
        assertThrows(Items.Invalid::class.java) { Items.build("ssh_key", mapOf("title" to "x", "public_key" to "not a key"), 1, null) }
        assertThrows(Items.Invalid::class.java) { Items.build("ssh_key", mapOf("title" to "x", "private_key" to "secret"), 1, null) }
        val cert = "-----BEGIN CERTIFICATE-----\nMII\n-----END CERTIFICATE-----"
        Items.build("pki_key", mapOf("title" to "tls", "certificate" to cert, "chain" to "$cert\n$cert", "private_key" to "-----BEGIN PRIVATE KEY-----\nx"), 1, null)
        assertThrows(Items.Invalid::class.java) { Items.build("pki_key", mapOf("title" to "x", "certificate" to "MII"), 1, null) }
    }

    /** [ITM-4]: several addresses, one per line, deduplicated; a `*.` line is a whole-site address. */
    @Test
    fun severalAddresses() {
        val prev = Items.build("login", mapOf("title" to "npm", "url" to "www.npmjs.com"), 1, null)
        prev.getJSONObject("fields").getJSONArray("urls").getJSONObject(0).put("match", "site")
        assertEquals(listOf("*.www.npmjs.com/"), Items.addressLines(prev.getJSONObject("fields")))
        val next = Items.build("login", mapOf("title" to "npm", "url" to "*.www.npmjs.com\n\n npmjs.com \nhttps://npmjs.com/"), 2, prev)
        val urls = next.getJSONObject("fields").getJSONArray("urls")
        assertEquals(2, urls.length())
        assertEquals("https://www.npmjs.com/", urls.getJSONObject(0).getString("url"))
        assertEquals("site", urls.getJSONObject(0).getString("match"))
        assertEquals("https://npmjs.com/", urls.getJSONObject(1).getString("url"))
        assertEquals("origin", urls.getJSONObject(1).getString("match"))
        assertTrue(Items.fillsOrigin(next, "https://npmjs.com"))
        assertTrue(Items.fillsOrigin(next, "https://www.npmjs.com"))
        assertEquals(listOf("https://www.npmjs.com/", "https://npmjs.com/"), Items.allUrls(next.getJSONObject("fields")))
        assertThrows(Items.Invalid::class.java) { Items.build("login", mapOf("title" to "x", "url" to "npmjs.com\nmailto:a@b"), 1, null) }
        val many = (1..Items.URLS_MAX + 1).joinToString("\n") { "a$it.example.com" }
        assertThrows(Items.Invalid::class.java) { Items.build("login", mapOf("title" to "x", "url" to many), 1, null) }
        val max = (1..Items.URLS_MAX).joinToString("\n") { "a$it.example.com" }
        assertEquals(Items.URLS_MAX, Items.build("login", mapOf("title" to "x", "url" to max), 1, null).getJSONObject("fields").getJSONArray("urls").length())
        // Removing every address removes the list.
        assertFalse(Items.build("login", mapOf("title" to "npm", "url" to "\n"), 3, next).getJSONObject("fields").has("urls"))
    }

    @Test
    fun rejectsBadInput() {
        assertThrows(Items.Invalid::class.java) { Items.build("login", mapOf("title" to " "), 1, null) }
        assertThrows(Items.Invalid::class.java) { Items.build("login", mapOf("title" to "x".repeat(257)), 1, null) }
        assertThrows(Items.Invalid::class.java) { Items.build("login", mapOf("title" to "x", "url" to "ftp://a"), 1, null) }
        assertThrows(Items.Invalid::class.java) { Items.build("login", mapOf("title" to "x", "url" to "https://u:p@a.com"), 1, null) }
        assertThrows(Items.Invalid::class.java) { Items.build("card", mapOf("title" to "x", "number" to "12"), 1, null) }
        assertThrows(Items.Invalid::class.java) { Items.build("card", mapOf("title" to "x", "expiry" to "13/30"), 1, null) }
        assertThrows(Items.Invalid::class.java) { Items.build("nope", mapOf("title" to "x"), 1, null) }
        val card = Items.build("card", mapOf("title" to "x", "number" to "4111 1111-1111 1111", "expiry" to "01/30"), 1, null)
        assertEquals("4111111111111111", card.getJSONObject("fields").getString("number"))
    }

    @Test
    fun originMatching() {
        // [ITM-4], [CLI-5]: scheme, host and port exactly.
        assertTrue(Items.fillsOrigin(login("https://example.com/login"), "https://example.com"))
        assertTrue(Items.fillsOrigin(login("https://example.com:443/"), "https://example.com"))
        assertFalse(Items.fillsOrigin(login("https://example.com"), "http://example.com"))
        assertFalse(Items.fillsOrigin(login("http://example.com"), "https://example.com"))
        assertFalse(Items.fillsOrigin(login("https://example.com"), "https://evil-example.com"))
        assertFalse(Items.fillsOrigin(login("https://example.com"), "https://a.example.com"))
        assertFalse(Items.fillsOrigin(login("https://example.com:8443"), "https://example.com"))
        assertFalse(Items.fillsOrigin(login("https://example.com"), null))
        assertNull(Items.originOf("javascript:alert(1)"))
    }

    /** [ITM-4]: a whole-site address fills on the https pages of its registrable domain, by the core's list. */
    @Test
    fun siteMatching() {
        fun site(url: String) = login(url).also { it.getJSONObject("fields").getJSONArray("urls").getJSONObject(0).put("match", "site") }
        assertTrue(Items.fillsOrigin(site("https://example.com/login"), "https://accounts.example.com"))
        assertTrue(Items.fillsOrigin(site("https://www.example.co.uk"), "https://example.co.uk"))
        // Saving looks for the exact address only.
        assertFalse(Items.fillsOrigin(site("https://example.com"), "https://accounts.example.com", exact = true))
        // Reject: another tenant of a hosting platform, a lookalike, http, an origin address, a suffix as the address.
        assertFalse(Items.fillsOrigin(site("https://alice.github.io"), "https://mallory.github.io"))
        assertFalse(Items.fillsOrigin(site("https://example.com"), "https://example.com.evil.test"))
        assertFalse(Items.fillsOrigin(site("https://example.com"), "http://login.example.com"))
        assertFalse(Items.fillsOrigin(login("https://example.com"), "https://login.example.com"))
        assertFalse(Items.fillsOrigin(site("https://github.io"), "https://alice.github.io"))
        assertFalse(Items.fillsOrigin(site("http://example.com"), "http://login.example.com"))
        // The editor's form: *. lines, https only, a site of its own.
        assertEquals("https://example.com/" to "site", Items.parseAddress("*.example.com"))
        assertEquals("https://a.example.co.uk/x" to "site", Items.parseAddress("https://*.a.example.co.uk/x"))
        assertEquals("https://example.com/" to "origin", Items.parseAddress("example.com"))
        for (bad in listOf("*.http://example.com", "*.github.io", "*.10.0.0.1", "*.ftp://example.com")) {
            assertThrows(bad, Items.Invalid::class.java) { Items.parseAddress(bad) }
        }
    }

    @Test
    fun searchSortAndConflicts() {
        // An old favorite flag no longer changes the order.
        val a = login("https://mail.example.com")
        a.getJSONObject("fields").put("title", "a")
        val b = login("https://x.org").put("favorite", true)
        b.getJSONObject("fields").put("title", "B")
        assertTrue(Items.matches(a, "MAIL.example"))
        assertFalse(Items.matches(b, "mail"))
        assertEquals(listOf(a, b), listOf(b, a).sortedWith(Items.order))
        val copy = Items.conflictCopy(a, "id1")
        assertTrue(Items.isConflict(copy))
        assertFalse(Items.isConflict(a))
        assertEquals("id1", copy.getJSONObject("fields").getJSONObject("conflict").getString("of"))
    }

    @Test
    fun generatorIsUniformOverTheAlphabet() {
        val p = Generator.password(64)
        assertEquals(64, p.length)
        assertTrue(p.all { it in "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!#$%&*+-=?@_" })
    }

    @Test
    fun base64url() {
        assertEquals("-_8", b64(byteArrayOf(0xfb.toByte(), 0xff.toByte())))
        assertEquals(listOf<Byte>(0xfb.toByte(), 0xff.toByte()), unb64("-_8").toList())
    }

    /** [FLD-3]: custom fields are added, kept, marked secret and checked; [FLD-8]: folders; an old favorite flag is dropped on save. */
    @Test
    fun customFieldsAndFolders() {
        val rows = listOf(Items.Custom(" PIN ", "1234", true), Items.Custom("", ""), Items.Custom("Note", "x"))
        val item = Items.build("login", mapOf("title" to "Bank"), 100, null, rows, Items.Place("F1"))
        val c = item.getJSONObject("fields").getJSONArray("custom")
        assertEquals(2, c.length())
        assertEquals("PIN", c.getJSONObject(0).getString("name"))
        assertTrue(c.getJSONObject(0).getBoolean("secret"))
        assertFalse(c.getJSONObject(1).has("secret"))
        assertEquals("F1", item.getString("folder"))
        assertFalse(item.has("favorite"))
        assertEquals(rows.filter { it.name.isNotEmpty() }.map { it.copy(name = it.name.trim()) }, Items.customFields(item))
        // Kept when not given; replaced (here removed) when given; a dropped folder is removed.
        val kept = Items.build("login", mapOf("title" to "Bank"), 200, item)
        assertEquals(2, kept.getJSONObject("fields").getJSONArray("custom").length())
        val cleared = Items.build("login", mapOf("title" to "Bank"), 300, item, emptyList(), Items.Place(""))
        assertFalse(cleared.getJSONObject("fields").has("custom"))
        assertFalse(cleared.has("folder"))
        assertTrue(Items.inFilter(item, "F1") && !Items.inFilter(item, "F2") && Items.inFilter(item, null))
        // An old favorite flag is not an error: it selects nothing and is dropped on save, with or without a place.
        val old = JSONObject(item.toString()).put("favorite", true)
        assertFalse(Items.build("login", mapOf("title" to "Bank"), 400, old, null, Items.Place("F1")).has("favorite"))
        assertFalse(Items.build("login", mapOf("title" to "Bank"), 400, old).has("favorite"))
        assertFalse(Items.inFilter(old, "favorites"))
        for (bad in listOf(listOf(Items.Custom("", "value")), listOf(Items.Custom("x".repeat(257), "")), List(65) { Items.Custom("n$it", "v") })) {
            try {
                Items.build("login", mapOf("title" to "T"), 1, null, bad)
                fail("accepted $bad")
            } catch (_: Items.Invalid) {
            }
        }
    }

    /** [FLD-9]: password_changed is set when the password changes, kept otherwise, dropped with the password. */
    @Test
    fun passwordChangedDate() {
        val a = Items.build("login", mapOf("title" to "T", "password" to "one"), 100, null)
        assertEquals(100L, a.getJSONObject("fields").getLong("password_changed"))
        val b = Items.build("login", mapOf("title" to "T2", "password" to "one"), 200, a)
        assertEquals(100L, b.getJSONObject("fields").getLong("password_changed"))
        val c = Items.build("login", mapOf("title" to "T2", "password" to "two"), 300, b)
        assertEquals(300L, c.getJSONObject("fields").getLong("password_changed"))
        val d = Items.build("login", mapOf("title" to "T2"), 400, c)
        assertFalse(d.getJSONObject("fields").has("password_changed"))
        val legacy = JSONObject(a.toString()).also { it.getJSONObject("fields").remove("password_changed") }
        assertFalse(Items.build("login", mapOf("title" to "T", "password" to "one"), 500, legacy).getJSONObject("fields").has("password_changed"))
    }

    /** [FLD-10]: a batch move writes only items whose place changes, and keeps their contents. */
    @Test
    fun batchMoveWritesOnlyChangedItems() {
        val folders = setOf("a", "b")
        val fields = JSONObject().put("title", "X").put("password", "p").put("conflict", JSONObject().put("of", "id").put("at", 2))
        val item = JSONObject().put("v", 1).put("type", "login").put("created", 1).put("modified", 2)
            .put("folder", "a").put("favorite", true).put("extra", 7).put("fields", fields)
        val moved = Items.moveTo(item, "b", folders, 9)!!
        assertEquals("b", moved.getString("folder"))
        assertEquals(9L, moved.getLong("modified"))
        assertEquals(1L, moved.getLong("created"))
        assertEquals(7, moved.getInt("extra"))
        assertFalse(moved.has("favorite"))
        assertEquals(fields.toString(), moved.getJSONObject("fields").toString())
        assertEquals("a", item.getString("folder")) // the original is not changed
        assertNull(Items.moveTo(item, "a", folders, 9))
        assertFalse(Items.moveTo(item, "", folders, 9)!!.has("folder"))
        val none = JSONObject(item.toString()).also { it.remove("folder") }
        assertNull(Items.moveTo(none, "", folders, 9))
        // A reference to a removed folder reads as none; moving out drops it.
        val stale = JSONObject(item.toString()).put("folder", "gone")
        assertFalse(Items.moveTo(stale, "", folders, 9)!!.has("folder"))
        assertEquals("a", Items.moveTo(stale, "a", folders, 9)!!.getString("folder"))
    }

    /** [FLD-10]: a batch move refuses a folder that is not in the body. */
    @Test
    fun batchMoveRefusesUnknownFolder() {
        val note = JSONObject().put("v", 1).put("type", "note").put("fields", JSONObject().put("title", "n"))
        assertThrows(Items.Invalid::class.java) { Items.moveTo(note, "gone", setOf("a"), 1) }
    }
}
