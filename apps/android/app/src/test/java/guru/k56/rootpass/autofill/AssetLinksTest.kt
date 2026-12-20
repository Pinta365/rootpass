package guru.k56.rootpass.autofill

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Digital Asset Links ([CLI-9], AR-P15): both the app's claim and the site's grant are needed. */
class AssetLinksTest {
    private val fp = "14:6D:E9:83:C5:73:06:50:D8:EE:B9:95:2F:34:FC:64:16:A0:83:42:E6:1D:BE:A8:8A:04:96:B2:3F:CF:44:E5"
    private val other = "AA:" + fp.substring(3)

    private fun site(pkg: String, relation: String, vararg fps: String) = """
        [{"relation": ["$relation"],
          "target": {"namespace": "android_app", "package_name": "$pkg",
                     "sha256_cert_fingerprints": [${fps.joinToString { "\"$it\"" }}]}}]
    """

    @Test
    fun claimsFromTheApp() {
        val claims = AssetLinks.claims(
            """[{"include": "https://www.npmjs.com/.well-known/assetlinks.json"},
                {"relation": ["delegate_permission/common.get_login_creds"], "target": {"namespace": "web", "site": "https://npmjs.com"}},
                {"include": "http://plain.example/.well-known/assetlinks.json"},
                {"include": "https://example.com/other.json"},
                {"target": {"namespace": "web", "site": "http://plain.example"}}]""",
        )
        assertEquals(listOf("https://www.npmjs.com", "https://npmjs.com"), claims)
        assertEquals(emptyList<String>(), AssetLinks.claims("not json"))
    }

    @Test
    fun grantsFromTheSite() {
        val rel = AssetLinks.RELATION
        assertTrue(AssetLinks.grants(site("com.npmjs", rel, fp), "com.npmjs", listOf(fp)))
        assertTrue(AssetLinks.grants(site("com.npmjs", rel, fp.lowercase()), "com.npmjs", listOf(fp)))
        // Another package, another certificate, another relation, or no signer: refused.
        assertFalse(AssetLinks.grants(site("com.evil", rel, fp), "com.npmjs", listOf(fp)))
        assertFalse(AssetLinks.grants(site("com.npmjs", rel, other), "com.npmjs", listOf(fp)))
        assertFalse(AssetLinks.grants(site("com.npmjs", "delegate_permission/common.handle_all_urls", fp), "com.npmjs", listOf(fp)))
        assertFalse(AssetLinks.grants(site("com.npmjs", rel, fp), "com.npmjs", emptyList()))
        // Every current signer must be listed.
        assertFalse(AssetLinks.grants(site("com.npmjs", rel, fp), "com.npmjs", listOf(fp, other)))
        assertTrue(AssetLinks.grants(site("com.npmjs", rel, fp, other), "com.npmjs", listOf(fp, other)))
        assertFalse(AssetLinks.grants("{}", "com.npmjs", listOf(fp)))
        assertEquals(fp.length, AssetLinks.fingerprint(ByteArray(3)).length)
    }

    /** The cache key is a file name: it must stay short for a long package name and several signers (review A7). */
    @Test
    fun cacheKeyFitsAFileName() {
        val pkg = "a." + "b".repeat(240)
        val key = AssetLinks.key(pkg, listOf(fp, other, fp))
        assertEquals(64, key.length)
        assertTrue(key.all { it in '0'..'9' || it in 'a'..'f' })
        assertFalse(key == AssetLinks.key(pkg, listOf(fp)))
    }
}
