package guru.k56.rootpass

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import guru.k56.rootpass.core.CoreException
import guru.k56.rootpass.core.Device
import guru.k56.rootpass.core.Store
import guru.k56.rootpass.core.seedCacheOpen
import guru.k56.rootpass.core.seedCacheSeal
import guru.k56.rootpass.core.seedGenerate
import guru.k56.rootpass.core.importParse
import guru.k56.rootpass.core.exportPlain
import java.io.File

/**
 * The generated Kotlin binding against the core built for the host: bytes, strings, objects and error codes cross the
 * boundary as the app uses them. Skipped when the host library is not built.
 */
class CoreBindingTest {
    private fun hostLib() = File(System.getProperty("jna.library.path") ?: "", "librootpass_ffi.so").exists()

    /** Regression: the app once hard-coded "v1" and every rootcard home answered `unknown_account`. */
    @Test
    fun rootcardApiVersionComesFromTheCore() {
        assumeTrue(hostLib())
        assertEquals("v0", RootcardSession.API_VERSION)
    }

    @Test
    fun storeRoundTripAndErrors() {
        assumeTrue(hostLib())
        val r = seedGenerate()
        val d = ByteArray(32) { 3 }
        val account = "MSWAQRX4DSKWMQ503P8J2NYWB34Q9BT7VJDDPN9NMX72A2NWJ36G"
        val dev = Device.create(r, d, account)
        val id = dev.id()
        val sealed = seedCacheSeal(d, account, id, r)
        assertEquals(r.toList(), seedCacheOpen(d, account, id, sealed).toList())
        val store = Store.create(account, "Personal", dev, "Phone", false, ByteArray(0), 1_800_000_000)
        val item = JSONObject().put("v", 1).put("type", "login").put("created", 1).put("modified", 1)
            .put("fields", JSONObject().put("title", "Ex").put("password", "pw"))
        val rec = store.putItem(ByteArray(0), item.toString())
        val head = store.commit()!!
        assertTrue(JSONObject(store.read(rec)).getJSONObject("fields").getString("title") == "Ex")
        val again = Store.open(head, Device.derive(r, d, account, id))
        assertEquals(store.head(), again.head())
        assertEquals(canon("{\"b\":1,\"a\":2}"), "{\"a\":2,\"b\":1}")
        val e = runCatching { Store.open(head, Device.create(r, ByteArray(32) { 4 }, account)) }.exceptionOrNull()
        assertTrue(e is CoreException)
        assertEquals("not_enrolled", e!!.message)
        store.erase()
        assertEquals("closed", runCatching { store.head() }.exceptionOrNull()?.message)
    }

    @Test
    fun totpRfc6238WithJavaxMac() {
        assumeTrue(hostLib())
        // RFC 6238 Appendix B: the three algorithms at T = 59 and 1111111109.
        val seeds = mapOf(
            "SHA1" to "12345678901234567890",
            "SHA256" to "12345678901234567890123456789012",
            "SHA512" to "1234567890123456789012345678901234567890123456789012345678901234",
        )
        val codes = mapOf(
            59L to mapOf("SHA1" to "94287082", "SHA256" to "46119246", "SHA512" to "90693936"),
            1111111109L to mapOf("SHA1" to "07081804", "SHA256" to "68084774", "SHA512" to "25091201"),
        )
        for ((t, byAlg) in codes) for ((alg, code) in byAlg) {
            val secret = base32(seeds.getValue(alg).toByteArray())
            val uri = Totp.normalize("otpauth://totp/RFC:test?secret=$secret&algorithm=$alg&digits=8")
            assertEquals("$alg at $t", code, Totp.code(uri, t).code)
        }
        assertEquals(29, Totp.code(Totp.normalize("JBSWY3DPEHPK3PXP"), 61).remaining)
    }

    private fun base32(b: ByteArray): String {
        val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
        val out = StringBuilder()
        var buf = 0
        var bits = 0
        for (x in b) {
            buf = (buf shl 8) or (x.toInt() and 0xff)
            bits += 8
            while (bits >= 5) {
                out.append(alphabet[(buf shr (bits - 5)) and 31])
                bits -= 5
            }
        }
        if (bits > 0) out.append(alphabet[(buf shl (5 - bits)) and 31])
        return out.toString()
    }

    /** [EXP-4]: an import parsed in the core, as the Settings screen uses it. */
    @Test
    fun importParsesInTheCore() {
        assumeTrue(hostLib())
        val csv = "name,url,username,password\nExample,https://example.com/,me,pw\n".toByteArray()
        val o = JSONObject(importParse(csv, 1_800_000_000))
        assertEquals("chrome-csv", o.getString("format"))
        assertEquals(1, o.getJSONArray("items").length())
        val e = runCatching { importParse("nope".toByteArray(), 1_800_000_000) }.exceptionOrNull()
        assertTrue(e is CoreException && e.code() == "bad_import")
    }

    /** [EXP-7]: the plaintext export the Settings screen writes, read back by the import. */
    @Test
    fun plaintextExportRoundTrip() {
        assumeTrue(hostLib())
        val item = Items.build("login", mapOf("title" to "Example", "username" to "me", "password" to "pw", "url" to "example.com"), 100, null)
        val out = exportPlain("[$item]", "{}", "bitwarden-json")
        assertEquals(1u, out.items)
        val back = JSONObject(importParse(out.bytes, 1_800_000_000))
        assertEquals("bitwarden-json", back.getString("format"))
        assertEquals("pw", back.getJSONArray("items").getJSONObject(0).getJSONObject("fields").getString("password"))
    }
}
