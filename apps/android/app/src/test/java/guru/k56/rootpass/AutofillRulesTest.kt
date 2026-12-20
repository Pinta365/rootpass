package guru.k56.rootpass

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import guru.k56.rootpass.autofill.TRUSTED_BROWSERS
import guru.k56.rootpass.autofill.trustedBrowser
import guru.k56.rootpass.autofill.webOrigin

/** [CLI-9]: a page origin only from a trusted browser that reports the scheme. */
class AutofillRulesTest {
    @Test
    fun originOnlyFromTrustedBrowsers() {
        assertEquals("https://example.com", webOrigin("com.android.chrome", "https", "example.com"))
        assertEquals("https://example.com:8443", webOrigin("org.mozilla.firefox", "HTTPS", "Example.com:8443"))
        assertEquals("http://example.com", webOrigin("com.android.chrome", "http", "example.com"))
        // Any app can report a web domain for its own views: ignored outside the list.
        assertNull(webOrigin("com.evil.app", "https", "bank.example"))
        // Without a scheme, an http page could pass for https ([CLI-5]): no origin.
        assertNull(webOrigin("com.android.chrome", null, "example.com"))
        assertNull(webOrigin("com.android.chrome", "javascript", "example.com"))
        assertNull(webOrigin("com.android.chrome", "https", ""))
    }

    @Test
    fun browsersArePinnedToTheirCertificates() {
        val cert = "a test certificate".toByteArray()
        val digest = java.security.MessageDigest.getInstance("SHA-256").digest(cert).joinToString("") { "%02x".format(it) }
        val list = mapOf("com.example.browser" to setOf(digest))
        assertTrue(trustedBrowser("com.example.browser", listOf(byteArrayOf(1), cert), list))
        // The right name with another signer (a sideloaded look-alike), no signer, or an unlisted name: not trusted.
        assertFalse(trustedBrowser("com.example.browser", listOf(byteArrayOf(1)), list))
        assertFalse(trustedBrowser("com.example.browser", emptyList(), list))
        assertFalse(trustedBrowser("com.other", listOf(cert), list))
        assertFalse(trustedBrowser("com.android.chrome", listOf(cert)))
        // Every pin is a SHA-256 digest in lower-case hex.
        assertTrue(TRUSTED_BROWSERS.values.flatten().all { Regex("^[0-9a-f]{64}$").matches(it) })
    }

    /**
     * [CLI-9], T-P21: no pin is a key that anyone can sign with. Google's list also carries `userdebug` entries, the
     * keys of development builds; the AOSP test certificates (build/target/product/security) have published private
     * keys, so an app signed with one could take a listed browser's name. A regression test: the list once pinned the
     * platform test key for Samsung Internet, and a userdebug key for Chrome and Chromium.
     */
    @Test
    fun noTestKeyIsPinned() {
        val aospTestKeys = setOf(
            "c8a2e9bccf597c2fb6dc66bee293fc13f2fc47ec77bc6b2b0d52c11f51192ab8", // platform
            "a40da80a59d170caa950cf15c18c454d47a39b26989d8b640ecd745ba71bf5dc", // testkey
            "28bbfe4a7b97e74681dc55c2fbb6ccb8d6c74963733f6af6ae74d8c3a6e879fd", // shared
            "465983f7791f2abeb43ea2cbdc7f21a8260b72bc08a55c839fc1a43bc741a81e", // media
            "e1dbadce60dc080d15b58a014b0dcf9400e24de23fa00b287a5a982bfebda2ee", // networkstack
        )
        val userdebug = setOf("1975b2f17177bc89a5dff31f9e64a6cae281a53dc1d1d59b1d147fe1c82afa00")
        val pinned = TRUSTED_BROWSERS.values.flatten().toSet()
        assertTrue(pinned.intersect(aospTestKeys + userdebug).isEmpty())
        // Every listed browser still has a pin.
        assertTrue(TRUSTED_BROWSERS.values.none { it.isEmpty() })
    }
}
