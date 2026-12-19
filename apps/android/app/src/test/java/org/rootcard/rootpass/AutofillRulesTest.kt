package org.rootcard.rootpass

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.rootcard.rootpass.autofill.TRUSTED_BROWSERS
import org.rootcard.rootpass.autofill.trustedBrowser
import org.rootcard.rootpass.autofill.webOrigin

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
}
