package org.rootcard.rootpass

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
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
}
