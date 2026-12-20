package guru.k56.rootpass.autofill

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * Which document a browser's fields belong to, and which ones rootpass fills ([CLI-9], [CLI-5], review A3). Before the
 * fix the origin was the first node's domain and the fields came from the whole tree, so a login of the page could go
 * into another origin's frame.
 */
class FramesTest {
    private class N(
        val name: String,
        val doc: String? = null,
        val field: Boolean = false,
        val visible: Boolean = true,
        val focused: Boolean = false,
        vararg val kids: N,
    )

    private fun walk(vararg roots: N) = walkDocuments(roots.toList(), { it.kids.toList() }, { it.visible }, { it.field }, { it.doc })

    private fun fill(vararg roots: N): Pair<String?, List<String>> =
        browserFields(walk(*roots)) { it.focused }.let { (doc, found) -> doc to found.map { it.node.name } }

    private val a = "https|a.example"
    private val b = "https|b.example"

    @Test
    fun oneOrigin() {
        val tree = N("root", a, false, true, false, N("user", field = true), N("pass", field = true))
        assertEquals(a to listOf("user", "pass"), fill(tree))
        assertEquals(listOf(a, a), walk(tree).fields.map { it.doc })
    }

    @Test
    fun crossOriginFrameAfterThePagesForm() {
        // Chrome-like: the page's node holds its frames.
        val tree = N(
            "root", a, false, true, false,
            N("user", field = true),
            N("frame", b, false, true, false, N("framePass", field = true)),
        )
        assertEquals(a to listOf("user"), fill(tree))
    }

    @Test
    fun crossOriginFrameFirst() {
        val tree = N(
            "root", a, false, true, false,
            N("frame", b, false, true, false, N("framePass", field = true)),
            N("user", field = true),
            N("pass", field = true),
        )
        assertEquals(a to listOf("user", "pass"), fill(tree))
    }

    @Test
    fun hiddenFieldOfThePageAndAVisibleFrameSideBySide() {
        // GeckoView-like: no domain on the root, each document's nodes side by side. The page cannot be told, so
        // nothing is matched by origin and one fill stays in one document.
        val tree = N(
            "root", null, false, true, false,
            N("pageForm", a, false, true, false, N("user", field = true), N("hiddenPass", field = true, visible = false)),
            N("frameForm", b, false, true, false, N("framePass", field = true)),
        )
        val (doc, fields) = fill(tree)
        assertNull(doc)
        assertEquals(listOf("user"), fields)
    }

    @Test
    fun sideBySideFollowsTheFocusedField() {
        val tree = N(
            "root", null, false, true, false,
            N("pageForm", a, false, true, false, N("user", field = true)),
            N("frameForm", b, false, true, false, N("framePass", field = true, focused = true)),
        )
        assertEquals(null to listOf("framePass"), fill(tree))
    }

    @Test
    fun hiddenDocumentStillCounts() {
        // A hidden form of another origin beside the page's: two documents, the page cannot be told.
        val tree = N(
            "root", null, false, true, false,
            N("hidden", a, false, false, false, N("x", field = true)),
            N("visible", b, false, true, false, N("pass", field = true)),
        )
        assertEquals(null to listOf("pass"), fill(tree))
    }

    @Test
    fun fieldsOutsideAnyDocumentAreNotFilledInABrowser() {
        val ui = N("urlbar", field = true)
        val page = N("page", a, false, true, false, N("pass", field = true))
        assertEquals(a to listOf("pass"), fill(N("root", null, false, true, false, ui, page)))
    }

    /** Cards and identities only on a known https page in a browser (review A4). */
    @Test
    fun cardsAndIdentitiesOnlyOnHttps() {
        val fields = linkedMapOf(Kind.USERNAME to 1, Kind.PASSWORD to 2, Kind.CC_NUMBER to 3, Kind.EMAIL to 4)
        assertEquals(fields, browserKinds(fields, "https://a.example"))
        val loginsOnly = mapOf(Kind.USERNAME to 1, Kind.PASSWORD to 2)
        assertEquals(loginsOnly, browserKinds(fields, "http://a.example"))
        assertEquals(loginsOnly, browserKinds(fields, null))
        assertEquals(emptyMap<Kind, Int>(), browserKinds(mapOf(Kind.CC_NUMBER to 3), "http://a.example"))
    }

    @Test
    fun cardsAndIdentitiesInAnAppOnlyThroughThePicker() {
        // [CLI-9], review A4: a page with a known origin is offered every type by name; an app only logins.
        val all = listOf("login", "card", "identity")
        assertEquals(all, suggestedTypes(all, "https://a.example"))
        assertEquals(listOf("login"), suggestedTypes(all, null))
        assertEquals(emptyList<String>(), suggestedTypes(listOf("card", "identity"), null))
    }
}
