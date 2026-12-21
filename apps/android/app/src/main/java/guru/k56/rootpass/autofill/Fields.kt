package guru.k56.rootpass.autofill

import android.app.assist.AssistStructure
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId

/** The kinds of field rootpass fills, and the item type and field each comes from (docs/ITEMS.md). */
enum class Kind(val type: String) {
    USERNAME("login"), PASSWORD("login"), OTP("login"),
    CC_NAME("card"), CC_NUMBER("card"), CC_EXP("card"), CC_EXP_MONTH("card"), CC_EXP_YEAR("card"), CC_CSC("card"),
    NAME("identity"), EMAIL("identity"), PHONE("identity"), ADDRESS("identity"), BIRTHDATE("identity"),
}

/**
 * What a fill request is about: the fields of the screen by kind, and where they are. `webOrigin` is set only for a
 * page in a browser rootpass trusts to report it ([CLI-9]); for any other app it is null and only `packageName` is
 * known.
 */
data class Target(
    val packageName: String,
    val webOrigin: String?,
    val fields: Map<Kind, AutofillId>,
    /** A trusted browser: without `webOrigin` it is still not an app, so no Digital Asset Links for it. */
    val browser: Boolean = false,
) {
    val ids: List<AutofillId> get() = fields.values.distinct()

    /** The item types this screen can take, logins first. */
    val types: List<String> get() = listOf("login", "card", "identity").filter { t -> fields.keys.any { it.type == t } }

    fun idsFor(type: String) = fields.filterKeys { it.type == type }.values.distinct()

    /** The types offered by name in the suggestion list ([CLI-9]); see [suggestedTypes]. */
    val suggested: List<String> get() = suggestedTypes(types, webOrigin)
}

/**
 * The item types suggested by name for a screen ([CLI-9], review A4). On a trusted browser's page with a known origin,
 * every type it shows; in any other app only logins, which are matched by Digital Asset Links. Cards and identities in
 * an app are picked in rootpass's own screen, which names the app that receives them, never by one tap on a suggestion.
 */
internal fun suggestedTypes(types: List<String>, webOrigin: String?): List<String> =
    if (webOrigin != null) types else types.filter { it == "login" }

/**
 * Browsers whose reported web domain rootpass trusts ([CLI-9]), each with the SHA-256 digests of the signing
 * certificates it may carry. Any app can put a web domain on its own views, so a domain is used only from one of these
 * packages, and only when the installed package is signed by one of its certificates: a sideloaded app that takes a
 * listed name is not trusted. The digests are from Google's list of privileged browsers for Credential Manager
 * (www.gstatic.com/gpm-passkeys-privileged-apps/apps.json), copied into the app; nothing is fetched at run time.
 * Only the entries that list marks `"build": "release"` are copied. Its `userdebug` entries are keys of development
 * builds, among them AOSP's published test keys, which anyone can sign with: they must never be pinned here.
 */
val TRUSTED_BROWSERS: Map<String, Set<String>> = mapOf(
    "com.android.chrome" to setOf("f0fd6c5b410f25cb25c3b53346c8972fae30f8ee7411df910480ad6b2d60db83"),
    "com.chrome.beta" to setOf("da633d34b69e63ae2103b49d53ce052fc5f7f3c53aab94fdc2a208bdfd14249c", "3d7a1223019aa39d9ea0e3436ab7c0896bfb4fb679f4de5fe7c23f326c8f994a"),
    "com.chrome.dev" to setOf("9044ee5fee4bbc5e21dd44665431c4eb1f1f71a32716a0bc927bcbb39233cabf", "3d7a1223019aa39d9ea0e3436ab7c0896bfb4fb679f4de5fe7c23f326c8f994a"),
    "com.chrome.canary" to setOf("2019dfa1fb23efbf70c5bcd1443c5beab04f3f2ff4366e9ac1e3457639a24cfc"),
    "org.chromium.chrome" to setOf("c6adb8b83c6d4c17d292afde56fd488a51d316ff8f2c11c5410223bff8a7dbb3"),
    "org.mozilla.firefox" to setOf("a78b62a5165b4494b2fead9e76a280d22d937fee6251aece599446b2ea319b04"),
    "org.mozilla.firefox_beta" to setOf("a78b62a5165b4494b2fead9e76a280d22d937fee6251aece599446b2ea319b04"),
    "org.mozilla.fenix" to setOf("5004779088e7f988d5bc5cc5f8798febf4f8cd084a1b2a46efd4c8ee4aeaf211"),
    "org.mozilla.focus" to setOf("6203a473be36d64ee37f87fa500edbc79eab930610ab9b9fa4ca7d5c1f1b4ffc"),
    "com.microsoft.emmx" to setOf("01e1999710a82c2749b4d50c445dc85d670b6136089d0a766a73827c82a1eac9"),
    "com.brave.browser" to setOf("9c2db70513515fdbfbbc585b3edf3d7123d4dc67c94ffd306361c1d79bbf18ac"),
    "com.sec.android.app.sbrowser" to setOf("34df0e7a9f1cf1892e45c056b4973cd81ccf148a4050d11aea4ac5a65f900a42"),
    "com.vivaldi.browser" to setOf("e8a78544655ba8c09817f732768f5689b1662ec4b2bc5a0bc0ec138d33ca3d1e"),
    "com.duckduckgo.mobile.android" to setOf("bb7bb31c573c46a1da7fc5c528a6acf432108456feec50810c7f33694eb3d2d4"),
    "app.vanadium.browser" to setOf("c6adb8b83c6d4c17d292afde56fd488a51d316ff8f2c11c5410223bff8a7dbb3"),
)

private fun AssistStructure.ViewNode.htmlAttr(name: String): String? =
    htmlInfo?.attributes?.firstOrNull { it.first.equals(name, ignoreCase = true) }?.second?.lowercase()

private fun AssistStructure.ViewNode.words(): String =
    listOfNotNull(idEntry, hint, htmlAttr("name"), htmlAttr("id"), htmlAttr("placeholder"), htmlAttr("aria-label"))
        .joinToString(" ").lowercase()

/** Android autofill hints and HTML `autocomplete` tokens, by kind. */
private val HINTS: Map<String, Kind> = mapOf(
    View.AUTOFILL_HINT_USERNAME to Kind.USERNAME,
    "username" to Kind.USERNAME,
    View.AUTOFILL_HINT_PASSWORD to Kind.PASSWORD,
    "current-password" to Kind.PASSWORD,
    "new-password" to Kind.PASSWORD,
    "one-time-code" to Kind.OTP,
    "smsotpcode" to Kind.OTP,
    "2faappotpcode" to Kind.OTP,
    View.AUTOFILL_HINT_CREDIT_CARD_NUMBER to Kind.CC_NUMBER,
    "cc-number" to Kind.CC_NUMBER,
    View.AUTOFILL_HINT_CREDIT_CARD_EXPIRATION_DATE to Kind.CC_EXP,
    "cc-exp" to Kind.CC_EXP,
    View.AUTOFILL_HINT_CREDIT_CARD_EXPIRATION_MONTH to Kind.CC_EXP_MONTH,
    "cc-exp-month" to Kind.CC_EXP_MONTH,
    View.AUTOFILL_HINT_CREDIT_CARD_EXPIRATION_YEAR to Kind.CC_EXP_YEAR,
    "cc-exp-year" to Kind.CC_EXP_YEAR,
    View.AUTOFILL_HINT_CREDIT_CARD_SECURITY_CODE to Kind.CC_CSC,
    "cc-csc" to Kind.CC_CSC,
    "cc-name" to Kind.CC_NAME,
    View.AUTOFILL_HINT_NAME to Kind.NAME,
    "name" to Kind.NAME,
    View.AUTOFILL_HINT_EMAIL_ADDRESS to Kind.EMAIL,
    "email" to Kind.EMAIL,
    View.AUTOFILL_HINT_PHONE to Kind.PHONE,
    "tel" to Kind.PHONE,
    View.AUTOFILL_HINT_POSTAL_ADDRESS to Kind.ADDRESS,
    "street-address" to Kind.ADDRESS,
    "birthdatefull" to Kind.BIRTHDATE,
    "bday" to Kind.BIRTHDATE,
).mapKeys { it.key.lowercase() }

/** Words in ids, names and hints, by kind, for fields without hints. Checked in this order. */
private val WORDS: List<Pair<Kind, List<String>>> = listOf(
    Kind.OTP to listOf("otp", "totp", "2fa", "one-time", "onetime", "verification", "authenticator", "engångskod"),
    Kind.CC_NUMBER to listOf("cardnumber", "card_number", "card-number", "ccnum", "cc-number", "kortnummer"),
    Kind.CC_CSC to listOf("cvc", "cvv", "csc", "securitycode", "security_code"),
    Kind.CC_EXP to listOf("expiry", "expiration", "exp-date", "expdate", "giltig"),
    Kind.CC_NAME to listOf("cardholder", "card_holder", "ccname", "nameoncard", "kortinnehavare"),
    Kind.EMAIL to listOf("email", "e-mail", "epost", "e-post"),
    Kind.USERNAME to listOf("user", "login", "account", "anv"),
    Kind.PHONE to listOf("phone", "mobile", "telefon", "tel"),
)

internal fun kindOf(n: AssistStructure.ViewNode): Kind? {
    for (h in n.autofillHints.orEmpty()) HINTS[h.lowercase()]?.let { return it }
    for (tok in (n.htmlAttr("autocomplete") ?: "").split(' ')) HINTS[tok]?.let { return it }
    if (n.htmlAttr("type") == "password") return Kind.PASSWORD
    if (n.htmlAttr("type") == "email") return Kind.EMAIL
    if (n.htmlAttr("type") == "tel") return Kind.PHONE
    val cls = n.inputType and InputType.TYPE_MASK_CLASS
    val variation = n.inputType and InputType.TYPE_MASK_VARIATION
    if (cls == InputType.TYPE_CLASS_TEXT && variation in setOf(
            InputType.TYPE_TEXT_VARIATION_PASSWORD, InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD, InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD,
        )) return Kind.PASSWORD
    if (cls == InputType.TYPE_CLASS_NUMBER && variation == InputType.TYPE_NUMBER_VARIATION_PASSWORD) return Kind.PASSWORD
    if (cls == InputType.TYPE_CLASS_TEXT && variation in setOf(
            InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS, InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS,
        )) return Kind.EMAIL
    if (cls == InputType.TYPE_CLASS_PHONE) return Kind.PHONE
    val w = n.words()
    if (w.contains("pass") || w.contains("lösen")) return Kind.PASSWORD
    for ((k, words) in WORDS) if (words.any { w.contains(it) }) return k
    return null
}

private fun isTextField(n: AssistStructure.ViewNode) =
    n.autofillId != null && n.autofillType == View.AUTOFILL_TYPE_TEXT && n.visibility == View.VISIBLE && n.isEnabled

/** A text field found in a structure, and the document it belongs to: the web domain of the nearest node, itself or
 * an ancestor, that reports one, as "scheme|domain" (null outside any web document). */
internal class Found<N>(val node: N, val doc: String?)

/**
 * The text fields of a structure and the page's document, if it can be told ([CLI-9], review A3). A browser reports
 * the forms of every frame under one tree, each node with the domain of its own document, so the domain of the first
 * node is not the page's. The page is the document of the outermost node that reports a domain, when every other
 * such node is inside it (frames nest under the page), or the only document there is. Otherwise (two documents side
 * by side, e.g. the page's own nodes report none) it cannot be told and `page` is null. Hidden nodes count as
 * documents but never as fields.
 */
internal class Walked<N>(val fields: List<Found<N>>, val page: String?)

internal fun <N> walkDocuments(
    roots: List<N>,
    children: (N) -> List<N>,
    visible: (N) -> Boolean,
    isField: (N) -> Boolean,
    docOf: (N) -> String?,
): Walked<N> {
    val fields = mutableListOf<Found<N>>()
    val docs = linkedSetOf<String>()
    var outer: String? = null
    var outerOpen = false
    var outside = 0 // nodes with a document that are not inside the outermost one
    fun walk(n: N, inherited: String?, shown: Boolean) {
        val own = docOf(n)
        var opened = false
        if (own != null) {
            docs.add(own)
            if (outer == null) {
                outer = own
                outerOpen = true
                opened = true
            } else if (!outerOpen) {
                outside++
            }
        }
        val doc = own ?: inherited
        val isShown = shown && visible(n)
        if (isShown && isField(n)) fields.add(Found(n, doc))
        for (c in children(n)) walk(c, doc, isShown)
        if (opened) outerOpen = false
    }
    for (r in roots) walk(r, null, true)
    val page = when {
        docs.size == 1 -> docs.first()
        outer != null && outside == 0 -> outer
        else -> null
    }
    return Walked(fields, page)
}

/**
 * The fields rootpass may fill for a trusted browser, and the document it matches logins by ([CLI-9], [CLI-5]): when
 * the page is known, only the fields of the page's document (top frame or same-origin frame), never a field of
 * another frame. When it is not, no document (logins are then not matched by origin) and only the fields of the
 * focused field's document, or of the first field's, so that one fill never spans two documents.
 */
internal fun <N> browserFields(walked: Walked<N>, focused: (N) -> Boolean): Pair<String?, List<Found<N>>> {
    walked.page?.let { page -> return page to walked.fields.filter { it.doc == page } }
    val doc = (walked.fields.firstOrNull { focused(it.node) } ?: walked.fields.firstOrNull())?.doc
    return null to walked.fields.filter { it.doc == doc }
}

/**
 * Find the fields of a screen: the first field of each kind. On a login form (a password field), an email field
 * before it counts as the username, and the last unrecognised text field before it too. For a trusted browser the
 * fields and the origin come from one document ([browserFields]); for any other app there is no origin.
 */
fun parse(structure: AssistStructure, signers: (String) -> List<ByteArray>): Target? {
    val pkg = structure.activityComponent?.packageName ?: return null
    val walked = walkDocuments(
        roots = (0 until structure.windowNodeCount).map { structure.getWindowNodeAt(it).rootViewNode },
        children = { n -> (0 until n.childCount).map { n.getChildAt(it) } },
        visible = { it.visibility == View.VISIBLE },
        isField = ::isTextField,
        docOf = { n -> n.webDomain?.takeIf { it.isNotEmpty() }?.let { "${n.webScheme.orEmpty()}|$it" } },
    )
    val trusted = walked.fields.isNotEmpty() && trustedBrowser(pkg, signers(pkg))
    val (doc, found) = if (trusted) browserFields(walked) { it.isFocused } else null to walked.fields
    val nodes = found.map { it.node }
    val kinds = nodes.map { it to kindOf(it) }
    val fields = linkedMapOf<Kind, AutofillId>()
    for ((n, k) in kinds) if (k != null && k !in fields) fields[k] = n.autofillId!!
    val pw = kinds.indexOfFirst { it.second == Kind.PASSWORD }
    if (pw >= 0 && Kind.USERNAME !in fields) {
        val before = kinds.subList(0, pw)
        val user = before.lastOrNull { it.second == Kind.EMAIL } ?: before.lastOrNull { it.second == null }
        user?.let { fields[Kind.USERNAME] = it.first.autofillId!! }
    }
    // A lone email field on a login screen (first step of a two-step sign-in) is a username too.
    if (pw < 0 && Kind.USERNAME !in fields && fields.keys == setOf(Kind.EMAIL)) fields[Kind.USERNAME] = fields.getValue(Kind.EMAIL)
    if (fields.isEmpty()) return null
    val origin = doc?.let { webOrigin(pkg, it.substringBefore('|'), it.substringAfter('|')) }
    val allowed = if (trusted) browserKinds(fields, origin) else fields
    if (allowed.isEmpty()) return null
    return Target(pkg, origin, allowed, browser = trusted)
}

/**
 * In a trusted browser, cards and identities only on an `https` page whose origin is known ([CLI-9], [CLI-10], review
 * A4); logins keep their own rule (matched by origin).
 */
internal fun <V> browserKinds(fields: Map<Kind, V>, origin: String?): Map<Kind, V> =
    if (origin?.startsWith("https://") == true) fields else fields.filterKeys { it.type == "login" }

/** Whether `pkg` is a listed browser signed by one of its certificates (`signers`: DER certificates) ([CLI-9]). */
fun trustedBrowser(pkg: String, signers: List<ByteArray>, list: Map<String, Set<String>> = TRUSTED_BROWSERS): Boolean {
    val pins = list[pkg] ?: return false
    val md = java.security.MessageDigest.getInstance("SHA-256")
    return signers.isNotEmpty() && signers.any { cert -> md.digest(cert).joinToString("") { "%02x".format(it) } in pins }
}

/** The signing certificates of an installed package (the current signers, with rotation history), or none. */
fun installedSigners(context: android.content.Context, pkg: String): List<ByteArray> = try {
    val info = context.packageManager.getPackageInfo(pkg, android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES).signingInfo
    when {
        info == null -> emptyList()
        info.hasMultipleSigners() -> info.apkContentsSigners.map { it.toByteArray() }
        else -> info.signingCertificateHistory.map { it.toByteArray() }
    }
} catch (_: Exception) {
    emptyList()
}

/**
 * The page's origin from what a trusted browser reported ([CLI-9]); `parse` checks the browser's signature first.
 * Without a reported scheme there is no origin, so an http
 * page is never taken for https ([CLI-5]).
 */
fun webOrigin(pkg: String, scheme: String?, domain: String?): String? {
    if (pkg !in TRUSTED_BROWSERS || domain.isNullOrEmpty() || scheme.isNullOrEmpty()) return null
    val s = scheme.lowercase()
    if (s != "https" && s != "http") return null
    return guru.k56.rootpass.Items.originOf("$s://$domain")
}
