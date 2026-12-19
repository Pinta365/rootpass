package org.rootcard.rootpass.autofill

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
) {
    val ids: List<AutofillId> get() = fields.values.distinct()

    /** The item types this screen can take, logins first. */
    val types: List<String> get() = listOf("login", "card", "identity").filter { t -> fields.keys.any { it.type == t } }

    fun idsFor(type: String) = fields.filterKeys { it.type == type }.values.distinct()
}

/**
 * Browsers whose reported web domain rootpass trusts ([CLI-9]). Any app can put a web domain on its own views, so a
 * domain from another app is ignored: there the user picks a login in rootpass's own screen, which names the app.
 */
val TRUSTED_BROWSERS = setOf(
    "com.android.chrome", "com.chrome.beta", "com.chrome.dev", "com.chrome.canary", "org.chromium.chrome",
    "org.mozilla.firefox", "org.mozilla.firefox_beta", "org.mozilla.fenix", "org.mozilla.focus",
    "com.microsoft.emmx", "com.brave.browser", "com.sec.android.app.sbrowser", "com.vivaldi.browser",
    "com.duckduckgo.mobile.android", "com.opera.browser", "com.kiwibrowser.browser",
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

/**
 * Find the fields of a screen: the first field of each kind. On a login form (a password field), an email field
 * before it counts as the username, and the last unrecognised text field before it too.
 */
fun parse(structure: AssistStructure): Target? {
    val pkg = structure.activityComponent?.packageName ?: return null
    var domain: String? = null
    var scheme: String? = null
    val nodes = mutableListOf<AssistStructure.ViewNode>()
    fun walk(n: AssistStructure.ViewNode) {
        if (n.visibility != View.VISIBLE) return
        if (domain == null && !n.webDomain.isNullOrEmpty()) {
            domain = n.webDomain
            scheme = n.webScheme
        }
        if (isTextField(n)) nodes.add(n)
        for (i in 0 until n.childCount) walk(n.getChildAt(i))
    }
    for (i in 0 until structure.windowNodeCount) walk(structure.getWindowNodeAt(i).rootViewNode)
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
    return Target(pkg, webOrigin(pkg, scheme, domain), fields)
}

/**
 * The page's origin, only from a trusted browser ([CLI-9]). Without a reported scheme there is no origin, so an http
 * page is never taken for https ([CLI-5]).
 */
fun webOrigin(pkg: String, scheme: String?, domain: String?): String? {
    if (pkg !in TRUSTED_BROWSERS || domain.isNullOrEmpty() || scheme.isNullOrEmpty()) return null
    val s = scheme.lowercase()
    if (s != "https" && s != "http") return null
    return org.rootcard.rootpass.Items.originOf("$s://$domain")
}
