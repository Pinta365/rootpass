package guru.k56.rootpass

import org.json.JSONArray
import org.json.JSONObject
import java.net.URI

/** A field of an item type ([FLD-2]); `secret` fields are hidden until revealed ([FLD-4]). */
data class FieldDef(
    val name: String,
    val label: String,
    val secret: Boolean = false,
    val generate: Boolean = false,
    val url: Boolean = false,
    val multiline: Boolean = false,
    val totp: Boolean = false,
    val pattern: Regex? = null,
    val hint: String = "",
)

data class TypeDef(val label: String, val fields: List<FieldDef>)

/**
 * Item types and fields (docs/ITEMS.md), the same as the extension's `items.js`. Pure functions on org.json values,
 * tested on the JVM in `ItemsTest`.
 */
object Items {
    private val PRIVATE_KEY = Regex("-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
    private val CERTIFICATE = Regex("-----BEGIN CERTIFICATE-----")

    val TYPES: Map<String, TypeDef> = linkedMapOf(
        "login" to TypeDef(
            "Login",
            listOf(
                FieldDef("username", "Username"),
                FieldDef("password", "Password", secret = true, generate = true),
                FieldDef("url", "Address", url = true),
                FieldDef("totp", "One-time code setup (otpauth:// or secret)", secret = true, totp = true),
            ),
        ),
        "note" to TypeDef("Note", emptyList()),
        "card" to TypeDef(
            "Card",
            listOf(
                FieldDef("holder", "Cardholder"),
                FieldDef("number", "Number", secret = true, pattern = Regex("^\\d{8,19}$"), hint = "8 to 19 digits"),
                FieldDef("expiry", "Expiry (MM/YY)", pattern = Regex("^(0[1-9]|1[0-2])/\\d{2}$"), hint = "MM/YY"),
                FieldDef("cvc", "CVC", secret = true, pattern = Regex("^\\d{3,4}$"), hint = "3 or 4 digits"),
                FieldDef("pin", "PIN", secret = true, pattern = Regex("^\\d{4,12}$"), hint = "4 to 12 digits"),
            ),
        ),
        "identity" to TypeDef(
            "Identity",
            listOf(
                FieldDef("name", "Name"),
                FieldDef("email", "Email"),
                FieldDef("phone", "Phone"),
                FieldDef("address", "Address", multiline = true),
                FieldDef("birthdate", "Birth date (YYYY-MM-DD)", pattern = Regex("^\\d{4}-\\d{2}-\\d{2}$"), hint = "YYYY-MM-DD"),
            ),
        ),
        "ssh_key" to TypeDef(
            "SSH key",
            listOf(
                FieldDef("public_key", "Public key", multiline = true, pattern = Regex("^\\s*(ssh|ecdsa|sk)-[\\w@.-]+ [A-Za-z0-9+/=]+"),
                    hint = "the one-line form, such as ssh-ed25519 AAAA…"),
                FieldDef("private_key", "Private key", secret = true, multiline = true, pattern = PRIVATE_KEY,
                    hint = "the whole block from -----BEGIN … PRIVATE KEY-----"),
                FieldDef("passphrase", "Passphrase", secret = true),
                FieldDef("fingerprint", "Fingerprint"),
            ),
        ),
        "pki_key" to TypeDef(
            "PKI key and certificate",
            listOf(
                FieldDef("certificate", "Certificate", multiline = true, pattern = CERTIFICATE, hint = "a PEM block from -----BEGIN CERTIFICATE-----"),
                FieldDef("chain", "Chain", multiline = true, pattern = CERTIFICATE, hint = "PEM certificates"),
                FieldDef("private_key", "Private key", secret = true, multiline = true, pattern = PRIVATE_KEY,
                    hint = "the whole block from -----BEGIN … PRIVATE KEY-----"),
                FieldDef("passphrase", "Passphrase", secret = true),
            ),
        ),
    )

    const val TITLE_MAX = 256

    /** At most this many addresses per login ([ITM-4], `item::URLS_LIMIT` in the core). */
    const val URLS_MAX = 32

    class Invalid(msg: String) : Exception(msg)

    /** The note field counts as secret only for notes ([FLD-2]). */
    fun noteIsSecret(type: String) = type == "note"

    fun fields(item: JSONObject?): JSONObject = item?.optJSONObject("fields") ?: JSONObject()

    fun title(item: JSONObject): String = fields(item).optString("title").ifEmpty { "(untitled)" }

    /** The address of a login as shown in the form, from its `urls` list ([ITM-4]). */
    fun firstUrl(fields: JSONObject): String =
        fields.optJSONArray("urls")?.optJSONObject(0)?.optString("url") ?: ""

    /** Every address of a login, in order ([ITM-4]). */
    fun allUrls(fields: JSONObject): List<String> {
        val a = fields.optJSONArray("urls") ?: return emptyList()
        return (0 until a.length()).mapNotNull { a.optJSONObject(it)?.optString("url")?.takeIf(String::isNotEmpty) }
    }

    /**
     * Every address of a login as written in the editor ([ITM-4]): its URL, or for a whole-site address (`match:
     * "site"`, https only) `*.` and the URL without `https://`, as in `*.example.com/`.
     */
    fun addressLines(fields: JSONObject): List<String> {
        val a = fields.optJSONArray("urls") ?: return emptyList()
        return (0 until a.length()).mapNotNull { i ->
            val o = a.optJSONObject(i) ?: return@mapNotNull null
            val url = o.optString("url").takeIf(String::isNotEmpty) ?: return@mapNotNull null
            if (o.optString("match") == "site" && url.startsWith("https://")) "*." + url.removePrefix("https://") else url
        }
    }

    private val ANY_SCHEME = Regex("^[A-Za-z][A-Za-z0-9+.-]*://")

    /**
     * One address line of the editor ([ITM-4]) as `(url, match)`. A line starting with `*.` (also after `https:`) is a
     * whole-site address: it fills on every host of its registrable domain, by the Public Suffix List the core ships,
     * and only over https. One whose host has no registrable domain of its own (an IP address, a public suffix such
     * as `github.io`) is refused. → [Invalid]
     */
    fun parseAddress(line: String, siteOf: (String) -> String? = { guru.k56.rootpass.core.siteOf(it) }): Pair<String, String> {
        val t = line.trim()
        val rest = when {
            t.startsWith("*.") -> t.substring(2)
            t.startsWith("https://*.", ignoreCase = true) -> "https://" + t.substring("https://*.".length)
            else -> return checkUrl(t) to "origin"
        }
        if (ANY_SCHEME.containsMatchIn(rest) && !rest.startsWith("https://", ignoreCase = true)) {
            throw Invalid("A whole-site address (*.) must be https.")
        }
        val url = checkUrl(rest)
        if (!url.startsWith("https://")) throw Invalid("A whole-site address (*.) must be https.")
        val origin = originOf(url) ?: throw Invalid("The address is not a valid URL.")
        if (siteOf(origin) == null) {
            throw Invalid("${origin.removePrefix("https://")} is not a site of its own (a public suffix or an IP address); write it without *.")
        }
        return url to "site"
    }

    /** Check an address for a login ([ITM-4]): absolute https, or http. Returns the normalized URL. */
    private val SCHEME = Regex("^[A-Za-z][A-Za-z0-9+.-]*:(//|[^0-9])")

    fun checkUrl(s: String): String {
        val t = s.trim()
        if (t.isEmpty()) throw Invalid("The address is empty.")
        // [ITM-4]: an address typed without a scheme ("npmjs.org") means https.
        val full = if (SCHEME.containsMatchIn(t)) t else "https://$t"
        val u = try {
            URI(full)
        } catch (_: Exception) {
            throw Invalid("The address is not a valid URL.")
        }
        val scheme = u.scheme?.lowercase()
        if (scheme != "https" && scheme != "http") throw Invalid("The address must start with https://.")
        if (u.rawUserInfo != null) throw Invalid("The address must not contain a user name or password.")
        val host = u.host?.lowercase() ?: throw Invalid("The address is not a valid URL.")
        val port = if (u.port == -1 || (scheme == "https" && u.port == 443) || (scheme == "http" && u.port == 80)) "" else ":${u.port}"
        val path = u.rawPath.ifEmpty { "/" }
        val query = u.rawQuery?.let { "?$it" } ?: ""
        val frag = u.rawFragment?.let { "#$it" } ?: ""
        return "$scheme://$host$port$path$query$frag"
    }

    /**
     * Build the item to save from form values. `previous` is the decrypted item when editing: its unknown fields and
     * `created` are kept ([FLD-1], [FLD-5]); a saved edit drops a conflict mark ([FLD-6]).
     */
    /** A custom field ([FLD-3]). */
    data class Custom(val name: String, val value: String, val secret: Boolean = false)

    /** Where an item is listed ([FLD-8]): a folder id from the body or empty. */
    data class Place(val folder: String)

    const val CUSTOM_MAX = 64
    const val CUSTOM_NAME_MAX = 256
    const val FOLDER_NAME_MAX = 64

    /** An item's custom fields as the editor shows them; entries that do not fit the schema are left out. */
    fun customFields(item: JSONObject?): List<Custom> {
        val c = item?.optJSONObject("fields")?.optJSONArray("custom") ?: return emptyList()
        return (0 until c.length()).mapNotNull { i ->
            val x = c.optJSONObject(i) ?: return@mapNotNull null
            val name = x.opt("name") as? String ?: return@mapNotNull null
            val value = x.opt("value") as? String ?: return@mapNotNull null
            Custom(name, value, x.opt("secret") == true)
        }
    }

    /** Check and normalize the editor's custom fields ([FLD-3]): rows without a name and value are dropped. */
    fun checkCustom(rows: List<Custom>): List<Custom> {
        val out = mutableListOf<Custom>()
        for (r in rows) {
            val name = r.name.trim()
            if (name.isEmpty() && r.value.isEmpty()) continue
            if (name.isEmpty()) throw Invalid("A custom field needs a name.")
            if (name.length > CUSTOM_NAME_MAX) throw Invalid("A custom field name is longer than $CUSTOM_NAME_MAX characters.")
            out.add(Custom(name, r.value, r.secret))
        }
        if (out.size > CUSTOM_MAX) throw Invalid("At most $CUSTOM_MAX custom fields.")
        return out
    }

    /**
     * Move an item to `folder` ("" for none) as part of a batch ([FLD-10]); `folders` are the body's folder ids.
     * Returns the item to write, or null when it is already there. Throws [Invalid] when the folder is not in the body.
     */
    fun moveTo(item: JSONObject, folder: String, folders: Set<String>, now: Long): JSONObject? {
        if (folder.isNotEmpty() && folder !in folders) throw Invalid("That folder no longer exists.")
        // A folder that is not in the body reads as none ([FLD-8]).
        val current = item.optString("folder").takeIf { it in folders } ?: ""
        if (current == folder && (folder.isNotEmpty() || !item.has("folder"))) return null
        val out = JSONObject(item.toString()).put("modified", now)
        out.remove("favorite") // [FLD-8]
        out.remove("folder")
        if (folder.isNotEmpty()) out.put("folder", folder)
        return out
    }

    /** Whether an item is in the list filter: null for all, or a folder id ([FLD-8]). */
    fun inFilter(item: JSONObject, filter: String?): Boolean = filter == null || item.optString("folder") == filter

    /**
     * Build the item to save from form values. `previous` is the decrypted item when editing: its unknown fields and
     * `created` are kept ([FLD-1], [FLD-5]). `custom`, if given, replaces the custom fields ([FLD-3]); `place`, if
     * given, sets `folder` ([FLD-8]); an old `favorite` flag is dropped. Throws [Invalid] with a user-facing message.
     */
    fun build(
        type: String,
        values: Map<String, String>,
        now: Long,
        previous: JSONObject?,
        custom: List<Custom>? = null,
        place: Place? = null,
    ): JSONObject {
        val def = TYPES[type] ?: throw Invalid("Unknown item type.")
        val title = (values["title"] ?: "").trim()
        if (title.isEmpty()) throw Invalid("A title is required.")
        if (title.length > TITLE_MAX) throw Invalid("The title is longer than $TITLE_MAX characters.")
        val known = setOf("title", "note", "urls") + def.fields.map { it.name } + (if (custom != null) setOf("custom") else emptySet())
        val fields = JSONObject()
        val prevFields = previous?.optJSONObject("fields")
        prevFields?.keyList()?.forEach { k -> if (k !in known && k != "conflict") fields.put(k, prevFields.get(k)) }
        fields.put("title", title)
        for (f in def.fields) {
            var v = values[f.name] ?: ""
            if (!f.secret && !f.multiline) v = v.trim()
            if (f.name == "number") v = v.replace(Regex("[\\s-]"), "")
            if (v.isEmpty()) continue
            if (f.pattern != null && !f.pattern.containsMatchIn(v)) throw Invalid("${f.label}: ${f.hint}.")
            if (f.url) {
                // [ITM-4]: one address per line, in order; a line starting with `*.` is a whole-site address.
                val urls = JSONArray()
                val seen = HashSet<String>()
                for (line in v.split('\n').map { it.trim() }.filter { it.isNotEmpty() }) {
                    val (url, match) = parseAddress(line)
                    if (!seen.add(url)) continue
                    urls.put(JSONObject().put("url", url).put("match", match))
                }
                if (urls.length() > URLS_MAX) throw Invalid("A login holds at most $URLS_MAX addresses.")
                if (urls.length() > 0) fields.put("urls", urls)
            } else {
                fields.put(f.name, v)
            }
        }
        if (custom != null) {
            val c = checkCustom(custom)
            if (c.isNotEmpty()) {
                val a = JSONArray()
                for (x in c) {
                    val o = JSONObject().put("name", x.name).put("value", x.value)
                    if (x.secret) o.put("secret", true)
                    a.put(o)
                }
                fields.put("custom", a)
            }
        }
        val note = values["note"] ?: ""
        if (note.isNotEmpty()) fields.put("note", note)
        // [FLD-9]: when the password last changed, for password health. An unchanged password keeps its date, or has
        // none and counts from `created`.
        fields.remove("password_changed")
        if (type == "login" && fields.optString("password").isNotEmpty()) {
            val was = prevFields?.opt("password_changed")
            if (prevFields?.optString("password") != fields.optString("password")) {
                fields.put("password_changed", now)
            } else if (was is Number && was.toDouble() == was.toLong().toDouble()) {
                fields.put("password_changed", was.toLong())
            }
        }
        val item = if (previous != null) JSONObject(previous.toString()) else JSONObject()
        item.put("v", 1).put("type", type).put("created", previous?.optLong("created", now) ?: now)
            .put("modified", now).put("fields", fields)
        item.remove("favorite") // [FLD-8]: an old favorite flag is ignored and dropped on save.
        if (place != null) {
            item.remove("folder")
            if (place.folder.isNotEmpty()) item.put("folder", place.folder)
        }
        return item
    }

    private fun hostOf(url: String): String? = try {
        URI(url).host
    } catch (_: Exception) {
        null
    }

    /** Whether an item matches a search string: title, username, email, name, holder and address hosts. */
    fun matches(item: JSONObject, q: String): Boolean {
        val needle = q.trim().lowercase()
        if (needle.isEmpty()) return true
        val f = fields(item)
        val hay = mutableListOf<String>()
        for (k in listOf("title", "username", "email", "name", "holder")) f.optString(k).takeIf { it.isNotEmpty() }?.let(hay::add)
        val urls = f.optJSONArray("urls")
        if (urls != null) for (i in 0 until urls.length()) urls.optJSONObject(i)?.optString("url")?.let(::hostOf)?.let(hay::add)
        return hay.any { it.lowercase().contains(needle) }
    }

    /** Sort order: by title. */
    val order: Comparator<JSONObject> = compareBy(String.CASE_INSENSITIVE_ORDER) { fields(it).optString("title") }

    /** A conflict copy of the losing version `item` of item `of` ([FLD-6], [CLI-8]). */
    fun conflictCopy(item: JSONObject, of: String): JSONObject {
        val copy = JSONObject(item.toString())
        val f = copy.optJSONObject("fields") ?: JSONObject()
        f.put("conflict", JSONObject().put("of", of).put("at", item.optLong("modified")))
        copy.put("fields", f)
        return copy
    }

    fun isConflict(item: JSONObject): Boolean = fields(item).optJSONObject("conflict") != null

    /** The origin of an http(s) URL (scheme, host and port, default ports dropped), or null. */
    fun originOf(url: String): String? = try {
        val u = URI(url.trim())
        val scheme = u.scheme?.lowercase()
        val host = u.host?.lowercase()
        if ((scheme != "https" && scheme != "http") || host.isNullOrEmpty()) {
            null
        } else {
            val port = if (u.port == -1 || (scheme == "https" && u.port == 443) || (scheme == "http" && u.port == 80)) "" else ":${u.port}"
            "$scheme://$host$port"
        }
    } catch (_: Exception) {
        null
    }

    /**
     * Whether a login may fill a page with origin `pageOrigin` ([ITM-4], [CLI-5]). `origin` matches scheme, host and
     * port exactly. `site` also matches any https page with the same registrable domain, by the Public Suffix List the
     * core ships (`siteOf`); for a host with no registrable domain it is treated as `origin`. With `exact`, every
     * address is compared as an origin (saving a login looks for the one of that very address). An http page matches
     * only an http address.
     */
    fun fillsOrigin(
        item: JSONObject,
        pageOrigin: String?,
        exact: Boolean = false,
        siteOf: (String) -> String? = { guru.k56.rootpass.core.siteOf(it) },
    ): Boolean {
        if (pageOrigin == null || item.optString("type") != "login") return false
        val urls = fields(item).optJSONArray("urls") ?: return false
        val pageSite by lazy { siteOf(pageOrigin) }
        for (i in 0 until urls.length()) {
            val o = urls.optJSONObject(i) ?: continue
            val origin = originOf(o.optString("url")) ?: continue
            if (origin == pageOrigin) return true
            if (!exact && o.optString("match") == "site" && pageSite != null && siteOf(origin) == pageSite) return true
        }
        return false
    }
}

/** Password generation from the platform CSPRNG with rejection sampling, so every character is uniform. */
object Generator {
    private const val LOWER = "abcdefghijkmnopqrstuvwxyz"
    private const val UPPER = "ABCDEFGHJKLMNPQRSTUVWXYZ"
    private const val DIGITS = "23456789"
    private const val SYMBOLS = "!#$%&*+-=?@_"

    fun password(length: Int = 20, random: java.security.SecureRandom = java.security.SecureRandom()): String {
        val alphabet = LOWER + UPPER + DIGITS + SYMBOLS
        val limit = 256 - (256 % alphabet.length)
        val out = StringBuilder()
        val buf = ByteArray(length * 2)
        while (out.length < length) {
            random.nextBytes(buf)
            for (b in buf) {
                val v = b.toInt() and 0xff
                if (v < limit && out.length < length) out.append(alphabet[v % alphabet.length])
            }
        }
        buf.fill(0)
        return out.toString()
    }
}
