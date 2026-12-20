package guru.k56.rootpass.autofill

import android.content.Context
import android.content.pm.PackageManager
import org.json.JSONArray
import org.json.JSONObject
import guru.k56.rootpass.Http
import guru.k56.rootpass.Items
import guru.k56.rootpass.Kv
import guru.k56.rootpass.now
import java.security.MessageDigest

/**
 * Digital Asset Links for apps ([CLI-9], AR-P15): an app is bound to a website only when both sides say so. The app
 * names the site in its manifest (`asset_statements`), and the site's `/.well-known/assetlinks.json` grants this
 * package, signed by its current certificate, `delegate_permission/common.get_login_creds`. Only sites the app itself
 * names are fetched, over https, without redirects and with a size limit; the answer is data, never code.
 */
object AssetLinks {
    const val RELATION = "delegate_permission/common.get_login_creds"
    private const val LIMIT = 64 * 1024
    private const val OK_TTL = 24 * 3600L
    private const val FAIL_TTL = 3600L
    private const val MAX_SITES = 8

    /** The https origins an app's `asset_statements` names: `include` URLs and `web` targets. Pure. */
    fun claims(statements: String): List<String> {
        val arr = try {
            JSONArray(statements.trim())
        } catch (_: Exception) {
            return emptyList()
        }
        val out = LinkedHashSet<String>()
        for (i in 0 until arr.length()) {
            val o = arr.optJSONObject(i) ?: continue
            o.optString("include").takeIf { it.isNotEmpty() }?.let { inc ->
                val origin = Items.originOf(inc)
                if (origin != null && origin.startsWith("https://") && inc.substringAfter(origin).startsWith("/.well-known/assetlinks.json")) {
                    out.add(origin)
                }
            }
            val t = o.optJSONObject("target")
            if (t != null && t.optString("namespace") == "web") {
                Items.originOf(t.optString("site"))?.takeIf { it.startsWith("https://") }?.let(out::add)
            }
        }
        return out.take(MAX_SITES)
    }

    /**
     * Whether a site's assetlinks.json grants `pkg` the login relation for every one of `certs` (SHA-256, upper-case
     * hex with colons, as the file writes them). Pure.
     */
    fun grants(assetlinks: String, pkg: String, certs: List<String>): Boolean {
        if (certs.isEmpty()) return false
        val arr = try {
            JSONArray(assetlinks.trim())
        } catch (_: Exception) {
            return false
        }
        val listed = HashSet<String>()
        for (i in 0 until arr.length()) {
            val o = arr.optJSONObject(i) ?: continue
            val rel = o.optJSONArray("relation") ?: continue
            if ((0 until rel.length()).none { rel.optString(it) == RELATION }) continue
            val t = o.optJSONObject("target") ?: continue
            if (t.optString("namespace") != "android_app" || t.optString("package_name") != pkg) continue
            val fps = t.optJSONArray("sha256_cert_fingerprints") ?: continue
            for (j in 0 until fps.length()) listed.add(fps.optString(j).uppercase())
        }
        return certs.all { it.uppercase() in listed }
    }

    /** SHA-256 of a certificate in the assetlinks form, `AB:CD:…`. */
    fun fingerprint(cert: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(cert).joinToString(":") { "%02X".format(it) }

    /** The current signers of an installed app (not its past ones): a site must grant every one. */
    fun currentSigners(context: Context, pkg: String): List<String> = try {
        val info = context.packageManager.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES).signingInfo
        when {
            info == null -> emptyList()
            info.hasMultipleSigners() -> info.apkContentsSigners.map { fingerprint(it.toByteArray()) }
            // The newest certificate of the rotation lineage is the last one in the history.
            else -> listOfNotNull(info.signingCertificateHistory.lastOrNull()?.let { fingerprint(it.toByteArray()) })
        }
    } catch (_: Exception) {
        emptyList()
    }

    /** The app's own `asset_statements` meta-data, resolved from its resources, or null. */
    private fun statements(context: Context, pkg: String): String? = try {
        val pm = context.packageManager
        val ai = pm.getApplicationInfo(pkg, PackageManager.GET_META_DATA)
        val id = ai.metaData?.getInt("asset_statements", 0) ?: 0
        if (id == 0) ai.metaData?.getString("asset_statements") else pm.getResourcesForApplication(ai).getString(id)
    } catch (_: Exception) {
        null
    }

    /**
     * The cache key: a SHA-256 of the package and its signers, because the key is a file name ([Db]) and a long
     * package name or two signers would pass the 255-byte limit (review A7).
     */
    internal fun key(pkg: String, certs: List<String>): String =
        java.security.MessageDigest.getInstance("SHA-256").digest("$pkg|${certs.joinToString(",")}".toByteArray())
            .joinToString("") { "%02x".format(it) }

    /** The verified origins from the cache, or null when unknown or expired. No network. */
    fun cached(db: Kv, context: Context, pkg: String): List<String>? {
        val certs = currentSigners(context, pkg)
        val o = db.get("assetlinks", key(pkg, certs))?.let(::JSONObject) ?: return null
        val ttl = if (o.getJSONArray("origins").length() > 0) OK_TTL else FAIL_TTL
        if (now() - o.optLong("at") > ttl) return null
        val a = o.getJSONArray("origins")
        return (0 until a.length()).map { a.getString(it) }
    }

    /** Check every site the app names and cache the result. Blocking network: call off the main thread. */
    fun verify(db: Kv, context: Context, pkg: String): List<String> {
        val certs = currentSigners(context, pkg)
        val out = mutableListOf<String>()
        if (certs.isNotEmpty()) {
            for (origin in claims(statements(context, pkg) ?: "")) {
                val ok = try {
                    grants(Http.call("$origin/.well-known/assetlinks.json", "GET", limit = LIMIT), pkg, certs)
                } catch (_: Exception) {
                    false
                }
                if (ok) out.add(origin)
            }
        }
        db.put("assetlinks", key(pkg, certs), JSONObject().put("at", now()).put("origins", JSONArray(out)).toString())
        return out
    }
}
