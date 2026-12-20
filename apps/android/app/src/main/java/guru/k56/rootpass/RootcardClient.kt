package guru.k56.rootpass

import org.json.JSONArray
import org.json.JSONObject
import guru.k56.rootpass.core.Rootcard
import guru.k56.rootpass.core.rootcardApiVersion
import java.net.URLEncoder

/**
 * The rootcard side of rootpass ([RC-2], [RC-3]), like the extension's `rootcard-client.js`: sign in at the identity's
 * home with the rootcard password, read `R` from the private data, and store a new `R` with a data update. The core
 * verifies the log, derives the lock secrets and signs; this class only moves JSON. Call [close] as soon as `R` is
 * read or written ([RC-7]).
 */
class RootcardSession private constructor(
    private val rc: Rootcard,
    override val account: String,
    val home: String,
    private val token: String,
    /** The hash of the identity's current rootcard instance ([RC-6]). */
    val instance: String,
) : AccountProver {
    companion object {
        /** The API version segment comes from the rootcard crate the core is built with (rootcard binding). */
        val API_VERSION: String = rootcardApiVersion()

        private fun api(base: String) = "$base/$API_VERSION"

        /**
         * Sign in with a handle and the rootcard password (rootcard [FET-1], [VLT-8], [LGN-1]). Runs Argon2id twice:
         * call it off the main thread.
         */
        fun signIn(base: String, handle: String, password: String, realm: String = "global"): RootcardSession {
            val origin = Http.origin(base) ?: throw HttpError("bad_url", 0)
            if (origin != base.trimEnd('/')) throw HttpError("bad_url", 0)
            val enc = { s: String -> URLEncoder.encode(s, "UTF-8") }
            val found = JSONObject(Http.call("${api(origin)}/id/lookup?realm=${enc(realm)}&handle=${enc(handle)}", "GET"))
            val account = found.getString("account")
            val log = JSONObject(Http.call("${api(origin)}/id/$account/log", "GET")).getJSONArray("events")
            val rc = Rootcard(realm)
            try {
                val state = JSONObject(rc.verify(canon(log), now()))
                // The log must be the account the lookup named, as fetchLog checks (review A9).
                if (rc.account() != account) throw HttpError("account_mismatch", 0)
                val instance = state.optJSONObject("instance")?.optString("hash").orEmpty()
                if (instance.isEmpty()) throw HttpError("no_instance", 0)
                val home = rc.home()
                val a = api(home)
                val locks = JSONObject(Http.call("$a/id/$account/locks", "GET")).getJSONArray("locks")
                if (locks.length() == 0) throw HttpError("bad_locks", 0)
                val lock = locks.getJSONObject(0)
                val lockId = lock.getString("id")
                val fch = Http.call("$a/id/$account/challenge", "POST", JSONObject().put("purpose", "fetch").toString())
                val fetch = rc.fetchRequest(canon(lock), password, canon(fch), home)
                val vault = JSONObject(Http.call("$a/id/$account/fetch", "POST", fetch)).getJSONObject("vault")
                rc.unlock(canon(vault), lockId, password)
                val lch = Http.call("$a/id/$account/challenge", "POST", JSONObject().put("purpose", "login").toString())
                val login = rc.loginRequest(canon(lch), home)
                val session = JSONObject(Http.call("$a/id/$account/login", "POST", login))
                return RootcardSession(rc, account, home, session.getString("token"), instance)
            } catch (e: Exception) {
                rc.erase()
                rc.destroy()
                throw e
            }
        }

        /**
         * The identity's log from its home, verified by the core, for the instance check at unlock ([RC-6], [UNL-3]).
         * `events` is canonical JSON, to store and to compare later with [compareLogs].
         */
        fun fetchLog(home: String, account: String, realm: String = "global"): Log {
            val origin = Http.origin(home) ?: throw HttpError("bad_url", 0)
            val events = JSONObject(Http.call("${api(origin)}/id/$account/log", "GET")).getJSONArray("events")
            val rc = Rootcard(realm)
            try {
                val text = canon(events)
                val state = JSONObject(rc.verify(text, now()))
                if (rc.account() != account) throw HttpError("account_mismatch", 0)
                val instance = state.optJSONObject("instance")?.optString("hash").orEmpty()
                if (instance.isEmpty()) throw HttpError("no_instance", 0)
                return Log(text, instance)
            } finally {
                rc.erase()
                rc.destroy()
            }
        }
    }

    /** A verified log and its current instance hash, fetched without signing in. */
    class Log(val events: String, val instance: String)

    /** The private data value under `app.rootpass.seed`, JSON, or null ([RC-1]). */
    fun seedValue(): String? = rc.seedValue()

    /** Store a new seed value with a data update ([RC-3]); the core refuses to overwrite an existing one. */
    fun writeSeed(value: String) {
        val next = rc.writeSeed(value)
        Http.call("${api(home)}/session/vault", "PUT", "{\"vault\":$next}", token)
        rc.vaultStored(next)
    }

    /** The verified rootcard log, JSON array, for the sync server ([SRV-3]). */
    override fun log(): JSONArray = JSONArray(rc.log())

    /** An account proof for the sync server ([SRV-3]). */
    override fun prove(challenge: ByteArray, recipient: String): JSONObject = JSONObject(rc.prove(challenge, recipient))

    /** Log out and erase the account key and vault key ([RC-7]). */
    fun close() {
        try {
            Http.call("${api(home)}/session/logout", "POST", null, token)
        } catch (_: Exception) {
            // The session ends at the host on its own.
        } finally {
            rc.erase()
            rc.destroy()
        }
    }
}
