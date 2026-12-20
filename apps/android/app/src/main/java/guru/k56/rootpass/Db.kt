package guru.k56.rootpass

import android.content.Context
import android.util.AtomicFile
import java.io.File
import java.net.URLDecoder
import java.net.URLEncoder

/** The key-value tables the app keeps (the shape of the extension's IndexedDB); [Db] on the device. */
interface Kv {
    fun get(table: String, key: String): String?
    fun put(table: String, key: String, value: String)
    fun del(table: String, key: String)
    fun all(table: String): Map<String, String>

    /**
     * Several writes, all or none (SY5): each op is a put (`value` set) or a delete (`value` null). A process that ends
     * half-way leaves a head with its records. This default applies them in turn; [Db] keeps the promise.
     */
    fun batch(ops: List<Op>) {
        for (o in ops) if (o.value == null) del(o.table, o.key) else put(o.table, o.key, o.value)
    }

    class Op(val table: String, val key: String, val value: String?)
}

/**
 * App-private storage, in the shape of the extension's IndexedDB: tables of string values by key, one file each,
 * replaced atomically. Tables: `meta` (device, identity, sync settings, per-store `base:`/`dirty:`/`revoke:`), `heads`
 * (newest head per store), `records` (`<store>/<item>` → record JSON) and `epochs` (epoch records per store). Everything
 * here is ciphertext or public, except the device meta, which holds `D` under the Keystore key ([DEV-4]) and `R` under
 * a key from `D` ([UNL-1]).
 */
class Db(dir: File) : Kv {
    constructor(context: Context) : this(context.noBackupFilesDir)

    private val root = File(dir, "db")

    /** The writes of a [batch] in progress: written first, applied, then removed. */
    private val journal = AtomicFile(File(dir, "db-journal"))

    init {
        replay()
    }

    /** Finish a batch that a process left half-way: its journal is complete, so applying it again is safe. */
    @Synchronized
    private fun replay() {
        if (!journal.baseFile.exists()) return
        val ops = try {
            org.json.JSONArray(journal.readFully().toString(Charsets.UTF_8))
        } catch (_: Exception) {
            journal.delete()
            return
        }
        for (i in 0 until ops.length()) {
            val o = ops.getJSONArray(i)
            if (o.isNull(2)) del(o.getString(0), o.getString(1)) else put(o.getString(0), o.getString(1), o.getString(2))
        }
        journal.delete()
    }

    @Synchronized
    override fun batch(ops: List<Kv.Op>) {
        if (ops.isEmpty()) return
        val list = org.json.JSONArray()
        for (o in ops) list.put(org.json.JSONArray().put(o.table).put(o.key).put(o.value ?: org.json.JSONObject.NULL))
        val out = journal.startWrite()
        try {
            out.write(list.toString().toByteArray(Charsets.UTF_8))
            journal.finishWrite(out)
        } catch (e: Exception) {
            journal.failWrite(out)
            throw e
        }
        replay()
    }

    private fun file(table: String, key: String): File {
        val dir = File(root, table)
        dir.mkdirs()
        return File(dir, URLEncoder.encode(key, "UTF-8"))
    }

    @Synchronized
    override fun get(table: String, key: String): String? {
        val f = file(table, key)
        if (!f.exists()) return null
        return AtomicFile(f).readFully().toString(Charsets.UTF_8)
    }

    @Synchronized
    override fun put(table: String, key: String, value: String) {
        val af = AtomicFile(file(table, key))
        val out = af.startWrite()
        try {
            out.write(value.toByteArray(Charsets.UTF_8))
            af.finishWrite(out)
        } catch (e: Exception) {
            af.failWrite(out)
            throw e
        }
    }

    @Synchronized
    override fun del(table: String, key: String) {
        AtomicFile(file(table, key)).delete()
    }

    /** Every value of a table, by key. */
    @Synchronized
    override fun all(table: String): Map<String, String> {
        val dir = File(root, table)
        val files = dir.listFiles() ?: return emptyMap()
        return files.filter { !it.name.endsWith(".new") && !it.name.endsWith(".bak") }
            .associate { URLDecoder.decode(it.name, "UTF-8") to AtomicFile(it).readFully().toString(Charsets.UTF_8) }
    }

    /** Remove everything (a reset of this device). */
    @Synchronized
    fun clear() {
        journal.delete()
        root.deleteRecursively()
    }
}
