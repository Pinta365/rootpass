package org.rootcard.rootpass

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
}

/**
 * App-private storage, in the shape of the extension's IndexedDB: tables of string values by key, one file each,
 * replaced atomically. Tables: `meta` (device, identity, sync settings, per-store `base:`/`dirty:`/`revoke:`), `heads`
 * (newest head per store), `records` (`<store>/<item>` → record JSON) and `epochs` (epoch records per store). Everything
 * here is ciphertext or public, except the device meta, which holds `D` under the Keystore key ([DEV-4]) and `R` under
 * a key from `D` ([UNL-1]).
 */
class Db(context: Context) : Kv {
    private val root = File(context.noBackupFilesDir, "db")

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
        root.deleteRecursively()
    }
}
