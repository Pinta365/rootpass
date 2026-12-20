package guru.k56.rootpass

import android.util.AtomicFile
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

/**
 * The app's storage writes a batch all or none (review SY5): a batch is journalled before it is applied, and a journal
 * that a process left behind is applied when the storage is opened again, so a head is never kept without the records
 * it lists.
 */
@RunWith(AndroidJUnit4::class)
class DbTest {
    private fun dir(): File {
        val d = File(InstrumentationRegistry.getInstrumentation().targetContext.cacheDir, "dbtest-${System.nanoTime()}")
        d.mkdirs()
        return d
    }

    @Test
    fun aBatchWritesAndDeletesTogether() {
        val dir = dir()
        val db = Db(dir)
        db.put("records", "s/old", "old")
        db.batch(listOf(Kv.Op("records", "s/a", "rec-a"), Kv.Op("records", "s/old", null), Kv.Op("heads", "s", "head")))
        assertEquals("rec-a", db.get("records", "s/a"))
        assertNull(db.get("records", "s/old"))
        assertEquals("head", db.get("heads", "s"))
        assertFalse(File(dir, "db-journal").exists())
        dir.deleteRecursively()
    }

    @Test
    fun aBatchLeftHalfWayIsFinishedWhenTheStorageOpens() {
        val dir = dir()
        Db(dir).put("heads", "s", "old-head")
        // A process that ended after the journal was written and before the writes: only the journal is there.
        val ops = JSONArray()
            .put(JSONArray().put("records").put("s/a").put("rec-a"))
            .put(JSONArray().put("heads").put("s").put("new-head"))
            .put(JSONArray().put("meta").put("gone").put(JSONObject.NULL))
        val journal = AtomicFile(File(dir, "db-journal"))
        val out = journal.startWrite()
        out.write(ops.toString().toByteArray())
        journal.finishWrite(out)
        val db = Db(dir)
        assertEquals("new-head", db.get("heads", "s"))
        assertEquals("rec-a", db.get("records", "s/a"))
        assertFalse(File(dir, "db-journal").exists())
        dir.deleteRecursively()
    }
}
