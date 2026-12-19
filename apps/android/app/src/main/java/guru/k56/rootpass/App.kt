package guru.k56.rootpass

import android.app.Application
import android.content.BroadcastReceiver
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle

/** The application: storage, and the lock when the screen turns off ([CLI-3]). */
class RootpassApp : Application() {
    override fun onCreate() {
        super.onCreate()
        // The e2e build type talks to dev hosts over http on 127.0.0.1; every other build allows https only.
        if (BuildConfig.E2E) Http.loopbackForTests = true
        Vault.init(this)
        // A crash restarts the app locked; keep the error's kind and place (no values) for the unlock screen.
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { t, e ->
            runCatching {
                val at = e.stackTrace.firstOrNull { it.className.startsWith("guru.k56.rootpass") }
                val what = "${e.javaClass.simpleName}: ${e.message?.take(160)}" + (at?.let { " (${it.fileName}:${it.lineNumber})" } ?: "")
                Vault.db.put("meta", "lastLock", "${java.text.DateFormat.getTimeInstance(java.text.DateFormat.SHORT).format(java.util.Date())}: Rootpass stopped: $what")
            }
            previous?.uncaughtException(t, e)
        }
        registerReceiver(
            object : BroadcastReceiver() {
                override fun onReceive(context: Context, intent: Intent) {
                    Vault.lock("Locked when the screen turned off.")
                }
            },
            IntentFilter(Intent.ACTION_SCREEN_OFF),
        )
    }
}

/** Copy with the clipboard clear ([CLI-4]): marked sensitive, and cleared after 30 seconds if still ours. */
object Clip {
    private const val CLEAR_MS = 30_000L
    private const val LABEL = "Rootpass"
    private val main = Handler(Looper.getMainLooper())

    fun copy(context: Context, text: String) {
        val cm = context.getSystemService(ClipboardManager::class.java) ?: return
        val clip = ClipData.newPlainText(LABEL, text)
        clip.description.extras = PersistableBundle().apply {
            // ClipDescription.EXTRA_IS_SENSITIVE (API 33): keeps the value out of the clipboard preview.
            putBoolean("android.content.extra.IS_SENSITIVE", true)
        }
        cm.setPrimaryClip(clip)
        main.removeCallbacksAndMessages(null)
        main.postDelayed({
            val current = cm.primaryClipDescription
            if (current?.label == LABEL && current.hasMimeType(ClipDescription.MIMETYPE_TEXT_PLAIN)) cm.clearPrimaryClip()
        }, CLEAR_MS)
    }
}
