package guru.k56.rootpass

import android.app.AlarmManager
import android.app.Application
import android.app.PendingIntent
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
import android.os.SystemClock

/** The application: storage, and the lock when the screen turns off ([CLI-3]). */
class RootpassApp : Application() {
    override fun onCreate() {
        super.onCreate()
        // The e2e build type talks to dev hosts over http on 127.0.0.1; every other build allows https only.
        if (BuildConfig.E2E) Http.loopbackForTests = true
        Vault.init(this)
        // A crash restarts the app locked; keep the error's kind and place for the unlock screen. Never its message: that
        // can quote a value of an item, and the note is stored unencrypted (#133).
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { t, e ->
            runCatching {
                Vault.db.put("meta", "lastLock", "${java.text.DateFormat.getTimeInstance(java.text.DateFormat.SHORT).format(java.util.Date())}: Rootpass stopped: ${crashNote(e)}")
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

/**
 * Copy with the clipboard clear ([CLI-4]): marked sensitive, and cleared after 30 seconds unless another clip has
 * replaced it. Since Android 10 an app that is not in front cannot read the clipboard (it gets `null`), which is the
 * usual case after copy and switch, so an unreadable clipboard is cleared too ([clipStillOurs]). A timer on the main
 * thread clears on time while the process lives; an inexact alarm ([ClipClearReceiver]) clears if the process ended
 * first. Whichever runs first cancels the other.
 */
object Clip {
    /** The delay; instrumented tests shorten it. */
    @Volatile
    internal var clearMs = 30_000L
    internal const val LABEL = "Rootpass"
    private val main = Handler(Looper.getMainLooper())

    fun copy(context: Context, text: String) {
        val app = context.applicationContext
        val cm = app.getSystemService(ClipboardManager::class.java) ?: return
        val clip = ClipData.newPlainText(LABEL, text)
        clip.description.extras = PersistableBundle().apply {
            // ClipDescription.EXTRA_IS_SENSITIVE (API 33): keeps the value out of the clipboard preview.
            putBoolean("android.content.extra.IS_SENSITIVE", true)
        }
        cm.setPrimaryClip(clip)
        main.removeCallbacksAndMessages(null)
        main.postDelayed({ clear(app) }, clearMs)
        // Replaces the alarm of an earlier copy (same PendingIntent). Inexact, so it fires at or after the timer.
        app.getSystemService(AlarmManager::class.java)?.setAndAllowWhileIdle(
            AlarmManager.ELAPSED_REALTIME_WAKEUP,
            SystemClock.elapsedRealtime() + clearMs,
            alarm(app),
        )
    }

    /** Clears the clipboard if it still holds (or may hold) rootpass's clip, and cancels both schedules. */
    internal fun clear(context: Context) {
        val app = context.applicationContext
        main.removeCallbacksAndMessages(null)
        app.getSystemService(AlarmManager::class.java)?.cancel(alarm(app))
        val cm = app.getSystemService(ClipboardManager::class.java) ?: return
        val d = cm.primaryClipDescription
        if (clipStillOurs(d != null, d?.label, d?.hasMimeType(ClipDescription.MIMETYPE_TEXT_PLAIN) == true)) {
            cm.clearPrimaryClip()
        }
    }

    /** Instrumented tests only: drops the timer as if the process had ended, leaving the alarm. */
    internal fun dropTimerForTests() = main.removeCallbacksAndMessages(null)

    private fun alarm(context: Context): PendingIntent = PendingIntent.getBroadcast(
        context,
        0,
        Intent(context, ClipClearReceiver::class.java),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )
}

/**
 * Whether the clipboard may still hold rootpass's clip ([CLI-4]). [readable] is false when the platform hides the
 * clipboard from an app that is not in front (Android 10+): rootpass cannot tell, so it clears. A readable clip that
 * is not rootpass's plain-text clip was copied later by someone else and stays.
 */
internal fun clipStillOurs(readable: Boolean, label: CharSequence?, plainText: Boolean): Boolean =
    !readable || (label?.toString() == Clip.LABEL && plainText)

/** The alarm of [Clip]: clears the clipboard when the process ended before the timer ran. Not exported. */
class ClipClearReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) = Clip.clear(context)
}

/** What is kept of a crash: the error's class and where in the app it was thrown, without its message. */
internal fun crashNote(e: Throwable): String {
    val at = e.stackTrace.firstOrNull { it.className.startsWith("guru.k56.rootpass") }
    return e.javaClass.simpleName + (at?.let { " (${it.fileName}:${it.lineNumber})" } ?: "")
}
