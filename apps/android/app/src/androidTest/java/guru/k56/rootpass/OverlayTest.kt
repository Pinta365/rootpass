package guru.k56.rootpass

import android.Manifest
import android.content.pm.PackageManager
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/** Rootpass's screens hide other apps' overlays and ignore touches through them (review A5). */
@RunWith(AndroidJUnit4::class)
class OverlayTest {
    @get:Rule
    val unlocked = UnlockedScreen()

    @Test
    fun mainScreenIsGuarded() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        // setHideOverlayWindows needs this normal permission; without it the call throws.
        assertEquals(PackageManager.PERMISSION_GRANTED, context.checkSelfPermission(Manifest.permission.HIDE_OVERLAY_WINDOWS))
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            scenario.onActivity { assertTrue(it.window.decorView.filterTouchesWhenObscured) }
        }
    }
}
