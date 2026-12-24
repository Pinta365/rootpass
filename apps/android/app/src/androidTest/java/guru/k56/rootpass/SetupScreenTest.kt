package guru.k56.rootpass

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/** A fresh install opens on the setup screen, and its modes switch the form ([KIT-2], [ENR-1], [UNL-4]). */
@RunWith(AndroidJUnit4::class)
class SetupScreenTest {
    @get:Rule(order = 0)
    val unlocked = UnlockedScreen()

    @get:Rule(order = 1)
    val rule = createAndroidComposeRule<MainActivity>()

    @Test
    fun freshInstallShowsSetup() {
        rule.onNodeWithText("Start a new Rootpass").assertIsDisplayed()
        rule.onNodeWithText("Create Rootpass").assertExists()
        // [S1-1]: a master password first; the rootcard host is asked for only with rootcard.
        rule.onNodeWithText("Master password again").assertExists()
        rule.onNodeWithText("rootcard host").assertDoesNotExist()
        rule.onNodeWithText("rootcard").performScrollTo().performClick()
        rule.onNodeWithText("rootcard host").assertExists()
        rule.onNodeWithText("Master password again").assertDoesNotExist()
        // [CLI-13]: only on this phone unless the user turns sync on; the server's field shows only then, not filled in.
        rule.onNodeWithText("Sync server").assertDoesNotExist()
        rule.onNodeWithText("Sync with a server").performScrollTo().performClick()
        rule.onNodeWithText("Sync server").assertExists()
        rule.onNodeWithText("Sync with a server").performScrollTo().performClick()
        rule.onNodeWithText("Sync server").assertDoesNotExist()
        rule.onNodeWithText("Recover with the emergency kit").performScrollTo().performClick()
        rule.onNodeWithText("Kit code").assertExists()
        rule.onNodeWithText("Recover").assertExists()
        rule.onNodeWithText("Add this phone").performScrollTo().performClick()
        rule.onNodeWithText("Continue").assertExists()
    }
}
