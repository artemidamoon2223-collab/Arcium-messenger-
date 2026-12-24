package com.arcium.messenger.ui

import android.os.SystemClock
import android.view.InputDevice
import android.view.MotionEvent
import android.view.View
import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Column
import androidx.compose.material3.Button
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.ViewRootForTest
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.arcium.messenger.ArciumApp
import com.arcium.messenger.startup.StartupState
import com.arcium.messenger.ui.chat.CancelTextDialog
import com.arcium.messenger.ui.chat.DeleteContactDialog
import com.arcium.messenger.ui.chat.ResetSessionDialog
import com.arcium.messenger.ui.contacts.AddContactScreen
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * [RefuseCoveredTouches]: touches the system marks as made under another
 * app's window do nothing, in the activity's window and in a dialog's own.
 * The marks are set by the test on events handed to the window, as the system
 * hands them over; no other app's window is drawn, and that the system sets
 * them is not checked here. Hiding such windows (Android 12 and later) is not
 * checked either: the emulator in CI runs Android 11.
 */
@RunWith(AndroidJUnit4::class)
class CoveredTouchesInstrumentationTest {

    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    private var clicks = 0

    private fun send(root: View, action: Int, x: Float, y: Float, down: Long, flags: Int) {
        val properties = MotionEvent.PointerProperties().apply { id = 0; toolType = MotionEvent.TOOL_TYPE_FINGER }
        val at = MotionEvent.PointerCoords().apply { this.x = x; this.y = y; pressure = 1f; size = 1f }
        val event = MotionEvent.obtain(
            down, SystemClock.uptimeMillis(), action, 1, arrayOf(properties), arrayOf(at),
            0, 0, 1f, 1f, 0, 0, InputDevice.SOURCE_TOUCHSCREEN, flags,
        )
        assertEquals("the event must carry the mark, or the test proves nothing", flags, event.flags and MARKS)
        root.dispatchTouchEvent(event)
        event.recycle()
    }

    /** One tap on the middle of [tag], handed to the window that holds it. */
    private fun tap(tag: String, down: Int = 0, up: Int = down) {
        val node = rule.onNodeWithTag(tag).fetchSemanticsNode()
        val root = (node.root as ViewRootForTest).view.rootView
        val x = node.positionInWindow.x + node.size.width / 2f
        val y = node.positionInWindow.y + node.size.height / 2f
        rule.runOnUiThread {
            val start = SystemClock.uptimeMillis()
            send(root, MotionEvent.ACTION_DOWN, x, y, start, down)
            send(root, MotionEvent.ACTION_UP, x, y, start, up)
        }
        rule.waitForIdle()
    }

    private fun noticed() = rule.onAllNodesWithTag("coveredTouch").fetchSemanticsNodes().isNotEmpty()

    private fun checkGuarded(tag: String) {
        tap(tag, FULL)
        assertEquals("$tag: covered", 0, clicks)
        assertEquals("$tag: the user is told", true, noticed())
        tap(tag, PARTIAL)
        assertEquals("$tag: partly covered", 0, clicks)
        tap(tag, down = 0, up = FULL)
        assertEquals("$tag: covered between press and release", 0, clicks)
        tap(tag)
        assertEquals("$tag: not covered", 1, clicks)
    }

    private fun checkDialog(tag: String, dialog: @Composable (() -> Unit) -> Unit) {
        rule.setContent { dialog { clicks++ } }
        checkGuarded(tag)
    }

    @Test
    fun deletingAContact() = checkDialog("deleteContactConfirm") { DeleteContactDialog(it, onDismiss = {}) }

    @Test
    fun resettingTheSession() = checkDialog("resetSessionConfirm") { ResetSessionDialog("Bob", it, onDismiss = {}) }

    @Test
    fun givingUpOnAText() = checkDialog("cancelTextConfirm") { CancelTextDialog("Bob", it, onDismiss = {}) }

    @Test
    fun theActivitysWindowIsGuardedWhileTheScreenIsShownAndFreeAfterIt() {
        var guarded by mutableStateOf(true)
        rule.setContent {
            Column {
                Button(onClick = { clicks++ }, modifier = Modifier.testTag("button")) { Text("Press") }
                if (guarded) RefuseCoveredTouches()
            }
        }
        val callback = rule.runOnUiThread { rule.activity.window.callback }
        checkGuarded("button")
        rule.runOnUiThread { guarded = false }
        rule.waitForIdle()
        // The control: without the guard the same touch presses the button.
        tap("button", FULL)
        assertEquals(2, clicks)
        rule.runOnUiThread {
            assertEquals("the guard was installed", true, callback is CoveredTouchGuard)
            assertEquals("and is gone", false, rule.activity.window.callback is CoveredTouchGuard)
        }
    }

    @Test
    fun addingAContact() {
        rule.waitUntil(60_000) { ArciumApp.startup.state.value == StartupState.Ready }
        rule.setContent { AddContactScreen(onBack = {}, onAdded = {}) }
        assertEquals(false, noticed())
        tap("myFingerprint", FULL)
        assertEquals("the add-contact screen is guarded", true, noticed())
        tap("myFingerprint")
        assertEquals(false, noticed())
    }

    private companion object {
        const val FULL = MotionEvent.FLAG_WINDOW_IS_OBSCURED
        const val PARTIAL = MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED
        const val MARKS = FULL or PARTIAL
    }
}
