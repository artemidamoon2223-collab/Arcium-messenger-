package com.arcium.messenger.ui

import android.os.SystemClock
import android.view.InputDevice
import android.view.MotionEvent
import android.view.View
import android.view.Window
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
import com.arcium.messenger.ui.chat.ResolveConflictDialog
import com.arcium.messenger.ui.chat.SessionBanner
import com.arcium.messenger.ui.contacts.AddContactDialog
import com.arcium.messenger.ui.contacts.AddContactScreen
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.arcium_core.ChatSessionState
import uniffi.arcium_core.Conversation
import java.lang.reflect.Proxy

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

    private fun send(root: View, action: Int, x: Float, y: Float, down: Long, flags: Int) =
        root.dispatchTouchEvent(event(action, x, y, down, flags))

    private fun event(action: Int, x: Float, y: Float, down: Long, flags: Int): MotionEvent {
        val properties = MotionEvent.PointerProperties().apply { id = 0; toolType = MotionEvent.TOOL_TYPE_FINGER }
        val at = MotionEvent.PointerCoords().apply { this.x = x; this.y = y; pressure = 1f; size = 1f }
        val event = MotionEvent.obtain(
            down, SystemClock.uptimeMillis(), action, 1, arrayOf(properties), arrayOf(at),
            0, 0, 1f, 1f, 0, 0, InputDevice.SOURCE_TOUCHSCREEN, flags,
        )
        assertEquals("the event must carry the mark, or the test proves nothing", flags, event.flags and MARKS)
        return event
    }

    /** One tap on the middle of [tag], handed to the window that holds it. */
    private fun tap(tag: String, down: Int = 0, up: Int = down) {
        val node = rule.onNodeWithTag(tag).fetchSemanticsNode()
        val root = (node.root as ViewRootForTest).view.rootView
        val x = node.positionInWindow.x + node.size.width / 2f
        val y = node.positionInWindow.y + node.size.height / 2f
        val start = SystemClock.uptimeMillis()
        rule.runOnUiThread {
            send(root, MotionEvent.ACTION_DOWN, x, y, start, down)
        }
        // As a finger does: what the press changed is laid out, and the
        // finger moves a little, before it is lifted.
        rule.waitForIdle()
        rule.runOnUiThread {
            send(root, MotionEvent.ACTION_MOVE, x + 1f, y + 1f, start, up)
            send(root, MotionEvent.ACTION_UP, x + 1f, y + 1f, start, up)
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
    fun resolvingAConflict() = checkDialog("resolveConflictConfirm") { ResolveConflictDialog("Bob", it, onDismiss = {}) }

    /** The chat's own button resolves nothing: it asks, in the dialog above. */
    @Test
    fun theResolveButtonOnlyAsks() {
        val conflict = Conversation(
            peer = ByteArray(32), name = "Bob", fingerprint = "fp",
            session = ChatSessionState.Conflict(canResolve = true),
            identityMismatch = false, handshakeRefused = false, peerReset = false,
            note = "", unread = 0u, last = null, seenSeq = 0uL,
        )
        var shown by mutableStateOf(conflict)
        rule.setContent { SessionBanner(shown, queued = false, onResolve = { clicks++ }) }
        tap("resolveConflict")
        assertEquals("nothing resolved yet", 0, clicks)
        tap("resolveConflictConfirm", FULL)
        assertEquals("covered", 0, clicks)
        tap("resolveConflictConfirm")
        assertEquals("confirmed", 1, clicks)
        // The question goes with the conflict, and does not come back with a new one.
        tap("resolveConflict")
        rule.runOnUiThread { shown = conflict.copy(session = ChatSessionState.Established) }
        rule.waitForIdle()
        rule.runOnUiThread { shown = conflict }
        rule.waitForIdle()
        rule.onNodeWithTag("resolveConflictConfirm").assertDoesNotExist()
        assertEquals(1, clicks)
    }

    @Test
    fun confirmingANewContact() =
        checkDialog("addContactConfirm") { AddContactDialog("Bob", "0123 4567", it, onDismiss = {}) }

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

    /**
     * A gesture whose later events carry a mark: the window under the guard
     * is told the gesture was cancelled, and sees nothing more of it.
     * Without the mark for "covered somewhere else" that mark changes nothing.
     */
    @Test
    fun aGestureCoveredMidwayIsCancelledForTheWindow() {
        fun seenWith(partial: Boolean, then: Int): List<Int> {
            val seen = mutableListOf<Int>()
            val window = Proxy.newProxyInstance(
                Window.Callback::class.java.classLoader, arrayOf(Window.Callback::class.java),
            ) { _, method, args ->
                if (method.name == "dispatchTouchEvent") seen += (args[0] as MotionEvent).actionMasked
                true
            } as Window.Callback
            val told = mutableListOf<Boolean>()
            val guard = CoveredTouchGuard(window, partial) { told += it }
            val start = SystemClock.uptimeMillis()
            guard.dispatchTouchEvent(event(MotionEvent.ACTION_DOWN, 5f, 5f, start, 0))
            guard.dispatchTouchEvent(event(MotionEvent.ACTION_MOVE, 5f, 5f, start, then))
            guard.dispatchTouchEvent(event(MotionEvent.ACTION_UP, 5f, 5f, start, then))
            assertEquals(seen.last() == MotionEvent.ACTION_CANCEL, told == listOf(true))
            return seen
        }
        val cancelled = listOf(MotionEvent.ACTION_DOWN, MotionEvent.ACTION_CANCEL)
        val whole = listOf(MotionEvent.ACTION_DOWN, MotionEvent.ACTION_MOVE, MotionEvent.ACTION_UP)
        assertEquals(cancelled, seenWith(partial = true, then = FULL))
        assertEquals(cancelled, seenWith(partial = true, then = PARTIAL))
        assertEquals(cancelled, seenWith(partial = false, then = FULL))
        assertEquals(whole, seenWith(partial = false, then = PARTIAL))
        assertEquals(whole, seenWith(partial = true, then = 0))
    }

    /** Below Android 11 the app's own cursor handles set the partial mark over the activity's window. */
    @Test
    fun thePartialMarkCountsInDialogsAndFromAndroid11() {
        assertEquals(true, usesPartialMark(dialog = true, sdk = 26))
        assertEquals(false, usesPartialMark(dialog = false, sdk = 26))
        assertEquals(false, usesPartialMark(dialog = false, sdk = 29))
        assertEquals(true, usesPartialMark(dialog = false, sdk = 30))
    }

    private companion object {
        const val FULL = MotionEvent.FLAG_WINDOW_IS_OBSCURED
        const val PARTIAL = MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED
        const val MARKS = FULL or PARTIAL
    }
}
