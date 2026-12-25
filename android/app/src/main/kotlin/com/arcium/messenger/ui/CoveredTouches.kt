package com.arcium.messenger.ui

import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
import android.os.Build
import android.view.KeyboardShortcutGroup
import android.view.Menu
import android.view.MotionEvent
import android.view.View
import android.view.Window
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.window.DialogWindowProvider

/** Shown in place of the action a covered touch was meant for. */
internal const val COVERED_TEXT =
    "Another app is drawing over this screen, so your touch was not used. " +
        "Close that app or its floating window, then try again."

/**
 * While this is on screen, the window it is in (the activity's, or the
 * dialog's own) drops every touch made while another window covers it, and
 * says so here. On the confirmation dialogs and the add-contact screen: such
 * a window can hide what is being pressed, or show something else in its
 * place.
 *
 * Not for every screen: an app that dims or tints the whole display covers
 * it too (below Android 12, where [android.view.Window.setHideOverlayWindows]
 * does not exist), and would leave the messenger unusable. So the chat
 * itself is not guarded, nor are the settings; what the chat's "Resolve" and
 * the add-contact button start is asked for again in a dialog, which is.
 *
 * Which marks count is [usesPartialMark]'s. What sets none is not seen: a
 * window the system trusts (an accessibility service's), one that goes away
 * just before the touch, and one that comes up after the press.
 */
@Composable
internal fun RefuseCoveredTouches() {
    val view = LocalView.current
    var refused by remember { mutableStateOf(false) }
    DisposableEffect(view) {
        val window = checkNotNull(windowOf(view)) { "no window to guard" }
        val before = window.callback
        val partial = usesPartialMark(view.parent is DialogWindowProvider, Build.VERSION.SDK_INT)
        val guard = CoveredTouchGuard(before, partial) { covered -> refused = covered }
        window.callback = guard
        onDispose {
            guard.active = false
            // Someone wrapped it since: left in the chain, passing everything on.
            if (window.callback === guard) window.callback = before
        }
    }
    if (refused) {
        Text(
            COVERED_TEXT,
            color = MaterialTheme.colorScheme.error,
            style = MaterialTheme.typography.bodySmall,
            modifier = Modifier.testTag("coveredTouch"),
        )
    }
}

/** The dialog's own window if [view] is in one, otherwise its activity's. */
private fun windowOf(view: View): Window? =
    (view.parent as? DialogWindowProvider)?.window ?: activityOf(view.context)?.window

private tailrec fun activityOf(context: Context): Activity? = when (context) {
    is Activity -> context
    is ContextWrapper -> activityOf(context.baseContext)
    else -> null
}

/**
 * Whether the mark "a window covers ours somewhere, not where the touch was
 * made" counts. Before Android 11 the system sets it for the app's own
 * windows as well: a text cursor's handle or a selection toolbar over the
 * activity would then stop every touch on the add-contact screen. So below
 * Android 11 it counts only in a dialog's window, which has none of those
 * above it. Below Android 11, then, a window that covers the fingerprint and
 * not the button is not seen on the add-contact screen; the dialog that asks
 * again before a contact is added shows the fingerprint too, and sees it.
 * (The mark's bit exists on every supported version; its name is public from
 * Android 10.)
 *
 * The other mark, for the touched point itself, always counts. Below Android
 * 11 the frame of the app's own text toolbar can set it too: a tap in the
 * empty part of that frame is then refused with the same words.
 */
internal fun usesPartialMark(dialog: Boolean, sdk: Int): Boolean = dialog || sdk >= Build.VERSION_CODES.R

/**
 * Whether a window covered ours where the touch was made, or, with
 * [partial], anywhere else.
 */
internal fun isCovered(flags: Int, partial: Boolean): Boolean {
    val marks = MotionEvent.FLAG_WINDOW_IS_OBSCURED or
        if (partial) MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED else 0
    return flags and marks != 0
}

/**
 * Passes everything to [inner] except a gesture with a covered touch in it.
 * From the first such event to the end of the gesture nothing reaches the
 * window; what it had already seen of the gesture is cancelled, so it does
 * not complete a click. (The system looks when a finger goes down, so a later
 * event carries a mark for a second finger, not for a window that came up
 * after the press.)
 * [onTouch] is told when a gesture is dropped, and when one that was not
 * ends (not when it starts: what it shows would move under the finger).
 */
internal class CoveredTouchGuard(
    private val inner: Window.Callback,
    private val partial: Boolean,
    private val onTouch: (covered: Boolean) -> Unit,
) : Window.Callback by inner {

    var active = true
    private var dropping = false

    override fun dispatchTouchEvent(event: MotionEvent): Boolean {
        if (!active) return inner.dispatchTouchEvent(event)
        val starts = event.actionMasked == MotionEvent.ACTION_DOWN
        if (starts) dropping = false
        if (!dropping && isCovered(event.flags, partial)) {
            dropping = true
            if (!starts) {
                val cancel = MotionEvent.obtain(event)
                cancel.action = MotionEvent.ACTION_CANCEL
                inner.dispatchTouchEvent(cancel)
                cancel.recycle()
            }
            onTouch(true)
        }
        if (dropping) return true
        val ends = event.actionMasked == MotionEvent.ACTION_UP || event.actionMasked == MotionEvent.ACTION_CANCEL
        val handled = inner.dispatchTouchEvent(event)
        if (ends) onTouch(false)
        return handled
    }

    // Default methods of the Java interface: `by inner` does not forward them.
    override fun onProvideKeyboardShortcuts(data: List<KeyboardShortcutGroup>, menu: Menu?, deviceId: Int) =
        inner.onProvideKeyboardShortcuts(data, menu, deviceId)

    override fun onPointerCaptureChanged(hasCapture: Boolean) = inner.onPointerCaptureChanged(hasCapture)
}
