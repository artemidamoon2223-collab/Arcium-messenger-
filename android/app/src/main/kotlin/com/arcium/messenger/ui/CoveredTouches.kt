package com.arcium.messenger.ui

import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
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
 * dialog's own) drops every touch made while another app's window covers it,
 * and says so here. For what cannot be undone or decides whom the user
 * trusts: such a window can hide what is being pressed, or show something
 * else in its place.
 *
 * Not for every screen: an app that dims or tints the whole display covers
 * it too (below Android 12, where [android.view.Window.setHideOverlayWindows]
 * does not exist), and would leave the messenger unusable.
 */
@Composable
internal fun RefuseCoveredTouches() {
    val view = LocalView.current
    var refused by remember { mutableStateOf(false) }
    DisposableEffect(view) {
        val window = checkNotNull(windowOf(view)) { "no window to guard" }
        val before = window.callback
        val guard = CoveredTouchGuard(before) { covered -> refused = covered }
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
 * Whether another app's window covered ours where the touch was made, or
 * (Android 10 and later; earlier versions do not tell) anywhere else.
 */
internal fun isCovered(flags: Int): Boolean =
    flags and (MotionEvent.FLAG_WINDOW_IS_OBSCURED or MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED) != 0

/**
 * Passes everything to [inner] except a gesture with a covered touch in it.
 * From the first such event to the end of the gesture nothing reaches the
 * window; what it had already seen of the gesture is cancelled, so a window
 * that comes up between press and release does not complete a click.
 * [onTouch] is told at the start of a gesture and when one is dropped.
 */
internal class CoveredTouchGuard(
    private val inner: Window.Callback,
    private val onTouch: (covered: Boolean) -> Unit,
) : Window.Callback by inner {

    var active = true
    private var dropping = false

    override fun dispatchTouchEvent(event: MotionEvent): Boolean {
        if (!active) return inner.dispatchTouchEvent(event)
        val starts = event.actionMasked == MotionEvent.ACTION_DOWN
        if (starts) dropping = false
        if (!dropping && isCovered(event.flags)) {
            dropping = true
            if (!starts) {
                val cancel = MotionEvent.obtain(event)
                cancel.action = MotionEvent.ACTION_CANCEL
                inner.dispatchTouchEvent(cancel)
                cancel.recycle()
            }
            onTouch(true)
        } else if (starts) {
            onTouch(false)
        }
        return dropping || inner.dispatchTouchEvent(event)
    }

    // Default methods of the Java interface: `by inner` does not forward them.
    override fun onProvideKeyboardShortcuts(data: List<KeyboardShortcutGroup>, menu: Menu?, deviceId: Int) =
        inner.onProvideKeyboardShortcuts(data, menu, deviceId)

    override fun onPointerCaptureChanged(hasCapture: Boolean) = inner.onPointerCaptureChanged(hasCapture)
}
