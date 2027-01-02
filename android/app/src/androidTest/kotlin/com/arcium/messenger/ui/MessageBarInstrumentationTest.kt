package com.arcium.messenger.ui

import android.view.View
import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.core.graphics.Insets
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.arcium.messenger.ui.chat.MessageBar
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The chat's message field and send button stay above the system's navigation
 * bar and the keyboard. The sizes of both are handed to the Compose view the
 * way the system hands them over, so the test does not depend on the
 * emulator's bar or keyboard; what a given tablet reports is not checked.
 */
@RunWith(AndroidJUnit4::class)
class MessageBarInstrumentationTest {

    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    /** How far the send button moves up, in pixels, when the system reports these heights. */
    private fun rise(navigationBar: Int, keyboard: Int): Int {
        fun sendBottom(nav: Int, ime: Int): Float {
            val insets = WindowInsetsCompat.Builder()
                .setInsets(WindowInsetsCompat.Type.navigationBars(), Insets.of(0, 0, 0, nav))
                .setInsets(WindowInsetsCompat.Type.ime(), Insets.of(0, 0, 0, ime))
                .build()
            rule.runOnUiThread { ViewCompat.dispatchApplyWindowInsets(view, insets) }
            rule.waitForIdle()
            return rule.onNodeWithTag("send").fetchSemanticsNode().boundsInRoot.bottom
        }
        return Math.round(sendBottom(0, 0) - sendBottom(navigationBar, keyboard))
    }

    private lateinit var view: View

    private fun show() = rule.setContent {
        view = LocalView.current
        Box(Modifier.fillMaxSize(), contentAlignment = Alignment.BottomCenter) {
            MessageBar(input = "hi", onInput = {}, canSend = true, onSend = {})
        }
    }

    @Test
    fun withTheKeyboardClosedItIsAboveTheNavigationBar() {
        show()
        assertEquals(96, rise(navigationBar = 96, keyboard = 0))
    }

    @Test
    fun withTheKeyboardOpenItIsRightAboveTheKeyboard() {
        show()
        // The keyboard's height counts from the window's edge, so it includes
        // the navigation bar: not 96 more.
        assertEquals(400, rise(navigationBar = 96, keyboard = 400))
    }
}
