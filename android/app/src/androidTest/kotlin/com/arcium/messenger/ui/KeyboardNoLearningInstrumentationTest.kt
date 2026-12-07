package com.arcium.messenger.ui

import android.os.SystemClock
import android.view.View
import android.view.inputmethod.EditorInfo
import androidx.compose.material3.OutlinedTextField
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The keyboard is asked not to learn from what is typed: a focused text field
 * inside [NoPersonalizedLearning] hands the keyboard an EditorInfo with
 * IME_FLAG_NO_PERSONALIZED_LEARNING. The same field outside it does not (the
 * control: it shows the flag comes from the wrapper, not from the field).
 *
 * Checks the flag the app sends, read the way the system reads it
 * (onCreateInputConnection of the Compose view). Whether a given keyboard
 * honours the flag is not checked; it still sees every key typed. That
 * MainActivity installs the wrapper is checked in the two-device test's
 * `onboard` step, not here.
 */
@RunWith(AndroidJUnit4::class)
class KeyboardNoLearningInstrumentationTest {

    @get:Rule
    val rule = createComposeRule()

    @Test
    fun aFieldInsideTheWrapperAsksTheKeyboardNotToLearn() {
        val imeOptions = focusedFieldEditorInfo(wrapped = true).imeOptions
        assertNotEquals(
            "a field inside NoPersonalizedLearning must set IME_FLAG_NO_PERSONALIZED_LEARNING",
            0,
            imeOptions and EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING,
        )
    }

    @Test
    fun theSameFieldWithoutTheWrapperDoesNotSetTheFlag() {
        val imeOptions = focusedFieldEditorInfo(wrapped = false).imeOptions
        assertEquals(0, imeOptions and EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING)
    }

    /**
     * Focuses a field and returns the EditorInfo the Compose view fills when
     * asked for an input connection. Waits until the field's input session has
     * started, so the EditorInfo is the field's and not an empty one.
     */
    private fun focusedFieldEditorInfo(wrapped: Boolean): EditorInfo {
        lateinit var view: View
        rule.setContent {
            view = LocalView.current
            if (wrapped) NoPersonalizedLearning { Field() } else Field()
        }
        rule.onNodeWithTag("field").performClick()
        val deadline = SystemClock.uptimeMillis() + 10_000
        while (true) {
            rule.waitForIdle()
            val info = rule.runOnUiThread {
                EditorInfo().takeIf { view.onCreateInputConnection(it) != null }
            }
            if (info != null) return info
            check(SystemClock.uptimeMillis() < deadline) { "the field never opened an input connection" }
            SystemClock.sleep(50)
        }
    }

    @Composable
    private fun Field() {
        var text by remember { mutableStateOf("") }
        OutlinedTextField(value = text, onValueChange = { text = it }, modifier = Modifier.testTag("field"))
    }
}
