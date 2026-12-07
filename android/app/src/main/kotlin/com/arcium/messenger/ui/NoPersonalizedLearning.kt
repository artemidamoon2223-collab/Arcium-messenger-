package com.arcium.messenger.ui

import android.view.inputmethod.EditorInfo
import androidx.compose.runtime.Composable
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.platform.InterceptPlatformTextInput
import androidx.compose.ui.platform.PlatformTextInputInterceptor
import androidx.compose.ui.platform.PlatformTextInputMethodRequest

/**
 * Asks the keyboard not to learn from what is typed in any text field inside
 * [content] (no personal dictionary, no suggestions built from messages): it
 * adds IME_FLAG_NO_PERSONALIZED_LEARNING to every field's EditorInfo, after
 * the field has filled it, because the field overwrites imeOptions.
 *
 * This is a request. A keyboard may ignore it, and it still sees every key
 * typed; nothing here hides the text from the keyboard.
 */
@OptIn(ExperimentalComposeUiApi::class)
@Composable
fun NoPersonalizedLearning(content: @Composable () -> Unit) {
    InterceptPlatformTextInput(interceptor = noLearningInterceptor, content = content)
}

// One instance: a new interceptor on recomposition would restart the input
// session of the focused field.
@OptIn(ExperimentalComposeUiApi::class)
private val noLearningInterceptor = PlatformTextInputInterceptor { request, nextHandler ->
    nextHandler.startInputMethod(
        PlatformTextInputMethodRequest { outAttributes ->
            request.createInputConnection(outAttributes).also {
                outAttributes.imeOptions = outAttributes.imeOptions or
                    EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
            }
        },
    )
}
