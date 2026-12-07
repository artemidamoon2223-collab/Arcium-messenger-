package com.arcium.messenger.ui

import android.view.Window
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.DialogWindowProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * [SecureDialogProperties] (meant for the chat's confirmation dialogs; that
 * they use it is not checked here) put FLAG_SECURE on the dialog's own window even when the window that opened it
 * is not secure. The host here is a plain activity without FLAG_SECURE, so a
 * dialog with the default properties stays unsecured (the control: it shows
 * the flag comes from the properties, not from the host).
 *
 * Checks the window flag on the emulator; what a given phone's screenshot
 * tool does is not checked.
 */
@RunWith(AndroidJUnit4::class)
class SecureDialogInstrumentationTest {

    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    @Test
    fun theAppsDialogPropertiesMakeTheDialogWindowSecure() {
        assertNotEquals(
            "a dialog with SecureDialogProperties must have FLAG_SECURE",
            0,
            dialogWindowFlags(SecureDialogProperties) and WindowManager.LayoutParams.FLAG_SECURE,
        )
    }

    @Test
    fun aDefaultDialogInAnUnsecuredWindowIsNotSecure() {
        assertEquals(
            0,
            dialogWindowFlags(DialogProperties()) and WindowManager.LayoutParams.FLAG_SECURE,
        )
    }

    private fun dialogWindowFlags(properties: DialogProperties): Int {
        var hostFlags = -1
        var dialogWindow: Window? = null
        rule.setContent {
            hostFlags = (LocalContext.current as ComponentActivity).window.attributes.flags
            AlertDialog(
                onDismissRequest = {},
                confirmButton = {},
                properties = properties,
                text = {
                    dialogWindow = (LocalView.current.parent as DialogWindowProvider).window
                    Text("dialog")
                },
            )
        }
        return rule.runOnIdle {
            assertEquals(
                "the host window must not be secure, or the control proves nothing",
                0,
                hostFlags and WindowManager.LayoutParams.FLAG_SECURE,
            )
            checkNotNull(dialogWindow) { "the dialog was not shown" }.attributes.flags
        }
    }
}
