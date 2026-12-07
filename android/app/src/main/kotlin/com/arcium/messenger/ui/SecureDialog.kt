package com.arcium.messenger.ui

import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy

/**
 * Dialog properties that keep the dialog's own window out of screenshots and
 * screen recordings (FLAG_SECURE), whatever the window that opened it has.
 * The default policy only copies the parent's flag.
 */
internal val SecureDialogProperties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn)
