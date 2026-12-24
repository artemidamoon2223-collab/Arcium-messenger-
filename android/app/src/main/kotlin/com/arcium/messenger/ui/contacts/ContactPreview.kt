package com.arcium.messenger.ui.contacts

import uniffi.arcium_core.ChatSessionState
import uniffi.arcium_core.Conversation

/**
 * The second line of a contact in the list. What the app says and what the
 * contact wrote are different cases, drawn differently: a contact can send
 * any text, the app's own warnings included.
 */
internal sealed interface ContactPreview {
    /** The app's warning, drawn with an icon in the error colour. */
    data class Warning(val text: String) : ContactPreview

    /** The last message's text as it is, with nothing of the app's in it. */
    class Message(val text: String, val own: Boolean) : ContactPreview

    data object Empty : ContactPreview
}

/** The preview for [c]. Plain Kotlin, so it is tested without Compose. */
internal fun contactPreview(c: Conversation): ContactPreview {
    if (c.identityMismatch) return ContactPreview.Warning("Keys on the relay do not match the verified card")
    if (c.session is ChatSessionState.Conflict) return ContactPreview.Warning("Session conflict")
    val last = c.last ?: return ContactPreview.Empty
    if (last.text.value.startsWith("⚠")) return ContactPreview.Warning(last.text.value)
    return ContactPreview.Message(last.text.value, last.outgoing)
}
