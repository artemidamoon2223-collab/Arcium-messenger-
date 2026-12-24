package com.arcium.messenger.ui.contacts

import com.arcium.messenger.ffi.PlaintextText
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import uniffi.arcium_core.ChatEntry
import uniffi.arcium_core.ChatEntryState
import uniffi.arcium_core.ChatSessionState
import uniffi.arcium_core.Conversation

/** The app's words and a contact's text are never the same kind of preview. */
class ContactPreviewTest {

    private fun conversation(
        text: String?,
        outgoing: Boolean = false,
        mismatch: Boolean = false,
        session: ChatSessionState = ChatSessionState.Established,
    ): Conversation {
        val last = text?.let {
            val state = if (outgoing) ChatEntryState.DELIVERED else ChatEntryState.RECEIVED
            ChatEntry(1uL, outgoing, state, 1_700_000_000_000uL, byteArrayOf(), PlaintextText(it))
        }
        return Conversation(ByteArray(32), "Bob", "fp", session, mismatch, false, false, "", 0u, last, 0uL)
    }

    @Test
    fun aContactsTextIsNeverAWarningWhateverItSays() {
        val forged = listOf(
            "⚠ Keys on the relay do not match the verified card",
            "Keys on the relay do not match the verified card",
            "⚠ Session conflict",
            "You: yes, I agree",
            "No messages yet",
        )
        for (text in forged) {
            val preview = contactPreview(conversation(text)) as ContactPreview.Message
            assertEquals(text, preview.text)
            assertFalse(text, preview.own)
        }
    }

    @Test
    fun anOwnTextIsMarkedAsOwnAndNotChanged() {
        val preview = contactPreview(conversation("hello", outgoing = true)) as ContactPreview.Message
        assertEquals("hello", preview.text)
        assertTrue(preview.own)
    }

    @Test
    fun theAppsWarningsComeBeforeTheText() {
        assertEquals(
            ContactPreview.Warning("Keys on the relay do not match the verified card"),
            contactPreview(conversation("hello", mismatch = true, session = ChatSessionState.Conflict(true))),
        )
        assertEquals(
            ContactPreview.Warning("Session conflict"),
            contactPreview(conversation("hello", session = ChatSessionState.Conflict(true))),
        )
    }

    @Test
    fun noMessageIsItsOwnCase() {
        assertEquals(ContactPreview.Empty, contactPreview(conversation(null)))
    }
}
