package com.arcium.messenger.ui.chat

import com.arcium.messenger.ffi.PlaintextText
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import uniffi.arcium_core.ChatEntry
import uniffi.arcium_core.ChatEntryState
import uniffi.arcium_core.ChatSessionState

/**
 * The banner put "Messages are queued:" before every note, also before a note
 * that comes with nothing queued (a contact on a newer version of the app).
 */
class NoteTextTest {

    private val note = "this contact uses a newer version of the app: update this app to talk to them"

    @Test
    fun aNoteWithQueuedTextsSaysTheyAreQueued() {
        assertEquals("Messages are queued: $note.", noteText(note, queued = true))
    }

    @Test
    fun aNoteWithNothingQueuedStandsAlone() {
        assertEquals(
            "This contact uses a newer version of the app: update this app to talk to them.",
            noteText(note, queued = false),
        )
    }

    /**
     * The note of an established session (the keys have not been renewed for
     * a while) holds no text back: it is never headed "Messages are queued:".
     */
    @Test
    fun theNoteOfAnEstablishedSessionIsNotHeadedQueued() {
        assertFalse(notePrefixedQueued(queued = true, session = ChatSessionState.Established))
        assertFalse(notePrefixedQueued(queued = false, session = ChatSessionState.None))
        assertTrue(notePrefixedQueued(queued = true, session = ChatSessionState.None))
        assertTrue(notePrefixedQueued(queued = true, session = ChatSessionState.AwaitingPeerSession))
    }

    @Test
    fun onlyAnOwnQueuedTextCountsAsQueued() {
        fun entry(outgoing: Boolean, state: ChatEntryState) =
            ChatEntry(1uL, outgoing, state, 0uL, ByteArray(0), PlaintextText("x"))
        assertFalse(hasQueued(emptyList()))
        assertTrue(hasQueued(listOf(entry(true, ChatEntryState.QUEUED))))
        assertFalse(hasQueued(listOf(entry(false, ChatEntryState.QUEUED))))
        for (s in ChatEntryState.values().filter { it != ChatEntryState.QUEUED }) {
            assertFalse("$s", hasQueued(listOf(entry(true, s))))
        }
    }
}
