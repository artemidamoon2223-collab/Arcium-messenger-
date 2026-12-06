package com.arcium.messenger.ui.chat

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import uniffi.arcium_core.CoreException

/**
 * The screen said "Not saved... Send again" about a text Rust had recorded
 * and would send. Rust now returns the entry once the text is recorded; of
 * its errors only `RepeatableOutcomeUnknown` leaves open that the text was
 * recorded, and then the screen does not say "Not saved".
 */
class SendErrorTextTest {

    @Test
    fun onlyAnUnknownOutcomeMayHaveRecordedTheText() {
        assertTrue(mayHaveRecorded(CoreException.RepeatableOutcomeUnknown(7uL)))
        for (e in listOf(
            CoreException.Storage("database is locked"),
            CoreException.InvalidArgument("text must be 1 to 16384 bytes"),
            CoreException.UnknownContact(),
        )) {
            assertFalse("$e", mayHaveRecorded(e))
        }
    }

    @Test
    fun aTextNotRecordedSaysNotSaved() {
        val e = CoreException.Storage("database is locked")
        assertEquals("Not saved: ${e.message}. Send again to retry.", sendErrorText(e, maybeSaved = false))
    }

    @Test
    fun aTextThatMayBeRecordedIsNotCalledNotSaved() {
        for (e in listOf(CoreException.RepeatableOutcomeUnknown(7uL), CoreException.Storage("database is locked"))) {
            val text = sendErrorText(e, maybeSaved = true)
            assertFalse(text, text.contains("Not saved"))
            assertTrue(text, text.contains("may already be saved"))
        }
    }
}
