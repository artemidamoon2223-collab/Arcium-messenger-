package com.arcium.messenger.ui.chat

import com.arcium.messenger.ffi.PlaintextText
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import uniffi.arcium_core.ChatEntry
import uniffi.arcium_core.ChatEntryState

/**
 * The line "ждёт получателя N дней" under an own text that is not final
 * (Queued, Pending, Transmitted) and was recorded a whole day or more ago.
 * Retries have no end, and the user did not see how long a text had waited.
 */
class WaitingTextTest {

    private val recorded = 1_700_000_000_000L
    private val minute = 60L * 1000
    private val hour = 60 * minute
    private val day = 24 * hour

    private fun entry(
        state: ChatEntryState = ChatEntryState.TRANSMITTED,
        outgoing: Boolean = true,
        at: Long = recorded,
    ) = ChatEntry(1uL, outgoing, state, at.toULong(), byteArrayOf(0x61), PlaintextText("hi"))

    @Test
    fun noLineBeforeAWholeDay() {
        assertNull(waitingText(entry(), recorded))
        assertNull(waitingText(entry(), recorded + 23 * hour + 59 * minute))
        assertNull(waitingText(entry(), recorded + day - 1))
    }

    @Test
    fun oneDayExactlyAtTwentyFourHours() {
        assertEquals("ждёт получателя 1 день", waitingText(entry(), recorded + 24 * hour))
        assertEquals("ждёт получателя 1 день", waitingText(entry(), recorded + 2 * day - 1))
    }

    @Test
    fun wholeDaysWithTheirRussianForms() {
        val expected = mapOf(
            2 to "ждёт получателя 2 дня",
            5 to "ждёт получателя 5 дней",
            11 to "ждёт получателя 11 дней",
            21 to "ждёт получателя 21 день",
            22 to "ждёт получателя 22 дня",
            25 to "ждёт получателя 25 дней",
        )
        for ((days, line) in expected) {
            assertEquals("$days days", line, waitingText(entry(), recorded + days * day))
            assertEquals("$days days and 23 h", line, waitingText(entry(), recorded + days * day + 23 * hour))
        }
    }

    @Test
    fun russianFormsBeyondTheFirstMonth() {
        val expected = mapOf(
            1L to "день", 2L to "дня", 4L to "дня", 5L to "дней", 10L to "дней",
            11L to "дней", 12L to "дней", 14L to "дней", 15L to "дней", 20L to "дней",
            21L to "день", 24L to "дня", 100L to "дней", 101L to "день", 104L to "дня",
            111L to "дней", 112L to "дней", 114L to "дней", 121L to "день", 1001L to "день",
        )
        for ((days, word) in expected) assertEquals("$days", word, daysWord(days))
    }

    @Test
    fun onlyOwnTextsStillBeingSentHaveTheLine() {
        val waits = mapOf(
            ChatEntryState.QUEUED to true,
            ChatEntryState.PENDING to true,
            ChatEntryState.TRANSMITTED to true,
            ChatEntryState.DELIVERED to false,
            ChatEntryState.NOT_DELIVERED to false,
            ChatEntryState.CANCELLED to false,
            ChatEntryState.RECEIVED to false,
        )
        assertEquals(ChatEntryState.entries.toSet(), waits.keys)
        for ((state, has) in waits) {
            val line = waitingText(entry(state), recorded + 3 * day)
            assertEquals("$state", if (has) "ждёт получателя 3 дня" else null, line)
        }
    }

    @Test
    fun deliveredAndNotDeliveredStayAsTheyWere() {
        for (state in listOf(ChatEntryState.DELIVERED, ChatEntryState.NOT_DELIVERED)) {
            assertNull("$state", waitingText(entry(state), recorded + day))
            assertNull("$state", waitingText(entry(state), recorded + 40 * day))
        }
    }

    @Test
    fun incomingEntriesHaveNoLine() {
        for (state in ChatEntryState.entries) {
            assertNull("$state", waitingText(entry(state, outgoing = false), recorded + 5 * day))
        }
    }

    @Test
    fun aClockBehindTheRecordShowsNothing() {
        assertNull(waitingText(entry(), recorded - 1))
        assertNull(waitingText(entry(), recorded - 3 * day))
        assertNull(waitingText(entry(), -1))
        assertNull(waitingText(entry(), Long.MIN_VALUE))
        val farFuture = ChatEntry(1uL, true, ChatEntryState.QUEUED, ULong.MAX_VALUE, byteArrayOf(), PlaintextText("hi"))
        assertNull(waitingText(farFuture, Long.MAX_VALUE))
    }

    @Test
    fun aRecordAtTheEpochCountsFromZero() {
        assertEquals("ждёт получателя 1 день", waitingText(entry(at = 0), day))
    }
}
