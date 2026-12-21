package com.arcium.messenger.ui.chat

import uniffi.arcium_core.ChatEntry
import uniffi.arcium_core.ChatEntryState

/** One day in milliseconds: the age from which a waiting text says how long it has waited. */
internal const val WAITING_DAY_MS: Long = 24L * 60 * 60 * 1000

/** The states of an own text that the device still tries to deliver. */
private val WAITING_STATES = setOf(
    ChatEntryState.QUEUED,
    ChatEntryState.PENDING,
    ChatEntryState.TRANSMITTED,
)

/**
 * The line under an own text that has waited for its recipient a whole day
 * or more: "ждёт получателя N дней", N the whole days since [ChatEntry.timestampMs]
 * (the device's clock when the text was recorded). Null when there is
 * nothing to say: an incoming entry, a text in a final state (Delivered,
 * Not delivered, Cancelled), one younger than a day, or a clock [nowMs]
 * that reads earlier than the record. Says nothing about where the text
 * is: only how long ago it was written.
 */
internal fun waitingText(entry: ChatEntry, nowMs: Long): String? {
    if (!entry.outgoing || entry.state !in WAITING_STATES) return null
    if (nowMs < 0) return null
    val now = nowMs.toULong()
    if (now < entry.timestampMs) return null
    val days = ((now - entry.timestampMs) / WAITING_DAY_MS.toULong()).toLong()
    if (days < 1) return null
    return "ждёт получателя $days ${daysWord(days)}"
}

/** The Russian word for [days] after the number: 1 день, 2 дня, 5 дней, 11 дней, 21 день. */
internal fun daysWord(days: Long): String {
    val lastTwo = days % 100
    val last = days % 10
    return when {
        lastTwo in 11L..14L -> "дней"
        last == 1L -> "день"
        last in 2L..4L -> "дня"
        else -> "дней"
    }
}
