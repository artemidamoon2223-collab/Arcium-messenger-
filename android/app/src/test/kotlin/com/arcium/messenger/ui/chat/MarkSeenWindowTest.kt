package com.arcium.messenger.ui.chat

import com.arcium.messenger.ffi.PlaintextText
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import uniffi.arcium_core.ChatEntry
import uniffi.arcium_core.ChatEntryState
import uniffi.arcium_core.ChatSessionState
import uniffi.arcium_core.Conversation

/**
 * An open chat marked the whole history seen after showing only the newest
 * [PAGE] entries, so unread texts above the window lost their count in the
 * contact list. [readConversation] now marks only when the window holds
 * every unread incoming entry, nothing arrived after the window was read,
 * and the app is still on screen. The fake answers as `network/chat.rs` does:
 * `chat_entries_page` as in [LoadWindowTest], `unread` counts the incoming
 * entries after the last one seen, `mark_seen` marks up to the newest entry.
 */
class MarkSeenWindowTest {

    private class FakeChat {
        val entries = mutableListOf<ChatEntry>()
        var seen = 0uL
        var marks = 0

        fun add(count: Int, outgoing: Boolean) = repeat(count) {
            val seq = entries.size.toULong() + 1uL
            val state = if (outgoing) ChatEntryState.DELIVERED else ChatEntryState.RECEIVED
            entries += ChatEntry(seq, outgoing, state, seq, byteArrayOf(), PlaintextText("m$seq"))
        }

        fun page(before: ULong?, limit: UInt): List<ChatEntry> {
            assertTrue("limit $limit", limit in 1u..200u)
            val last = entries.size.toULong()
            val end = minOf(before?.minus(1uL) ?: last, last)
            if (end == 0uL) return emptyList()
            val start = if (end >= limit.toULong()) end - limit.toULong() + 1uL else 1uL
            return entries.subList((start - 1uL).toInt(), end.toInt()).toList()
        }

        /** As Rust counts: up to [MAX_UNREAD], which means "this many or more". */
        fun unread(): UInt = minOf(entries.count { it.seq > seen && !it.outgoing }, MAX_UNREAD).toUInt()

        fun conversation() = Conversation(
            ByteArray(32) { 1 }, "Bob", "fp", ChatSessionState.Established, false, false, false, "",
            unread(), entries.lastOrNull(), seen,
        )

        fun markSeen() {
            marks++
            seen = entries.size.toULong()
        }

        /** One reload of the chat screen showing the newest [window] entries. */
        fun reload(window: Int, visible: Boolean = true): Pair<Conversation, List<ChatEntry>> =
            readConversation(window, { visible }, this::page, this::conversation, this::markSeen)
    }

    @Test
    fun fiftyOneUnreadKeepTheirCountUntilLoadEarlierShowsThemAll() {
        val chat = FakeChat()
        chat.add(51, outgoing = false)

        val (shown, entries) = chat.reload(PAGE)
        assertEquals(50, entries.size)
        assertEquals("the oldest unread text is not shown", 2uL, entries.first().seq)
        assertEquals(0, chat.marks)
        assertEquals(51u, chat.unread())
        assertEquals(51u, shown.unread)

        val (after, all) = chat.reload(PAGE + PAGE)
        assertEquals(51, all.size)
        assertEquals(1, chat.marks)
        assertEquals(0u, chat.unread())
        assertEquals(0u, after.unread)
    }

    @Test
    fun fiftyOrFewerUnreadAreMarkedAtOnce() {
        for (n in listOf(0, 1, 49, 50)) {
            val chat = FakeChat()
            chat.add(n, outgoing = false)
            val (shown, _) = chat.reload(PAGE)
            assertEquals("n=$n", 1, chat.marks)
            assertEquals("n=$n", 0u, chat.unread())
            assertEquals("n=$n", 0u, shown.unread)
        }
    }

    @Test
    fun aLongHistoryWithFiftyUnreadIsMarkedAtOnce() {
        val chat = FakeChat()
        chat.add(150, outgoing = false)
        chat.markSeen()
        chat.marks = 0
        chat.add(50, outgoing = false)
        chat.reload(PAGE)
        assertEquals(1, chat.marks)
        assertEquals(0u, chat.unread())
    }

    @Test
    fun ownTextsThatPushUnreadOutOfTheWindowDoNotLetItBeMarked() {
        val chat = FakeChat()
        chat.add(30, outgoing = false)
        chat.add(30, outgoing = true)
        chat.reload(PAGE)
        assertEquals(0, chat.marks)
        assertEquals(30u, chat.unread())
        chat.reload(PAGE + PAGE)
        assertEquals(1, chat.marks)
        assertEquals(0u, chat.unread())
    }

    @Test
    fun aChatOpenInTheBackgroundMarksNothing() {
        for (n in listOf(1, 51)) {
            val chat = FakeChat()
            chat.add(n, outgoing = false)
            val (shown, _) = chat.reload(PAGE + PAGE, visible = false)
            assertEquals("n=$n", 0, chat.marks)
            assertEquals("n=$n", n.toUInt(), shown.unread)
        }
    }

    @Test
    fun aTextThatArrivesAfterTheWindowWasReadIsNotMarked() {
        val chat = FakeChat()
        chat.add(10, outgoing = false)
        val (shown, entries) = readConversation(
            PAGE,
            { true },
            chat::page,
            conversation = {
                if (chat.entries.size == 10) chat.add(1, outgoing = false)
                chat.conversation()
            },
            markSeen = chat::markSeen,
        )
        assertEquals("the window reached the beginning", 1uL, entries.first().seq)
        assertEquals(10, entries.size)
        assertEquals(0, chat.marks)
        assertEquals(11u, shown.unread)
    }

    @Test
    fun aTextThatArrivesWhileTheWindowHasRoomToSpareIsNotMarkedUntilShown() {
        val chat = FakeChat()
        chat.add(99, outgoing = false)
        chat.markSeen()
        chat.marks = 0
        chat.add(1, outgoing = false)
        val (shown, entries) = readConversation(
            PAGE,
            { true },
            chat::page,
            conversation = {
                if (chat.entries.size == 100) chat.add(1, outgoing = false)
                chat.conversation()
            },
            markSeen = chat::markSeen,
        )
        assertEquals("the window holds 50 incoming, more than the 2 unread", 100uL, entries.last().seq)
        assertEquals(0, chat.marks)
        assertEquals(2u, shown.unread)

        val (after, now) = chat.reload(PAGE)
        assertEquals(101uL, now.last().seq)
        assertEquals(1, chat.marks)
        assertEquals(0u, after.unread)
    }

    @Test
    fun aTextRecordedWhileAnOlderPageIsReadIsNotMarked() {
        val chat = FakeChat()
        chat.add(299, outgoing = false)
        chat.markSeen()
        chat.marks = 0
        chat.add(1, outgoing = false)
        var pages = 0
        val (shown, entries) = readConversation(
            250,
            { true },
            fetch = { before, limit ->
                if (++pages == 2) chat.add(1, outgoing = false)
                chat.page(before, limit)
            },
            conversation = chat::conversation,
            markSeen = chat::markSeen,
        )
        assertEquals(2, pages)
        assertEquals(250, entries.size)
        assertEquals(300uL, entries.last().seq)
        assertEquals(0, chat.marks)
        assertEquals(2u, shown.unread)
    }

    @Test
    fun leavingTheAppWhileTheWindowIsReadMarksNothing() {
        val chat = FakeChat()
        chat.add(10, outgoing = false)
        var onScreen = true
        val (shown, _) = readConversation(
            PAGE,
            { onScreen },
            fetch = { before, limit ->
                onScreen = false
                chat.page(before, limit)
            },
            conversation = chat::conversation,
            markSeen = chat::markSeen,
        )
        assertEquals(0, chat.marks)
        assertEquals(10u, shown.unread)
    }

    @Test
    fun showsAllUnreadCountsOnlyIncomingEntries() {
        val chat = FakeChat()
        chat.add(2, outgoing = false)
        chat.add(3, outgoing = true)
        assertTrue(showsAllUnread(chat.entries, 2u, 0uL))
        assertFalse(showsAllUnread(chat.entries, 3u, 0uL))
        assertTrue(showsAllUnread(emptyList(), 0u, 0uL))
    }

    /**
     * At the cap the count says "this many or more", so it cannot tell
     * whether the window holds every unread text: 100 incoming entries in
     * the window are not all of 130. The window has to reach the entry
     * after the last one seen.
     */
    @Test
    fun moreUnreadThanTheCountShowsAreMarkedOnlyOnceTheWindowReachesTheFirst() {
        val chat = FakeChat()
        chat.add(20, outgoing = false)
        chat.markSeen()
        chat.marks = 0
        chat.add(MAX_UNREAD + 30, outgoing = false)

        val (shown, entries) = chat.reload(MAX_UNREAD)
        assertEquals(MAX_UNREAD, entries.count { !it.outgoing })
        assertEquals(MAX_UNREAD.toUInt(), shown.unread)
        assertEquals(0, chat.marks)

        chat.reload(MAX_UNREAD + 29)
        assertEquals("one entry short of the first unread", 0, chat.marks)

        val (after, _) = chat.reload(MAX_UNREAD + 30)
        assertEquals(1, chat.marks)
        assertEquals(0u, after.unread)
    }

    @Test
    fun theContactListShowsTheCapAsNinetyNinePlus() {
        assertEquals("1", unreadLabel(1u))
        assertEquals("99", unreadLabel(99u))
        assertEquals("99+", unreadLabel(100u))
    }

    @Test
    fun atTheCapOnlyTheLastEntrySeenDecides() {
        val chat = FakeChat()
        chat.add(3, outgoing = false)
        val cap = MAX_UNREAD.toUInt()
        assertTrue("the window starts right after the last entry seen", showsAllUnread(chat.entries, cap, 0uL))
        assertTrue(showsAllUnread(chat.entries.drop(1), cap, 1uL))
        assertFalse(showsAllUnread(chat.entries.drop(1), cap, 0uL))
        assertFalse(showsAllUnread(emptyList(), cap, 0uL))
    }
}
