package com.arcium.messenger.ui.chat

import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.arcium.messenger.ArciumApp
import com.arcium.messenger.messaging.RelayLink
import com.arcium.messenger.ui.peerKeyOrNull
import java.security.SecureRandom
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import uniffi.arcium_core.ChatEntry
import uniffi.arcium_core.CoreException
import uniffi.arcium_core.Conversation

data class ChatState(
    val conversation: Conversation? = null,
    val entries: List<ChatEntry> = emptyList(),
    val link: RelayLink = RelayLink.NotConfigured,
    val input: String = "",
    val sending: Boolean = false,
    val error: String? = null,
) {
    /**
     * The generated `toString` would print [input], the user's unsent draft.
     * This one prints `<redacted>` in its place and the other fields as
     * before; a field added later is not printed until it is added here. It
     * covers accidental formatting only: [input] is an ordinary `String`,
     * nothing wipes it, and code that reads it still gets the draft.
     */
    override fun toString(): String =
        "ChatState(conversation=$conversation, entries=$entries, link=$link, " +
            "input=<redacted>, sending=$sending, error=$error)"
}

/**
 * Shown, with nothing read or sent, when the route names no contact key
 * (`peerKeyOrNull`; tracker R-57).
 */
internal const val NO_CONTACT_ERROR = "This conversation cannot be opened: it names no contact."

/** Prefix of the error a failed reload shows; a later successful one clears it. */
internal const val READ_ERROR_PREFIX = "Could not read the conversation: "

/**
 * The state after a failed reload: the read error, replacing any error
 * shown before.
 */
internal fun ChatState.afterFailedReload(message: String?): ChatState =
    copy(error = READ_ERROR_PREFIX + message)

/**
 * The state after a successful reload. A read error a failed reload left is
 * cleared, because the conversation was read now; any other error (a text
 * not saved, a conflict not resolved) stays until the user acts on it.
 */
internal fun ChatState.afterReload(conversation: Conversation, entries: List<ChatEntry>): ChatState =
    copy(
        conversation = conversation,
        entries = entries,
        error = error?.takeUnless { it.startsWith(READ_ERROR_PREFIX) },
    )

/**
 * Whether [e], from `chat_send`, leaves open that the text was recorded.
 * Rust returns the entry, not an error, once the text is recorded, also when
 * committing it to the outbox fails: the entry then shows Queued and is sent
 * later. Of its errors only `RepeatableOutcomeUnknown` means the text may
 * have been recorded; any other means that call did not record it.
 */
internal fun mayHaveRecorded(e: CoreException): Boolean = e is CoreException.RepeatableOutcomeUnknown

/**
 * The error shown when `chat_send` fails. When [maybeSaved] (a call for
 * this text may have recorded it), the screen claims neither outcome: the
 * history, reloaded after the error, shows whether the text is there, and a
 * text there will be sent.
 */
internal fun sendErrorText(e: CoreException, maybeSaved: Boolean): String =
    if (maybeSaved) {
        "The message may already be saved: if it shows in the conversation, it will be sent. " +
            "If it does not, send it again."
    } else {
        "Not saved: ${e.message}. Send again to retry."
    }

/** Entries one "load earlier" step adds to what the screen shows. */
internal const val PAGE = 50

/** The most entries one `chat_entries_page` call returns (Rust `MAX_PAGE`). */
private const val MAX_PAGE = 200

/**
 * The newest [count] entries of a conversation, oldest first, read with
 * [fetch] (`chat_entries_page(peer, before, limit)`) page by page from the
 * newest back. Fewer if the history is shorter.
 */
internal fun loadWindow(count: Int, fetch: (before: ULong?, limit: UInt) -> List<ChatEntry>): List<ChatEntry> {
    val pages = ArrayDeque<List<ChatEntry>>()
    var have = 0
    var before: ULong? = null
    while (have < count) {
        val page = fetch(before, minOf(MAX_PAGE, count - have).toUInt())
        if (page.isEmpty()) break
        pages.addFirst(page)
        have += page.size
        val first = page.first().seq
        before = first
        if (first <= 1uL) break
    }
    return pages.flatten()
}

/**
 * Whether [entries], the newest entries of a conversation as [loadWindow]
 * reads them, hold every unread incoming entry. Rust counts as unread
 * ([unread], `Conversation.unread`) the incoming entries after the last one
 * seen, so they are the newest [unread] incoming entries of the history, and
 * [entries] holds them all exactly when it holds at least [unread] incoming
 * entries. A window that reached the beginning of the history holds every
 * entry, so this is then true as well. This holds when [entries] and
 * [unread] describe the same history: [readConversation] checks that too.
 *
 * Rust stops counting at [MAX_UNREAD], which then means "this many or more".
 * From there on the count cannot decide, and the window holds every unread
 * entry only if it begins no later than the entry after [seenSeq], the last
 * one seen (`Conversation.seenSeq`). (In a damaged store that holds no entry
 * up to the one after [seenSeq], this stays false and the count stays.)
 */
internal fun showsAllUnread(entries: List<ChatEntry>, unread: UInt, seenSeq: ULong): Boolean =
    if (unread < MAX_UNREAD.toUInt()) {
        entries.count { !it.outgoing }.toUInt() >= unread
    } else {
        entries.firstOrNull()?.let { it.seq <= seenSeq + 1uL } ?: false
    }

/** Where `Conversation.unread` stops counting (Rust `MAX_UNREAD`, `network/chat.rs`). */
internal const val MAX_UNREAD = 100

/** The unread count as the contact list shows it: exact below [MAX_UNREAD], "99+" from there on. */
internal fun unreadLabel(unread: UInt): String =
    if (unread < MAX_UNREAD.toUInt()) unread.toString() else "${MAX_UNREAD - 1}+"

/**
 * Reads the newest [window] entries with [fetch] and the conversation with
 * [conversation], and marks the conversation seen with [markSeen] only when
 * the window shows every unread incoming entry ([showsAllUnread]), the
 * conversation's newest entry is the window's newest, and [visible] (the app
 * is on screen, read just before the mark). `mark_seen` marks everything up
 * to the newest entry: while some unread text is outside the window, nothing
 * is marked, and the contact list keeps counting it until "load earlier"
 * brings it into the window. Returns the conversation as it stands after the
 * mark.
 *
 * A text recorded after the window's newest page was read (by a sync round,
 * or by the window's own later page reads) makes the conversation's newest
 * entry differ from the window's: nothing is marked. The next reload (the
 * round or send that recorded the text changes `MessengerService.revision`)
 * shows it, and marks if these rules then hold. One recorded between the
 * conversation read and [markSeen] is still marked; a mark bounded to a seq
 * in Rust would close that.
 */
internal fun readConversation(
    window: Int,
    visible: () -> Boolean,
    fetch: (before: ULong?, limit: UInt) -> List<ChatEntry>,
    conversation: () -> Conversation,
    markSeen: () -> Unit,
): Pair<Conversation, List<ChatEntry>> {
    val entries = loadWindow(window, fetch)
    val read = conversation()
    if (read.last?.seq != entries.lastOrNull()?.seq) return read to entries
    if (!showsAllUnread(entries, read.unread, read.seenSeq)) return read to entries
    // Only while the app is on screen: a chat left open in the background
    // must not mark texts seen that nobody saw. Returning to the app
    // reloads, and marks them then.
    if (!visible()) return read to entries
    markSeen()
    return conversation() to entries
}

/**
 * One conversation. The history, every message state and the session come
 * from Rust (`network/chat.rs`); this class holds only what the user is
 * typing, the id of a text whose recording has not been confirmed yet, and
 * how many of the newest entries are shown. The history is read in pages
 * (`chat_entries_page`): the newest [PAGE] first, more on request.
 *
 * Each logical message gets one random id when the user first sends it. If
 * recording it fails, the text and that id stay here, and sending again
 * repeats the call with the same id — Rust then returns what it already has
 * and never encrypts the text twice. A resend of a message that was given up
 * on (not delivered, or cancelled by the user) is a new message with a new
 * id, and only on the user's request.
 */
class ChatViewModel(savedState: SavedStateHandle) : ViewModel() {

    private val service = ArciumApp.messenger
    /**
     * The contact's key from the route; null when the route does not hold
     * one (tracker R-57). Then the screen shows [NO_CONTACT_ERROR] and
     * nothing is read or sent.
     */
    private val peer: ByteArray? = peerKeyOrNull(savedState.get<String>("peer"))

    private val _state = MutableStateFlow(ChatState())
    val state: StateFlow<ChatState> = _state

    /** The text being sent and the id it was first sent under. */
    private var unconfirmed: Pair<String, ByteArray>? = null

    /** A call for [unconfirmed] may have recorded it ([mayHaveRecorded]). */
    private var maybeSaved = false

    /** How many of the newest entries the screen shows; grows by [PAGE]. */
    @Volatile
    private var window = PAGE

    /** Set once the contact is deleted: there is nothing left to read. */
    @Volatile
    private var deleted = false

    /** A delete is in flight. */
    private var deleting = false

    init {
        if (peer == null) {
            _state.value = ChatState(error = NO_CONTACT_ERROR)
        } else {
            viewModelScope.launch { service.revision.collect { reload() } }
        }
        // Also without a peer: the banner then shows the relay's real state.
        viewModelScope.launch {
            service.link.collect { _state.value = _state.value.copy(link = it) }
        }
    }

    private suspend fun reload() {
        val peer = peer ?: return
        if (deleted) return
        try {
            val (conversation, entries) = service.call { m ->
                readConversation(
                    window,
                    visible = { service.visible.value },
                    fetch = { before, limit -> m.chatEntriesPage(peer, before, limit) },
                    conversation = { m.conversation(peer) },
                    markSeen = { m.markSeen(peer) },
                )
            }
            _state.value = _state.value.afterReload(conversation, entries)
        } catch (e: CoreException) {
            _state.value = _state.value.afterFailedReload(e.message)
        }
    }

    /**
     * Shows [PAGE] more of the older entries. Once they reach the oldest
     * unread text, this reload marks the conversation seen
     * ([readConversation]).
     */
    fun loadOlder() {
        window += PAGE
        viewModelScope.launch { reload() }
    }

    fun onInput(text: String) {
        _state.value = _state.value.copy(input = text)
    }

    fun send() {
        val text = _state.value.input.trim()
        if (text.isEmpty() || _state.value.sending) return
        val id = unconfirmed?.takeIf { it.first == text }?.second ?: newAppId().also { maybeSaved = false }
        unconfirmed = text to id
        record(text, id, clearInput = true)
    }

    /** Sends the text of a message given up on again, as a new message. */
    fun resend(entry: ChatEntry) {
        if (_state.value.sending) return
        record(entry.text.value, newAppId(), clearInput = false)
    }

    private fun record(text: String, id: ByteArray, clearInput: Boolean) {
        val peer = peer ?: return
        _state.value = _state.value.copy(sending = true, error = null)
        viewModelScope.launch {
            try {
                service.call { it.chatSend(peer, id, text) }
                if (clearInput) {
                    unconfirmed = null
                    if (_state.value.input.trim() == text) _state.value = _state.value.copy(input = "")
                }
                _state.value = _state.value.copy(sending = false)
            } catch (e: CoreException) {
                // Once a call may have recorded the text, a later failure for
                // the same id does not undo that: it can fail before Rust
                // reads the record.
                if (clearInput && mayHaveRecorded(e)) maybeSaved = true
                _state.value = _state.value.copy(
                    sending = false,
                    error = sendErrorText(e, mayHaveRecorded(e) || (clearInput && maybeSaved)),
                )
            }
            service.changed()
        }
    }

    /**
     * Gives up on an own text not yet delivered (Rust `cancel_text`): it is
     * not sent again and reads Cancelled, or Delivered if the receipt was
     * already here. On the sync thread, so no round in flight sends it once
     * more after this returns; later rounds never send it (Rust
     * `publish_pending` abandons a cancelled text instead). The call is the
     * service's (`callBetweenRounds`): leaving this screen while a round
     * still holds the sync thread does not drop it.
     */
    fun cancel(entry: ChatEntry) {
        val peer = peer ?: return
        viewModelScope.launch {
            try {
                service.callBetweenRounds { it.cancelText(peer, entry.appId) }
            } catch (e: CoreException) {
                // The mark may have been committed before the failure: a
                // text that shows Cancelled is not sent again either way.
                _state.value = _state.value.copy(
                    error = "Cancel failed: ${e.message}. If the message shows Cancelled, it is not sent again.",
                )
            }
            service.changed()
        }
    }

    /**
     * Starts the secure session again (Rust `reset_session`), on the sync
     * thread so that a round in flight does not use the old session after
     * it is given up. The next round starts the new one. Like [cancel], it
     * is not dropped when this screen is left first.
     */
    fun resetSession() {
        val peer = peer ?: return
        viewModelScope.launch {
            try {
                service.callBetweenRounds { it.resetSession(peer) }
            } catch (e: CoreException) {
                _state.value = _state.value.copy(error = "Not reset: ${e.message}")
            }
            service.changed()
        }
    }

    fun resolveConflict() {
        val peer = peer ?: return
        viewModelScope.launch {
            try {
                service.call { it.resolveSessionConflict(peer) }
            } catch (e: CoreException) {
                _state.value = _state.value.copy(error = "Not resolved: ${e.message}")
            }
            service.changed()
        }
    }

    /**
     * Deletes this contact on this device only (Rust `delete_contact`): the
     * card, the conversation, the session in any state and every text not
     * yet delivered. The contact is told nothing. On success [onDeleted]
     * runs, on the main thread, to leave the screen; on failure the error
     * is shown and the user can try again. If this screen is left before
     * the delete ran (a round held the sync thread), the contact is still
     * deleted, as long as the process lives; [onDeleted] and the error then
     * reach nobody.
     */
    fun deleteContact(onDeleted: () -> Unit) {
        // Called on the main thread: a second tap while one delete is in
        // flight, or after it succeeded, does nothing, so onDeleted runs once.
        val peer = peer ?: return
        if (deleting || deleted) return
        deleting = true
        viewModelScope.launch {
            try {
                // On the sync thread: a round in flight must not write this
                // contact's records again after they are deleted.
                service.callBetweenRounds { it.deleteContact(peer) }
                deleted = true
            } catch (e: CoreException) {
                _state.value = _state.value.copy(error = "Not deleted: ${e.message}")
            } finally {
                deleting = false
            }
            service.changed()
            if (deleted) onDeleted()
        }
    }

    private fun newAppId(): ByteArray = ByteArray(16).also { random.nextBytes(it) }

    private companion object {
        val random = SecureRandom()
    }
}
