package com.arcium.messenger.ui.chat

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import com.arcium.messenger.ui.RefuseCoveredTouches
import com.arcium.messenger.ui.SecureDialogProperties
import com.arcium.messenger.ui.contacts.LinkBanner
import java.text.DateFormat
import java.util.Date
import uniffi.arcium_core.ChatEntry
import uniffi.arcium_core.ChatEntryState
import uniffi.arcium_core.ChatSessionState
import uniffi.arcium_core.Conversation

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ChatScreen(
    onBack: () -> Unit,
    onOpenSettings: () -> Unit,
    viewModel: ChatViewModel = viewModel(),
) {
    val state by viewModel.state.collectAsState()
    val list = rememberLazyListState()
    var confirmDelete by remember { mutableStateOf(false) }
    var confirmReset by remember { mutableStateOf(false) }
    var cancelTarget by remember { mutableStateOf<ChatEntry?>(null) }
    // To the newest entry when one arrives, not when older ones are loaded.
    val hasOlder = (state.entries.firstOrNull()?.seq ?: 1uL) > 1uL
    LaunchedEffect(state.entries.lastOrNull()?.seq) {
        if (state.entries.isNotEmpty()) list.animateScrollToItem(state.entries.size - 1 + if (hasOlder) 1 else 0)
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text(state.conversation?.name ?: "")
                        Text(
                            state.conversation?.fingerprint ?: "",
                            style = MaterialTheme.typography.labelSmall,
                        )
                    }
                },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                    }
                },
                actions = {
                    IconButton(
                        onClick = { confirmReset = true },
                        modifier = Modifier.testTag("resetSession"),
                    ) {
                        Icon(Icons.Filled.Refresh, contentDescription = "Reset secure session")
                    }
                    IconButton(
                        onClick = { confirmDelete = true },
                        modifier = Modifier.testTag("deleteContact"),
                    ) {
                        Icon(Icons.Filled.Delete, contentDescription = "Delete contact")
                    }
                },
            )
        },
        bottomBar = {
            MessageBar(
                input = state.input,
                onInput = viewModel::onInput,
                canSend = state.input.isNotBlank() && !state.sending,
                onSend = viewModel::send,
            )
        },
    ) { padding ->
        Column(Modifier.fillMaxSize().padding(padding)) {
            LinkBanner(state.link, onOpenSettings)
            state.conversation?.let {
                SessionBanner(it, hasQueued(state.entries), viewModel::resolveConflict)
            }
            state.error?.let {
                Text(
                    it,
                    color = MaterialTheme.colorScheme.error,
                    modifier = Modifier.padding(horizontal = 16.dp).testTag("chatError"),
                )
            }
            LazyColumn(
                state = list,
                modifier = Modifier.fillMaxSize().padding(horizontal = 8.dp).testTag("chatList"),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                if (hasOlder) {
                    item(key = "loadEarlier") {
                        TextButton(
                            onClick = viewModel::loadOlder,
                            modifier = Modifier.fillMaxWidth().testTag("loadEarlier"),
                        ) { Text("Load earlier messages") }
                    }
                }
                items(state.entries, key = { it.seq.toLong() }) { entry ->
                    Bubble(
                        entry,
                        onResend = { viewModel.resend(entry) },
                        onCancel = { cancelTarget = entry },
                    )
                }
            }
        }
    }

    if (confirmReset) {
        ResetSessionDialog(
            name = state.conversation?.name ?: "",
            onConfirm = {
                confirmReset = false
                viewModel.resetSession()
            },
            onDismiss = { confirmReset = false },
        )
    }

    if (confirmDelete) {
        DeleteContactDialog(
            onConfirm = {
                confirmDelete = false
                viewModel.deleteContact(onDeleted = onBack)
            },
            onDismiss = { confirmDelete = false },
        )
    }

    cancelTarget?.let { entry ->
        CancelTextDialog(
            name = state.conversation?.name ?: "",
            onConfirm = {
                cancelTarget = null
                viewModel.cancel(entry)
            },
            onDismiss = { cancelTarget = null },
        )
    }
}

/**
 * The field and the send button, above the system's navigation bar and, while
 * it is open, above the keyboard. A Scaffold adds no such space to its bottom
 * bar by itself. The keyboard's height includes the navigation bar's, and
 * [imePadding] adds only what [navigationBarsPadding] has not.
 */
@Composable
internal fun MessageBar(input: String, onInput: (String) -> Unit, canSend: Boolean, onSend: () -> Unit) {
    Row(
        modifier = Modifier.fillMaxWidth().navigationBarsPadding().imePadding().padding(8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        OutlinedTextField(
            value = input,
            onValueChange = onInput,
            modifier = Modifier.weight(1f).testTag("messageInput"),
            placeholder = { Text("Message") },
        )
        IconButton(onClick = onSend, enabled = canSend, modifier = Modifier.testTag("send")) {
            Icon(Icons.AutoMirrored.Filled.Send, contentDescription = "Send")
        }
    }
}

/**
 * Asks before giving up on a text: it will not be sent again, and a copy
 * the relay already holds may still arrive (Rust `cancel_text`).
 */
@Composable
internal fun CancelTextDialog(name: String, onConfirm: () -> Unit, onDismiss: () -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        modifier = Modifier.testTag("confirmCancelText"),
        properties = SecureDialogProperties,
        title = { Text("Stop sending?") },
        text = {
            Column {
                Text(
                    "This message will not be sent again. If a copy already reached the relay, " +
                        "$name may still receive it.",
                )
                RefuseCoveredTouches()
            }
        },
        confirmButton = {
            TextButton(onClick = onConfirm, modifier = Modifier.testTag("cancelTextConfirm")) {
                Text("Stop sending")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Keep") }
        },
    )
}

/**
 * Asks before deleting the contact: what goes, that it is local only, and
 * how two people start again.
 */
@Composable
internal fun DeleteContactDialog(onConfirm: () -> Unit, onDismiss: () -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        modifier = Modifier.testTag("confirmDeleteContact"),
        properties = SecureDialogProperties,
        title = { Text("Delete contact?") },
        text = {
            Column {
                Text(
                    "Deletes this contact, the conversation and every message not yet delivered — " +
                        "on this device only. To talk again, add their card again (if their app is " +
                        "not up to date, both of you delete each other and exchange cards).",
                )
                RefuseCoveredTouches()
            }
        },
        confirmButton = {
            TextButton(onClick = onConfirm, modifier = Modifier.testTag("deleteContactConfirm")) {
                Text("Delete")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        },
    )
}

/**
 * Asks before starting the secure session again (Rust `reset_session`):
 * texts committed to the current session and not yet delivered are given
 * up, and the contact switches when the new session's first message
 * reaches them.
 */
@Composable
internal fun ResetSessionDialog(name: String, onConfirm: () -> Unit, onDismiss: () -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        modifier = Modifier.testTag("confirmResetSession"),
        properties = SecureDialogProperties,
        title = { Text("Reset secure session?") },
        text = {
            Column {
                Text(
                    "Starts a new secure session with $name. Messages sent and not yet " +
                        "delivered, also ones shown as not sent yet, are marked not delivered; " +
                        "you can send them again. Queued messages, and ones you write after " +
                        "this, go in the new session. $name's device switches to it when the " +
                        "new session's first message reaches it. If $name's app is not up to " +
                        "date, the switch waits for the update, and messages written meanwhile " +
                        "will have to be sent again.",
                )
                RefuseCoveredTouches()
            }
        },
        confirmButton = {
            TextButton(onClick = onConfirm, modifier = Modifier.testTag("resetSessionConfirm")) {
                Text("Reset")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        },
    )
}

/**
 * Asks before giving up this device's side of a conflict (Rust
 * `resolve_session_conflict`). In a dialog because its window refuses covered
 * touches on every Android version, which the chat's own must not (see
 * [RefuseCoveredTouches]).
 */
@Composable
internal fun ResolveConflictDialog(name: String, onConfirm: () -> Unit, onDismiss: () -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        modifier = Modifier.testTag("confirmResolveConflict"),
        properties = SecureDialogProperties,
        title = { Text("Resolve the conflict?") },
        text = {
            // The words scroll, so that a large font cannot push the notice of
            // a refused touch out of the dialog.
            Column {
                Text(
                    "Gives up the secure session this device started with $name and waits for " +
                        "theirs. Messages sent and not yet delivered, also ones shown as not " +
                        "sent yet, are marked not delivered; you can send them again. Queued " +
                        "messages go in the new session.",
                    Modifier.weight(1f, fill = false).verticalScroll(rememberScrollState()),
                )
                RefuseCoveredTouches()
            }
        },
        confirmButton = {
            TextButton(onClick = onConfirm, modifier = Modifier.testTag("resolveConflictConfirm")) {
                Text("Resolve")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        },
    )
}

/** The session and anything that stops texts from going out, in words. */
@Composable
internal fun SessionBanner(c: Conversation, queued: Boolean, onResolve: () -> Unit) {
    val warnings = buildList {
        if (c.identityMismatch) {
            add(
                "⚠ The keys published for ${c.name} do not match the card you verified. " +
                    "Nothing was sent. Someone may be impersonating them; verify the " +
                    "fingerprint again.",
            )
        }
        if (c.handshakeRefused) {
            add("A secure session request from ${c.name} could not be accepted.")
        }
        if (c.peerReset) {
            add(
                "${c.name} started a new secure session. Messages you had not yet delivered " +
                    "are marked not delivered; you can send them again.",
            )
        }
        when (val s = c.session) {
            is ChatSessionState.Conflict -> add(
                "You and ${c.name} both started a secure session at the same time, so neither " +
                    "can be read by the other. " + if (s.canResolve) {
                        "Resolve it here: messages sent and not yet delivered will be marked " +
                            "not delivered, and you can send them again."
                    } else {
                        "Waiting for ${c.name} to resolve it on their device."
                    },
            )
            ChatSessionState.AwaitingPeer -> add("Waiting for ${c.name} to accept the secure session.")
            ChatSessionState.AwaitingPeerSession -> add("Waiting for ${c.name}'s secure session.")
            ChatSessionState.None, ChatSessionState.Established -> {}
        }
        if (c.note.isNotEmpty()) add(noteText(c.note, notePrefixedQueued(queued, c.session)))
    }
    if (warnings.isEmpty()) return
    Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 4.dp).testTag("sessionBanner")) {
        warnings.forEach {
            Text(
                it,
                style = MaterialTheme.typography.bodySmall,
                color = if (it.startsWith("⚠")) MaterialTheme.colorScheme.error else Color.Unspecified,
            )
        }
        val session = c.session
        if (session is ChatSessionState.Conflict && session.canResolve) {
            // Gone with the conflict: the contact may settle it meanwhile.
            var confirm by remember { mutableStateOf(false) }
            Button(onClick = { confirm = true }, modifier = Modifier.testTag("resolveConflict")) {
                Text("Resolve")
            }
            if (confirm) {
                ResolveConflictDialog(
                    name = c.name,
                    onConfirm = {
                        confirm = false
                        onResolve()
                    },
                    onDismiss = { confirm = false },
                )
            }
        }
    }
}

/** What an entry state means to the user. Delivered is the only claim about the peer. */
fun statusLabel(state: ChatEntryState): String = when (state) {
    ChatEntryState.QUEUED -> "Queued"
    ChatEntryState.PENDING -> "Not sent yet"
    ChatEntryState.TRANSMITTED -> "Sent to relay"
    ChatEntryState.DELIVERED -> "Delivered"
    ChatEntryState.NOT_DELIVERED -> "Not delivered"
    ChatEntryState.RECEIVED -> "Received"
    ChatEntryState.CANCELLED -> "Cancelled"
}

/**
 * Whether [entries], the part of the conversation the screen holds, include
 * an own text still waiting to go out. A queued text older than that window
 * is not seen; queued texts are normally the newest.
 */
internal fun hasQueued(entries: List<ChatEntry>): Boolean =
    entries.any { it.outgoing && it.state == ChatEntryState.QUEUED }

/**
 * The banner line for the contact's [note], a lowercase clause from the core.
 * "Messages are queued:" heads it only when a text is in fact [queued]: some
 * notes (a contact on a newer version of the app) come without any.
 */
internal fun noteText(note: String, queued: Boolean): String =
    if (queued) "Messages are queued: $note." else note.replaceFirstChar { it.uppercase() } + "."

/**
 * Whether the note is headed "Messages are queued:". Not on an established
 * session: its one note (the keys have not been renewed for a while,
 * version 3) does not hold texts back, though one may be queued for a
 * moment.
 */
internal fun notePrefixedQueued(queued: Boolean, session: ChatSessionState): Boolean =
    queued && session != ChatSessionState.Established

/** Whether the user may give up on [entry]: an own text not yet final. */
internal fun cancellable(entry: ChatEntry): Boolean =
    entry.outgoing && entry.state in setOf(
        ChatEntryState.QUEUED,
        ChatEntryState.PENDING,
        ChatEntryState.TRANSMITTED,
    )

/** Whether [entry] offers "Send again": an own text given up on, here or by the user. */
internal fun resendable(entry: ChatEntry): Boolean =
    entry.outgoing && (entry.state == ChatEntryState.NOT_DELIVERED || entry.state == ChatEntryState.CANCELLED)

@Composable
private fun Bubble(entry: ChatEntry, onResend: () -> Unit, onCancel: () -> Unit) {
    val status = statusLabel(entry.state)
    Box(Modifier.fillMaxWidth()) {
        Column(
            Modifier
                .align(if (entry.outgoing) Alignment.CenterEnd else Alignment.CenterStart)
                .widthIn(max = 300.dp)
                .background(
                    if (entry.outgoing) MaterialTheme.colorScheme.primaryContainer
                    else MaterialTheme.colorScheme.surfaceVariant,
                    RoundedCornerShape(12.dp),
                )
                .padding(10.dp)
                .testTag("msg")
                .semantics(mergeDescendants = true) { stateDescription = status },
        ) {
            Text(entry.text.value)
            Text(
                DateFormat.getTimeInstance(DateFormat.SHORT).format(Date(entry.timestampMs.toLong())) +
                    if (entry.outgoing) " · $status" else "",
                style = MaterialTheme.typography.labelSmall,
            )
            // Read at each composition: a reload of the chat brings it up to date.
            waitingText(entry, System.currentTimeMillis())?.let {
                Text(it, style = MaterialTheme.typography.labelSmall, modifier = Modifier.testTag("waiting"))
            }
            if (resendable(entry)) {
                TextButton(onClick = onResend) { Text("Send again") }
            }
            if (cancellable(entry)) {
                TextButton(onClick = onCancel, modifier = Modifier.testTag("cancelText")) { Text("Cancel") }
            }
        }
    }
}
