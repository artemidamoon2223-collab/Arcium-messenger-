package com.arcium.messenger.ui.contacts

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Badge
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import com.arcium.messenger.messaging.RelayLink
import com.arcium.messenger.ui.chat.unreadLabel
import com.arcium.messenger.ui.toHex

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ContactsScreen(
    onOpenChat: (peerHex: String) -> Unit,
    onAddContact: () -> Unit,
    onOpenSettings: () -> Unit,
    viewModel: ContactsViewModel = viewModel(),
) {
    val state by viewModel.state.collectAsState()

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Arcium Messenger") },
                actions = {
                    IconButton(onClick = onOpenSettings, modifier = Modifier.testTag("openSettings")) {
                        Icon(Icons.Default.Settings, contentDescription = "Settings")
                    }
                },
            )
        },
        floatingActionButton = {
            FloatingActionButton(onClick = onAddContact, modifier = Modifier.testTag("openAddContact")) {
                Icon(Icons.Default.Add, contentDescription = "Add contact")
            }
        },
    ) { padding ->
        Column(Modifier.fillMaxSize().padding(padding)) {
            LinkBanner(state.link, onOpenSettings)
            state.error?.let {
                Text(it, color = MaterialTheme.colorScheme.error, modifier = Modifier.padding(16.dp))
            }
            LazyColumn(Modifier.fillMaxSize()) {
                if (state.conversations.isEmpty()) {
                    item {
                        Text(
                            "No contacts yet. Tap + to exchange contact cards with someone " +
                                "and compare fingerprints.",
                            modifier = Modifier.padding(16.dp),
                        )
                    }
                }
                items(state.conversations, key = { it.peer.toHex() }) { c ->
                    ListItem(
                        headlineContent = { Text(c.name) },
                        supportingContent = {
                            PreviewLine(contactPreview(c))
                        },
                        trailingContent = {
                            if (c.unread > 0u) Badge { Text(unreadLabel(c.unread)) }
                        },
                        modifier = Modifier
                            .testTag("contact:${c.name}")
                            .clickable { onOpenChat(c.peer.toHex()) },
                    )
                    HorizontalDivider()
                }
            }
        }
    }
}

/**
 * Only the app draws the icon, the label "You" and the colours; a contact's
 * text is always plain, whatever it says ([ContactPreview]).
 */
@Composable
internal fun PreviewLine(preview: ContactPreview) {
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        when (preview) {
            is ContactPreview.Warning -> {
                Icon(
                    Icons.Default.Warning,
                    contentDescription = "Warning from the app",
                    tint = MaterialTheme.colorScheme.error,
                    modifier = Modifier.size(16.dp).testTag("previewWarning"),
                )
                Text(preview.text, color = MaterialTheme.colorScheme.error, maxLines = 1)
            }
            is ContactPreview.Message -> {
                if (preview.own) {
                    Text(
                        "You",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSecondaryContainer,
                        modifier = Modifier
                            .background(MaterialTheme.colorScheme.secondaryContainer, RoundedCornerShape(4.dp))
                            .padding(horizontal = 4.dp)
                            .testTag("previewOwn"),
                    )
                }
                Text(preview.text, maxLines = 1, modifier = Modifier.testTag("previewText"))
            }
            ContactPreview.Empty -> Text("No messages yet", fontStyle = FontStyle.Italic, maxLines = 1)
        }
    }
}

/** What the app can and cannot do with the relay right now ([linkBannerText]). */
@Composable
fun LinkBanner(link: RelayLink, onOpenSettings: () -> Unit) {
    val (text, isProblem) = linkBannerText(link)
    Text(
        text,
        style = MaterialTheme.typography.bodySmall,
        color = if (isProblem) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = Modifier
            .fillMaxWidth()
            .testTag("link")
            .clickable(enabled = link == RelayLink.NotConfigured, onClick = onOpenSettings)
            .padding(horizontal = 16.dp, vertical = 6.dp),
    )
}
