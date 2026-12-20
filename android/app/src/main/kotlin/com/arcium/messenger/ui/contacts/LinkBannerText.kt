package com.arcium.messenger.ui.contacts

import com.arcium.messenger.messaging.RelayLink
import uniffi.arcium_core.RelayFailure

/** What [LinkBanner] shows: its text, and whether it reads as a problem. */
internal data class BannerText(val text: String, val isProblem: Boolean)

/** The banner for [link]. Plain Kotlin, so it is tested without Compose. */
internal fun linkBannerText(link: RelayLink): BannerText = when (link) {
    RelayLink.NotConfigured ->
        BannerText("No relay configured: messages are not sent or received. Tap to set one.", true)
    RelayLink.NoIdentity -> BannerText("No identity yet.", true)
    is RelayLink.IdentityUnavailable ->
        BannerText("Your identity could not be read: messages are not sent or received.", true)
    RelayLink.Connecting -> BannerText("Connecting to the relay…", false)
    is RelayLink.Online -> when (val problem = link.problem) {
        null -> BannerText("Connected to the relay", false)
        else -> BannerText("Connected to the relay, but the last sync reported: $problem", true)
    }
    is RelayLink.Offline -> BannerText(offlineText(link.kind, link.networkAvailable), true)
}

/**
 * The banner of a round that stopped on a network failure of [kind]
 * (docs/NET-MESSAGING.md, section 7a). Each says what the app saw, and that
 * nothing is lost and messages wait; none accuses anyone or raises an
 * alarm (as tracker R-61 asks of a signal others can cause): a network on
 * the way, such as a Wi-Fi sign-in page, causes [RelayFailure.KEY_NOT_PROVEN]
 * as well as a changed relay. [networkAvailable], Android's view, only
 * changes the first words of [RelayFailure.UNREACHABLE]: for the others an
 * answer came, or nothing was tried.
 */
internal fun offlineText(kind: RelayFailure, networkAvailable: Boolean): String = when (kind) {
    RelayFailure.UNREACHABLE ->
        (if (networkAvailable) "Relay unreachable" else "No network") +
            ": messages wait on this device and are sent when it is back."
    RelayFailure.KEY_NOT_PROVEN ->
        "Could not confirm the relay: what answered could not prove it holds the relay's key, so no messages " +
            "were sent to it. A Wi-Fi sign-in page or a changed relay can cause this. " +
            "Messages wait on this device."
    RelayFailure.BAD_ANSWER ->
        "The reply on the relay connection was not in the expected form, so this sync stopped. " +
            "Nothing is lost: messages wait on this device, and the app tries again."
    RelayFailure.AUTH_FAILED ->
        "This device could not sign in to the relay, so this sync stopped. Check the relay " +
            "connection string in Settings. Nothing is lost: messages wait on this device."
    RelayFailure.BAD_ADDRESS ->
        "The relay address in Settings cannot be used, so nothing was tried. " +
            "Messages wait on this device."
}
