package com.arcium.messenger.messaging

import com.arcium.messenger.ui.contacts.BannerText
import com.arcium.messenger.ui.contacts.linkBannerText
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import uniffi.arcium_core.RelayFailure
import uniffi.arcium_core.SyncReport

/**
 * R-17: a round that reached the relay but failed on this device is shown as
 * a problem, not as a healthy link. The budget notice is not an error, and a
 * network error still means the relay was not reached.
 *
 * The kind of a network failure comes from the report as a type
 * ([SyncReport.relayFailure]), and each kind has its own banner text
 * ([linkBannerText], plain Kotlin, no Compose).
 */
class RelayLinkTest {

    private fun report(vararg errors: String, kind: RelayFailure? = null) = SyncReport(
        published = 0u,
        fetched = 0u,
        accepted = 0u,
        duplicates = 0u,
        sessionsAccepted = 0u,
        delivered = 0u,
        dropped = 0u,
        deferred = 0u,
        errors = errors.toList(),
        relayFailure = kind,
    )

    private fun link(vararg errors: String, network: Boolean = true, kind: RelayFailure? = null) =
        linkAfterRound(report(*errors, kind = kind), 7L) { network }

    @Test
    fun aCleanRoundIsOnlineWithoutAProblem() {
        assertEquals(RelayLink.Online(7L, null), link())
    }

    @Test
    fun theBudgetNoticeIsNotAProblem() {
        assertEquals(
            RelayLink.Online(7L, null),
            link("round budget exhausted: the rest follows in the next round"),
        )
    }

    @Test
    fun anErrorOnThisDeviceIsShownWhileOnline() {
        assertEquals(
            RelayLink.Online(7L, "storage error: key not found"),
            link("storage error: key not found"),
        )
        assertEquals(
            RelayLink.Online(7L, "handshake refused: one-time prekey unavailable"),
            link(
                "round budget exhausted: the rest follows in the next round",
                "handshake refused: one-time prekey unavailable",
                "storage error: key not found",
            ),
        )
    }

    @Test
    fun aNetworkErrorIsOfflineWhateverElseWasReported() {
        assertEquals(
            RelayLink.Offline("network: connection refused", networkAvailable = false),
            link("storage error: key not found", "network: connection refused", network = false),
        )
        assertEquals(
            RelayLink.Offline("network: timed out", networkAvailable = true),
            link("network: timed out"),
        )
    }

    /** The kind the report names is the link's, whatever the line says. */
    @Test
    fun anOfflineLinkCarriesTheKindTheReportNames() {
        for (kind in RelayFailure.entries) {
            assertEquals(
                RelayLink.Offline("network: x", networkAvailable = true, kind = kind),
                link("network: x", kind = kind),
            )
        }
        // A report that names no kind (not one this build's core makes)
        // reads as unreachable, as every network error did before.
        assertEquals(RelayFailure.UNREACHABLE, (link("network: x") as RelayLink.Offline).kind)
        // A kind with no network line changes nothing: the round reached
        // the relay.
        assertEquals(RelayLink.Online(7L, null), link(kind = RelayFailure.AUTH_FAILED))
    }

    private fun banner(kind: RelayFailure, network: Boolean = true): BannerText =
        linkBannerText(RelayLink.Offline("network: x", networkAvailable = network, kind = kind))

    @Test
    fun eachKindHasItsOwnBanner() {
        assertEquals(
            BannerText("Relay unreachable: messages wait on this device and are sent when it is back.", true),
            banner(RelayFailure.UNREACHABLE),
        )
        assertEquals(
            BannerText("No network: messages wait on this device and are sent when it is back.", true),
            banner(RelayFailure.UNREACHABLE, network = false),
        )
        assertEquals(
            BannerText(
                "Could not confirm the relay: what answered could not prove it holds the relay's key, so no messages " +
                    "were sent to it. A Wi-Fi sign-in page or a changed relay can cause this. " +
                    "Messages wait on this device.",
                true,
            ),
            banner(RelayFailure.KEY_NOT_PROVEN),
        )
        assertEquals(
            BannerText(
                "The reply on the relay connection was not in the expected form, so this sync stopped. " +
                    "Nothing is lost: messages wait on this device, and the app tries again.",
                true,
            ),
            banner(RelayFailure.BAD_ANSWER),
        )
        assertEquals(
            BannerText(
                "This device could not sign in to the relay, so this sync stopped. Check the relay " +
                    "connection string in Settings. Nothing is lost: messages wait on this device.",
                true,
            ),
            banner(RelayFailure.AUTH_FAILED),
        )
        assertEquals(
            BannerText(
                "The relay address in Settings cannot be used, so nothing was tried. " +
                    "Messages wait on this device.",
                true,
            ),
            banner(RelayFailure.BAD_ADDRESS),
        )
    }

    /**
     * Every kind reads apart from every other, and Android's network view
     * changes only the unreachable banner: the others say what answered,
     * or that nothing was tried.
     */
    @Test
    fun theBannersAreDistinctAndOnlyUnreachableDependsOnTheNetwork() {
        val texts = RelayFailure.entries.map { banner(it).text }
        assertEquals(texts.size, texts.toSet().size)
        for (kind in RelayFailure.entries) {
            if (kind != RelayFailure.UNREACHABLE) {
                assertEquals(banner(kind, network = true), banner(kind, network = false))
            }
            assertTrue(banner(kind).text, banner(kind).text.contains("wait on this device"))
        }
    }

    /** The other states keep the texts they had. */
    @Test
    fun theOtherBannersAreUnchanged() {
        assertEquals(
            BannerText("No relay configured: messages are not sent or received. Tap to set one.", true),
            linkBannerText(RelayLink.NotConfigured),
        )
        assertEquals(BannerText("No identity yet.", true), linkBannerText(RelayLink.NoIdentity))
        assertEquals(
            BannerText("Your identity could not be read: messages are not sent or received.", true),
            linkBannerText(RelayLink.IdentityUnavailable("x")),
        )
        assertEquals(BannerText("Connecting to the relay…", false), linkBannerText(RelayLink.Connecting))
        assertEquals(BannerText("Connected to the relay", false), linkBannerText(RelayLink.Online(1L)))
        assertEquals(
            BannerText("Connected to the relay, but the last sync reported: p", true),
            linkBannerText(RelayLink.Online(1L, "p")),
        )
    }
}
