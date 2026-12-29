package com.arcium.messenger.messaging

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import com.arcium.messenger.ffi.ArciumCoreWrapper
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import uniffi.arcium_core.CoreException
import uniffi.arcium_core.NetworkMessenger
import uniffi.arcium_core.RelayFailure
import uniffi.arcium_core.SyncReport

/** Where this device stands with the relay, for the UI. */
sealed interface RelayLink {
    /** No relay configured: nothing is sent or fetched. */
    data object NotConfigured : RelayLink

    /** No identity yet: onboarding has not finished. */
    data object NoIdentity : RelayLink

    /**
     * The identity could not be read: an error, not [NoIdentity]. Nothing is
     * sent, fetched or created; the read is retried.
     */
    data class IdentityUnavailable(val reason: String) : RelayLink

    data object Connecting : RelayLink

    /**
     * The last round reached the relay. [problem] is the first other error
     * that round reported (a storage or session error, a refused handshake,
     * a relay refusal), or null if there was none: a round that reached the
     * relay but failed on this device must not read as healthy (R-17).
     */
    data class Online(val atMs: Long, val problem: String? = null) : RelayLink

    /**
     * The last round did not reach the relay, or stopped on a network
     * failure; [networkAvailable] is Android's view. [kind] is what sort of
     * failure the core saw (`RelayFailure`, docs/NET-MESSAGING.md section
     * 7a), read from the report as a type, never from [reason]'s text.
     */
    data class Offline(
        val reason: String,
        val networkAvailable: Boolean,
        val kind: RelayFailure = RelayFailure.UNREACHABLE,
    ) : RelayLink
}

/** How `CoreError::Network` is rendered in a sync report. */
internal const val NETWORK_ERROR = "network:"

/**
 * The start of the line a round adds when its time budget ran out
 * (`BUDGET_EXHAUSTED` in crates/mobile-ffi/src/network.rs). It is not an
 * error: the next round continues (docs/NET-MESSAGING.md, section 7).
 */
internal const val BUDGET_NOTICE = "round budget exhausted"

/**
 * Where this device stands after a round that produced [report]. A network
 * error means the relay was not reached ([RelayLink.Offline], with the
 * kind the report names, or [RelayFailure.UNREACHABLE] if it names none);
 * any other error, except the budget notice, is kept as
 * [RelayLink.Online.problem].
 */
internal fun linkAfterRound(report: SyncReport, nowMs: Long, networkAvailable: () -> Boolean): RelayLink {
    val networkError = report.errors.firstOrNull { it.startsWith(NETWORK_ERROR) }
    return if (networkError == null) {
        RelayLink.Online(
            atMs = nowMs,
            problem = report.errors.firstOrNull { !it.startsWith(BUDGET_NOTICE) },
        )
    } else {
        RelayLink.Offline(
            reason = networkError,
            networkAvailable = networkAvailable(),
            kind = report.relayFailure ?: RelayFailure.UNREACHABLE,
        )
    }
}

/**
 * Runs [block] on [dispatcher] as a coroutine of [owner] and waits for its
 * result. Cancelling the caller ends only the wait: [block] still runs, also
 * when it had not started yet (it was queued behind other work of
 * [dispatcher]). Its result or exception then reaches nobody, and
 * [whenCallerGone] runs once [block] has ended, in place of whatever the
 * caller would have done next. A caller that stays gets the result or the
 * exception, and [whenCallerGone] does not run.
 *
 * [owner] must never be cancelled and must hold a `SupervisorJob`: with an
 * ordinary job, the first [block] that throws would cancel [owner], and
 * every later call would end at once without running.
 */
internal suspend fun <T> runOutlivingCaller(
    owner: CoroutineScope,
    dispatcher: CoroutineDispatcher,
    whenCallerGone: () -> Unit,
    block: () -> T,
): T {
    val call = owner.async(dispatcher) { block() }
    try {
        return call.await()
    } catch (e: CancellationException) {
        // [owner] is never cancelled and [block] does not suspend, so this
        // is the caller's own cancellation. At once if the call has ended.
        call.invokeOnCompletion { whenCallerGone() }
        throw e
    }
}

/**
 * The one [NetworkMessenger] of this process and the loop that syncs it.
 *
 * All messaging state lives in Rust (docs/NET-MESSAGING.md, sections 5 and
 * 10): this class only decides *when* `syncConversations` runs, and tells the
 * UI when to read again ([revision]). It keeps no message, session or
 * delivery state of its own.
 *
 * Sync runs while the app is visible ([syncWhileVisible], driven by the
 * activity's lifecycle) and, if the user turned background receive on, from
 * [BackgroundReceiveService] ([syncInBackground]). Both run the same loop, one
 * at a time: after a round in which something arrived, again after
 * [ACTIVE_DELAY_MS], otherwise after [idleDelayMs] (4 s on screen, 30 s in the
 * background), backing off to
 * [MAX_BACKOFF_MS] while the relay is unreachable, and at once when the user
 * sends or Android reports a network. Without background receive nothing
 * runs while the app is in the background: messages wait on the relay until
 * it is opened again.
 */
class MessengerService(
    context: Context,
    private val core: ArciumCoreWrapper,
    val relay: RelaySettings,
    val background: BackgroundSettings,
) {
    private val connectivity = checkNotNull(context.getSystemService(ConnectivityManager::class.java))

    private val _link = MutableStateFlow<RelayLink>(RelayLink.NotConfigured)
    val link: StateFlow<RelayLink> = _link

    private val _revision = MutableStateFlow(0L)

    /** Changes whenever stored conversation state may have changed. */
    val revision: StateFlow<Long> = _revision

    private val wake = Channel<Unit>(Channel.CONFLATED)

    /** Rust calls may block on the store or the network: one thread for sync. */
    @OptIn(ExperimentalCoroutinesApi::class)
    private val syncDispatcher = Dispatchers.IO.limitedParallelism(1)

    /**
     * Held by the one loop that runs ([syncLoop]): the visible app's and the
     * background service's never run side by side, so neither doubles the
     * pace of rounds. The other waits until the holder is cancelled.
     */
    private val loopLock = Mutex()

    /**
     * Owns the calls of [callBetweenRounds]. Never cancelled: this object
     * lives as long as the process, and an action the user confirmed must
     * not end with the screen that started it.
     */
    private val actions = CoroutineScope(SupervisorJob())

    /** Callers of [syncWhileVisible] running or waiting for [loopLock]. */
    private val visibleCount = AtomicInteger()

    private val _visible = MutableStateFlow(false)

    /**
     * The app is on screen (some caller of [syncWhileVisible] is active). A
     * chat screen marks texts seen only then, so a text recorded while the
     * app is in the background stays unread.
     */
    val visible: StateFlow<Boolean> = _visible

    private var messenger: NetworkMessenger? = null
    private var messengerRelay: String? = null

    /**
     * The messenger for the configured relay. Local calls (history, contacts,
     * queuing a text) work without one being reachable; with no relay
     * configured the address is empty and only network calls fail.
     */
    @Synchronized
    fun messenger(): NetworkMessenger {
        val address = relay.address.value.orEmpty()
        val current = messenger
        if (current != null && messengerRelay == address) return current
        // A new relay starts a new messenger: its in-memory retransmission
        // clock restarts, so everything pending is sent once more.
        // The one before it is not closed here: a [call] on another thread
        // may still hold it between two of its calls, and a call on a closed
        // object throws IllegalStateException, which no screen catches. The
        // UniFFI cleaner frees it once nothing refers to it.
        return core.networkMessenger(address).also {
            messenger = it
            messengerRelay = address
            current?.close()
        }
    }

    /** Runs [block] against the messenger off the main thread. */
    suspend fun <T> call(block: (NetworkMessenger) -> T): T =
        withContext(Dispatchers.IO) { block(messenger()) }

    /**
     * Runs [block] against the messenger on the sync thread, so it never
     * overlaps a sync round. For deleting a contact: a round in flight could
     * otherwise write that contact's records (its flags, its history) again
     * after they were deleted. For cancelling a text: a round in flight could
     * otherwise send it once more after the cancel returned.
     *
     * The call belongs to this service, not to its caller
     * ([runOutlivingCaller]): while a round holds the sync thread it waits,
     * and it still runs if the caller is cancelled meanwhile (the user
     * confirmed the action and left the screen), for as long as the process
     * lives. A caller that is gone cannot call [changed] afterwards, so this
     * service then does; one that stays does it itself, as before.
     */
    suspend fun <T> callBetweenRounds(block: (NetworkMessenger) -> T): T =
        runOutlivingCaller(actions, syncDispatcher, whenCallerGone = ::changed) { block(messenger()) }

    /** Local state changed (a text queued, a contact added): read again and sync soon. */
    fun changed() {
        // Atomic: after [callBetweenRounds] this can run on the sync thread.
        _revision.update { it + 1 }
        wake.trySend(Unit)
    }

    /**
     * Syncs until cancelled. Call from a lifecycle-bound coroutine that runs
     * only while the app is visible. While the background service runs the
     * loop, this waits for it instead of running a second one.
     */
    suspend fun syncWhileVisible() {
        visibleCount.incrementAndGet()
        setVisible()
        try {
            syncLoop(onNewIncoming = null)
        } finally {
            visibleCount.decrementAndGet()
            setVisible()
        }
    }

    /**
     * Updates [visible]. On a change, the running loop wakes so it takes the
     * new pace now ([idleDelayMs]), and screens read again: on returning to
     * the app, an open chat marks what arrived meanwhile as seen.
     */
    private fun setVisible() {
        val now = visibleCount.get() > 0
        if (_visible.value != now) {
            _visible.value = now
            changed()
        }
    }

    /**
     * Syncs until cancelled, for [BackgroundReceiveService]. Calls
     * [onNewIncoming] after a round that recorded a text from a contact while
     * the app was not visible ([notifyAfterRound]). While the visible app
     * runs the loop, this waits for it.
     */
    suspend fun syncInBackground(onNewIncoming: () -> Unit) {
        syncLoop(onNewIncoming)
    }

    private suspend fun syncLoop(onNewIncoming: (() -> Unit)?) {
        loopLock.withLock {
            val callback = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    wake.trySend(Unit)
                }

                override fun onLost(network: Network) {
                    wake.trySend(Unit)
                }
            }
            connectivity.registerDefaultNetworkCallback(callback)
            try {
                // What the next round is compared with, read only when someone
                // is told about new texts.
                var newest = if (onNewIncoming != null) readNewestEntries() else null
                var backoff = ACTIVE_DELAY_MS
                while (true) {
                    val report = round()
                    // Only a round that accepted a message is looked at: a text
                    // from the relay is accepted and recorded in the same round.
                    // One recorded later (a crash in between) shows at the next look.
                    if (onNewIncoming != null && report != null && report.accepted > 0u) {
                        val now = readNewestEntries()
                        if (notifyAfterRound(newest, now, visible = visibleCount.get() > 0)) onNewIncoming()
                        if (now != null) newest = now
                    }
                    val delayMs = report?.let {
                        if (it.reachedRelay()) {
                            backoff = ACTIVE_DELAY_MS
                            if (it.busy()) ACTIVE_DELAY_MS else idleDelayMs(visibleCount.get() > 0)
                        } else {
                            backoff = (backoff * 2).coerceAtMost(MAX_BACKOFF_MS)
                            backoff
                        }
                    } ?: if (_link.value is RelayLink.IdentityUnavailable) MAX_BACKOFF_MS else Long.MAX_VALUE
                    withTimeoutOrNull(delayMs) { wake.receive() }
                }
            } finally {
                connectivity.unregisterNetworkCallback(callback)
            }
        }
    }

    /** [newestEntries] of every conversation, or null if they could not be read. */
    private suspend fun readNewestEntries(): Map<String, NewestEntry>? = try {
        withContext(syncDispatcher) { newestEntries(messenger().conversations()) }
    } catch (e: CoreException) {
        null
    }

    /** One sync round; null if none can run (no relay, no identity, identity unreadable). */
    private suspend fun round(): SyncReport? {
        if (relay.address.value == null) {
            _link.value = RelayLink.NotConfigured
            return null
        }
        val hasIdentity = try {
            withContext(syncDispatcher) { core.loadIdentityPublicKey() != null }
        } catch (e: CoreException) {
            // Caught here so the loop keeps running; it never creates one.
            _link.value = RelayLink.IdentityUnavailable(e.message.orEmpty())
            return null
        }
        if (!hasIdentity) {
            _link.value = RelayLink.NoIdentity
            return null
        }
        val report = withContext(syncDispatcher) {
            if (_link.value !is RelayLink.Online) _link.value = RelayLink.Connecting
            messenger().syncConversations()
        }
        _link.value = linkAfterRound(report, System.currentTimeMillis()) { networkAvailable() }
        // In the background, screens read again only when the round changed
        // something, so an idle round decrypts no history.
        if (visibleCount.get() > 0 || report.busy() || report.published > 0u) _revision.update { it + 1 }
        return report
    }

    private fun networkAvailable(): Boolean {
        val caps = connectivity.getNetworkCapabilities(connectivity.activeNetwork) ?: return false
        return caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
    }

    private fun SyncReport.reachedRelay() = errors.none { it.startsWith(NETWORK_ERROR) }

    /**
     * Something arrived this round, so more may follow soon (receipts,
     * replies). Retransmissions alone do not count: waiting for an offline
     * contact must not keep the fast pace.
     */
    private fun SyncReport.busy() = accepted > 0u || delivered > 0u || sessionsAccepted > 0u

    private companion object {
        const val ACTIVE_DELAY_MS = 1_500L
        const val MAX_BACKOFF_MS = 30_000L
    }
}
