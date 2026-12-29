package com.arcium.messenger.messaging

import androidx.test.ext.junit.runners.AndroidJUnit4
import com.arcium.messenger.ArciumApp
import com.arcium.messenger.startup.StartupState
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertSame
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The app's own [MessengerService] and the real Rust messenger: a screen
 * reads a conversation in several calls inside one `call` block, and the
 * user can save another relay between two of them. The block then still holds
 * the messenger of the relay before. On the emulator only; the two addresses
 * are never connected to.
 */
@RunWith(AndroidJUnit4::class)
class RelayChangeInstrumentationTest {

    @Test
    fun aBlockThatHoldsTheMessengerGoesOnAfterTheRelayChanged(): Unit = runBlocking {
        withTimeout(240_000) {
            // The application object starts it when the process starts.
            ArciumApp.startup.state.first { it == StartupState.Ready }
            val service = ArciumApp.messenger
            val before = service.relay.address.value
            try {
                service.relay.set("127.0.0.1:1")
                service.call { held ->
                    held.conversations()
                    // Another screen or the sync loop asks after the change.
                    service.relay.set("127.0.0.1:2")
                    val next = service.messenger()
                    assertNotSame("a new relay needs a new messenger", held, next)
                    assertSame("one messenger per relay", next, service.messenger())
                    // Threw IllegalStateException when the change closed it.
                    held.conversations()
                    next.conversations()
                }
            } finally {
                if (before == null) service.relay.clear() else service.relay.set(before)
            }
        }
    }
}
