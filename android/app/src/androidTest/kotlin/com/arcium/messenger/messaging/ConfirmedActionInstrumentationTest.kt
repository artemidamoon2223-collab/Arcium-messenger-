package com.arcium.messenger.messaging

import androidx.test.ext.junit.runners.AndroidJUnit4
import com.arcium.messenger.ArciumApp
import com.arcium.messenger.startup.StartupState
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The app's own [MessengerService]: an action the user confirmed in a chat
 * (cancel a text, reset the session, delete the contact) goes through
 * `callBetweenRounds`, and must still run when the chat screen is left while
 * a sync round holds the sync thread. Here a first call holds that thread as
 * a round would, and the scope that is cancelled stands for the screen. The
 * blocks touch no stored state. On the emulator only.
 */
@RunWith(AndroidJUnit4::class)
class ConfirmedActionInstrumentationTest {

    private fun waitUntil(what: String, condition: () -> Boolean) {
        val until = System.currentTimeMillis() + 60_000
        while (!condition()) {
            assertTrue("timed out waiting for $what", System.currentTimeMillis() < until)
            Thread.sleep(100)
        }
    }

    @Test
    fun aCallWaitingForTheSyncThreadRunsAfterItsCallerIsCancelledAndScreensReadAgain() {
        // The application object starts it when the process starts.
        waitUntil("start-up") { ArciumApp.startup.state.value == StartupState.Ready }
        val service = ArciumApp.messenger

        val holding = CountDownLatch(1)
        val release = CountDownLatch(1)
        val holder = CoroutineScope(Dispatchers.Default).launch {
            service.callBetweenRounds {
                holding.countDown()
                release.await()
            }
        }
        try {
            assertTrue("the sync thread was never free", holding.await(180, TimeUnit.SECONDS))

            val ran = CountDownLatch(1)
            val screen = CoroutineScope(Job() + Dispatchers.Unconfined)
            screen.launch { service.callBetweenRounds { ran.countDown() } }
            // It waits for the sync thread: nothing ran yet.
            assertFalse("the call ran while the sync thread was held", ran.await(500, TimeUnit.MILLISECONDS))

            screen.cancel()
            val before = service.revision.value
            release.countDown()

            assertTrue("the call was dropped with its caller", ran.await(60, TimeUnit.SECONDS))
            // Its caller is gone, so the service tells screens to read again.
            waitUntil("the revision to change") { service.revision.value > before }
        } finally {
            release.countDown()
            runBlocking { withTimeout(60_000) { holder.join() } }
        }
    }

    /**
     * The calls share one owner. A call whose block throws (Rust refused the
     * action) must not end that owner: the next confirmed action still runs.
     */
    @Test
    fun aCallThatFailsDoesNotStopLaterCalls() {
        waitUntil("start-up") { ArciumApp.startup.state.value == StartupState.Ready }
        val service = ArciumApp.messenger
        runBlocking {
            withTimeout(240_000) {
                try {
                    service.callBetweenRounds<Unit> { throw IllegalStateException("refused") }
                    fail("the exception did not reach the caller")
                } catch (e: IllegalStateException) {
                    assertEquals("refused", e.message)
                }
                assertEquals(7, service.callBetweenRounds { 7 })
            }
        }
    }
}
