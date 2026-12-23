package com.arcium.messenger.messaging

import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * [runOutlivingCaller], which `MessengerService.callBetweenRounds` runs the
 * user's cancel, reset and delete with. The one thread here stands for the
 * sync thread, the task that holds it for a round in flight, and the
 * cancelled scope for a chat screen the user left.
 */
class OutlivingCallTest {

    @Test
    fun `a call queued behind a busy thread still runs after its caller is cancelled`() {
        val thread = Executors.newSingleThreadExecutor()
        try {
            val roundStarted = CountDownLatch(1)
            val roundMayEnd = CountDownLatch(1)
            thread.execute {
                roundStarted.countDown()
                roundMayEnd.await()
            }
            assertTrue(roundStarted.await(5, TimeUnit.SECONDS))

            val ran = CountDownLatch(1)
            // What the hook saw: whether the call had run by then.
            val ranBeforeHook = mutableListOf<Boolean>()
            val hookRan = CountDownLatch(1)
            val screen = CoroutineScope(Job() + Dispatchers.Unconfined)
            val caller = screen.launch {
                runOutlivingCaller(
                    CoroutineScope(SupervisorJob()),
                    thread.asCoroutineDispatcher(),
                    whenCallerGone = {
                        synchronized(ranBeforeHook) { ranBeforeHook += ran.count == 0L }
                        hookRan.countDown()
                    },
                ) {
                    ran.countDown()
                }
            }
            // The call waits for the thread: nothing ran yet.
            assertFalse(ran.await(200, TimeUnit.MILLISECONDS))

            screen.cancel()
            roundMayEnd.countDown()

            assertTrue("the call was dropped with its caller", ran.await(5, TimeUnit.SECONDS))
            assertTrue("nobody was told that the call ended", hookRan.await(5, TimeUnit.SECONDS))
            runBlocking { caller.join() }
            assertTrue(caller.isCancelled)
            assertEquals(listOf(true), synchronized(ranBeforeHook) { ranBeforeHook.toList() })
        } finally {
            thread.shutdownNow()
        }
    }

    @Test
    fun `a caller that stays gets the result or the exception and tells others itself`() {
        val thread = Executors.newSingleThreadExecutor()
        try {
            val owner = CoroutineScope(SupervisorJob())
            val dispatcher = thread.asCoroutineDispatcher()
            val hook = AtomicInteger()
            runBlocking {
                assertEquals(7, runOutlivingCaller(owner, dispatcher, { hook.incrementAndGet() }) { 7 })
                try {
                    runOutlivingCaller<Unit>(owner, dispatcher, { hook.incrementAndGet() }) {
                        throw IllegalStateException("refused")
                    }
                    fail("the exception did not reach the caller")
                } catch (e: IllegalStateException) {
                    assertEquals("refused", e.message)
                }
                // A failed call does not end the owner: the next one still runs.
                assertEquals(8, runOutlivingCaller(owner, dispatcher, { hook.incrementAndGet() }) { 8 })
            }
            // The queue of the one thread is empty once this task ran.
            thread.submit {}.get(5, TimeUnit.SECONDS)
            assertEquals(0, hook.get())
        } finally {
            thread.shutdownNow()
        }
    }
}
