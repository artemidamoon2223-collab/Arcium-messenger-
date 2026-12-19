package com.arcium.messenger.ui

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.SavedStateHandle
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.arcium.messenger.ArciumApp
import com.arcium.messenger.MainActivity
import com.arcium.messenger.startup.StartupState
import com.arcium.messenger.ui.chat.ChatState
import com.arcium.messenger.ui.chat.ChatViewModel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Tracker R-57: another app starts the launcher activity with the navigation
 * library's deep-link extras, or with a data URI naming the chat route, each
 * carrying a key that is not one ("zz"). The activity drops them before its
 * screens are built, and the app stays up; a chat screen given a wrong key
 * shows an error instead of ending the process. On the emulator only: what
 * a given phone does is not checked.
 */
@RunWith(AndroidJUnit4::class)
class ForeignLaunchInstrumentationTest {

    private val chatRoute = "android-app://androidx.navigation/chat/{peer}"

    private fun launcher(): Intent =
        Intent(ApplicationProvider.getApplicationContext(), MainActivity::class.java)
            .setAction(Intent.ACTION_MAIN)
            .addCategory(Intent.CATEGORY_LAUNCHER)

    /**
     * The library's deep-link extras: the ids a route-based graph uses (the
     * graph, which has no route: 0; then the chat destination, the hash of
     * its route as a deep link) and their arguments.
     */
    private fun withExtras(): Intent =
        launcher()
            .putExtra(DEEP_LINK_IDS, intArrayOf(0, chatRoute.hashCode()))
            .putParcelableArrayListExtra(
                DEEP_LINK_ARGS,
                arrayListOf(Bundle(), Bundle().apply { putString("peer", "zz") }),
            )

    /** A data URI matching the chat route's implicit deep link; read when there are no ids. */
    private fun withData(): Intent =
        launcher().setData(Uri.parse("android-app://androidx.navigation/chat/zz"))

    private fun waitUntil(what: String, condition: () -> Boolean) {
        val until = System.currentTimeMillis() + 60_000
        while (!condition()) {
            assertTrue("timed out waiting for $what", System.currentTimeMillis() < until)
            Thread.sleep(100)
        }
    }

    @Test
    fun foreignNavigationFieldsAreDroppedAndTheAppStaysUp() {
        // Each way separately: the library reads the data only when there
        // are no ids.
        launchDropsAndStaysUp(withExtras())
        launchDropsAndStaysUp(withData())
    }

    private fun launchDropsAndStaysUp(hostile: Intent) {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        // Started as another app would start it. Not through ActivityScenario:
        // that follows its activity by comparing the activity's intent with
        // the one it launched, and the activity replaces its intent.
        // startActivitySync matches the activity before its onCreate. In a
        // task of its own, so the system never just brings an earlier task
        // with an equal intent to the front instead of creating the activity.
        val activity = instrumentation.startActivitySync(
            hostile.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_MULTIPLE_TASK),
        ) as MainActivity
        try {
            // Read on the main thread, checked here: a failed assertion on
            // the main thread would end the process instead of the test.
            var intent: Intent? = null
            instrumentation.runOnMainSync { intent = Intent(activity.intent) }
            val seen = checkNotNull(intent)
            assertNull("data", seen.data)
            assertFalse(DEEP_LINK_IDS, seen.hasExtra(DEEP_LINK_IDS))
            assertFalse(DEEP_LINK_ARGS, seen.hasExtra(DEEP_LINK_ARGS))
            assertNull("extras", seen.extras)
            assertEquals(Intent.ACTION_MAIN, seen.action)
            // The screens are built once start-up is ready; a chat opened
            // with the forged key would end the process from there on.
            waitUntil("start-up") { ArciumApp.startup.state.value == StartupState.Ready }
            repeat(3) {
                instrumentation.waitForIdleSync()
                Thread.sleep(1_000)
            }
            var state: Lifecycle.State? = null
            var finishing = true
            instrumentation.runOnMainSync {
                state = activity.lifecycle.currentState
                finishing = activity.isFinishing
            }
            assertEquals(Lifecycle.State.RESUMED, state)
            assertFalse("finishing", finishing)
        } finally {
            instrumentation.runOnMainSync { activity.finish() }
            instrumentation.waitForIdleSync()
        }
    }

    @Test
    fun aChatScreenGivenNoKeyShowsAnErrorInsteadOfEndingTheProcess() {
        // The application object starts it when the process starts.
        waitUntil("start-up") { ArciumApp.startup.state.value == StartupState.Ready }
        val wrong = listOf<String?>(null, "", "zz", "abc", "+1".repeat(32), "a".repeat(66))
        for (peer in wrong) {
            // Run on the main thread, checked here: a throw or a failed
            // assertion on the main thread would end the process instead of
            // the test.
            var thrown: Throwable? = null
            var first: ChatState? = null
            var last: ChatState? = null
            InstrumentationRegistry.getInstrumentation().runOnMainSync {
                try {
                    val args = if (peer == null) emptyMap() else mapOf("peer" to peer)
                    val model = ChatViewModel(SavedStateHandle(args))
                    first = model.state.value
                    // Every action does nothing.
                    model.onInput("text")
                    model.send()
                    model.resetSession()
                    model.resolveConflict()
                    model.deleteContact {}
                    last = model.state.value
                } catch (t: Throwable) {
                    thrown = t
                }
            }
            assertNull("$peer: ${thrown?.stackTraceToString()}", thrown)
            assertEquals("$peer", NO_CONTACT, first?.error)
            assertNull("$peer", first?.conversation)
            assertFalse("$peer", checkNotNull(last).sending)
        }
    }

    private companion object {
        const val DEEP_LINK_IDS = "android-support-nav:controller:deepLinkIds"
        const val DEEP_LINK_ARGS = "android-support-nav:controller:deepLinkArgs"
        const val NO_CONTACT = "This conversation cannot be opened: it names no contact."
    }
}
