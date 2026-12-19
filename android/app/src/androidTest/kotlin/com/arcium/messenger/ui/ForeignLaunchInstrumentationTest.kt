package com.arcium.messenger.ui

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.SavedStateHandle
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.arcium.messenger.ArciumApp
import com.arcium.messenger.MainActivity
import com.arcium.messenger.startup.StartupState
import com.arcium.messenger.ui.chat.ChatViewModel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Tracker R-57: another app starts the launcher activity with the navigation
 * library's deep-link extras and a data URI naming the chat route, both
 * carrying a key that is not one ("zz"). The activity drops them before its
 * screens are built, and the app stays up; a chat screen given a wrong key
 * shows an error instead of ending the process. On the emulator only: what
 * a given phone does is not checked.
 */
@RunWith(AndroidJUnit4::class)
class ForeignLaunchInstrumentationTest {

    private val chatRoute = "android-app://androidx.navigation/chat/{peer}"

    private fun hostile(): Intent =
        Intent(ApplicationProvider.getApplicationContext(), MainActivity::class.java)
            .setAction(Intent.ACTION_MAIN)
            .addCategory(Intent.CATEGORY_LAUNCHER)
            .setData(Uri.parse("android-app://androidx.navigation/chat/zz"))
            // The ids a route-based graph uses: the graph (no route: 0), then
            // the chat destination (the hash of its route as a deep link).
            .putExtra(DEEP_LINK_IDS, intArrayOf(0, chatRoute.hashCode()))
            .putParcelableArrayListExtra(
                DEEP_LINK_ARGS,
                arrayListOf(Bundle(), Bundle().apply { putString("peer", "zz") }),
            )

    private fun waitUntil(what: String, condition: () -> Boolean) {
        val until = System.currentTimeMillis() + 60_000
        while (!condition()) {
            assertTrue("timed out waiting for $what", System.currentTimeMillis() < until)
            Thread.sleep(100)
        }
    }

    @Test
    fun foreignNavigationFieldsAreDroppedAndTheAppStaysUp() {
        ActivityScenario.launch<MainActivity>(hostile()).use { scenario ->
            scenario.onActivity { activity ->
                val intent = activity.intent
                assertNull("data", intent.data)
                assertFalse(DEEP_LINK_IDS, intent.hasExtra(DEEP_LINK_IDS))
                assertFalse(DEEP_LINK_ARGS, intent.hasExtra(DEEP_LINK_ARGS))
                assertNull("extras", intent.extras)
                assertEquals(Intent.ACTION_MAIN, intent.action)
            }
            // The screens are built once start-up is ready; a chat opened
            // with the forged key would end the process from there on.
            waitUntil("start-up") { ArciumApp.startup.state.value == StartupState.Ready }
            val instrumentation = InstrumentationRegistry.getInstrumentation()
            repeat(3) {
                instrumentation.waitForIdleSync()
                Thread.sleep(1_000)
            }
            assertEquals(Lifecycle.State.RESUMED, scenario.state)
        }
    }

    @Test
    fun aChatScreenGivenNoKeyShowsAnErrorInsteadOfEndingTheProcess() {
        // The application object starts it when the process starts.
        waitUntil("start-up") { ArciumApp.startup.state.value == StartupState.Ready }
        val wrong = listOf<String?>(null, "", "zz", "abc", "+1".repeat(32), "a".repeat(66))
        for (peer in wrong) {
            InstrumentationRegistry.getInstrumentation().runOnMainSync {
                val handle = SavedStateHandle(if (peer == null) emptyMap() else mapOf("peer" to peer))
                val model = ChatViewModel(handle)
                val state = model.state.value
                assertEquals("$peer", "This conversation cannot be opened: it names no contact.", state.error)
                assertNull("$peer", state.conversation)
                // Every action does nothing.
                model.onInput("text")
                model.send()
                model.resetSession()
                model.resolveConflict()
                model.deleteContact {}
                assertFalse("$peer", model.state.value.sending)
            }
        }
    }

    private companion object {
        const val DEEP_LINK_IDS = "android-support-nav:controller:deepLinkIds"
        const val DEEP_LINK_ARGS = "android-support-nav:controller:deepLinkArgs"
    }
}
