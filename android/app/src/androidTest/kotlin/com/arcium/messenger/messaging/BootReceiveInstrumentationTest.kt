package com.arcium.messenger.messaging

import android.app.Notification
import android.app.NotificationManager
import android.content.ComponentName
import android.content.Intent
import android.content.pm.PackageManager
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.arcium.messenger.ArciumApp
import com.arcium.messenger.startup.StartupState
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * What the app does when Android reports a reboot, with the receiver called
 * directly: it starts background receive only if the user turned it on and a
 * relay is set, and Android may call the receiver only while the switch is on.
 * A real reboot is in the two-device driver (`android/e2e/two_devices.py`).
 * The relay address is never answered.
 */
@RunWith(AndroidJUnit4::class)
class BootReceiveInstrumentationTest {

    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val packages = context.packageManager
    private val receiver = ComponentName(context, BootReceiver::class.java)
    private var relayBefore: String? = null

    private val background get() = ArciumApp.messenger.background
    private val relay get() = ArciumApp.messenger.relay

    @Before
    fun start(): Unit = runBlocking {
        withTimeout(60_000) { ArciumApp.startup.state.first { it == StartupState.Ready } }
        relayBefore = relay.address.value
        background.set(false)
        waitForNotice(shown = false)
    }

    @After
    fun restore() {
        background.set(false)
        waitForNotice(shown = false)
        relayBefore?.let(relay::set) ?: relay.clear()
    }

    private fun noticeShown(): Boolean =
        context.getSystemService(NotificationManager::class.java).activeNotifications.any {
            it.notification.extras.getCharSequence(Notification.EXTRA_TITLE)?.toString() ==
                "Connected in the background"
        }

    private fun waitForNotice(shown: Boolean) {
        val deadline = System.currentTimeMillis() + 20_000
        while (noticeShown() != shown) {
            check(System.currentTimeMillis() < deadline) { "the service's notice: shown=${!shown}, wanted $shown" }
            Thread.sleep(200)
        }
    }

    @Test
    fun androidMayCallTheReceiverOnlyWhileTheSwitchIsOn() {
        assertEquals(PackageManager.COMPONENT_ENABLED_STATE_DEFAULT, packages.getComponentEnabledSetting(receiver))
        background.set(true)
        assertEquals(PackageManager.COMPONENT_ENABLED_STATE_ENABLED, packages.getComponentEnabledSetting(receiver))
        background.set(false)
        assertEquals(PackageManager.COMPONENT_ENABLED_STATE_DEFAULT, packages.getComponentEnabledSetting(receiver))
    }

    /** An update from a build without the receiver: the switch is on, the receiver is not. */
    @Test
    fun aStartWithTheSwitchOnEnablesTheReceiver() {
        background.set(true)
        packages.setComponentEnabledSetting(
            receiver,
            PackageManager.COMPONENT_ENABLED_STATE_DEFAULT,
            PackageManager.DONT_KILL_APP,
        )
        BackgroundSettings(context)
        assertEquals(PackageManager.COMPONENT_ENABLED_STATE_ENABLED, packages.getComponentEnabledSetting(receiver))
    }

    @Test
    fun aRebootStartsNothingWithTheSwitchOffOrWithoutARelay() {
        relay.set("127.0.0.1:1")
        assertFalse("started with the switch off", BackgroundReceive.startAfterBoot(context))
        relay.clear()
        background.set(true)
        assertFalse("started without a relay", BackgroundReceive.startAfterBoot(context))
    }

    @Test
    fun aRebootStartsBackgroundReceiveWithTheSwitchOn() {
        relay.set("127.0.0.1:1")
        background.set(true)
        assertFalse("something else started the service", noticeShown())
        BootReceiver().onReceive(context, Intent(Intent.ACTION_BOOT_COMPLETED))
        waitForNotice(shown = true)
        assertTrue(noticeShown())
    }
}
