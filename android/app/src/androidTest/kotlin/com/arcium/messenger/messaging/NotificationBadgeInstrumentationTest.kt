package com.arcium.messenger.messaging

import android.app.NotificationChannel
import android.app.NotificationManager
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The badge on the app's icon stands for new messages only: the notice shown
 * all the time by background receive does not light it, also on a device where
 * an earlier build created that notice's channel. Checks what the app asks
 * Android for; how a launcher draws or counts the badge is not checked.
 */
@RunWith(AndroidJUnit4::class)
class NotificationBadgeInstrumentationTest {

    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val manager = context.getSystemService(NotificationManager::class.java)

    @Test
    fun onlyNewMessagesMayLightTheBadge() {
        manager.createNotificationChannel(
            NotificationChannel(
                BackgroundReceive.OLD_CONNECTION_CHANNEL,
                "Background connection",
                NotificationManager.IMPORTANCE_LOW,
            ),
        )

        BackgroundReceive.createChannels(context)

        assertNull(
            "the earlier build's channel is still there",
            manager.getNotificationChannel(BackgroundReceive.OLD_CONNECTION_CHANNEL),
        )
        assertEquals(BackgroundReceive.CONNECTION_CHANNEL, BackgroundReceive.connectionNotice(context).channelId)
        assertFalse(
            "the connection notice lights the badge",
            manager.getNotificationChannel(BackgroundReceive.CONNECTION_CHANNEL).canShowBadge(),
        )
        assertTrue(
            "a new message does not light the badge",
            manager.getNotificationChannel(BackgroundReceive.MESSAGE_CHANNEL).canShowBadge(),
        )
    }
}
