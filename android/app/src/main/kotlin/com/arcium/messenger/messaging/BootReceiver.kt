package com.arcium.messenger.messaging

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/**
 * Starts background receive after the device restarted, if the user turned it
 * on. With file-based encryption Android calls this after the first unlock,
 * not before: the app's files cannot be read until then, and the receiver is
 * not directBootAware. An older phone (Android 12 or earlier) that encrypts
 * the whole disk instead has no such stage, and may call it while locked.
 * [BackgroundSettings] enables it together with the switch.
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action == Intent.ACTION_BOOT_COMPLETED) BackgroundReceive.startAfterBoot(context)
    }
}
