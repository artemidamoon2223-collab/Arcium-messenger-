package com.arcium.messenger.messaging

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/**
 * Starts background receive after the device restarted, if the user turned it
 * on. Android calls this after the first unlock, not before: the app's files
 * cannot be read until then, and the receiver is not directBootAware.
 * [BackgroundSettings] enables it together with the switch.
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action == Intent.ACTION_BOOT_COMPLETED) BackgroundReceive.startAfterBoot(context)
    }
}
