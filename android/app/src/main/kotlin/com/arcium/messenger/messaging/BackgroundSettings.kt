package com.arcium.messenger.messaging

import android.content.ComponentName
import android.content.Context
import android.content.pm.PackageManager
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

/**
 * Whether the user turned background receive on ([BackgroundReceiveService]).
 * Off until they do. Kept in the app's private preferences, as
 * [RelaySettings] keeps the relay address; whether the service may actually
 * run is [backgroundState].
 *
 * [BootReceiver] is enabled while this is on and only then, so a user who left
 * it off has no app started by a reboot. Android keeps that setting itself; it
 * is set again at every start of the process, which also covers an update from
 * a build without the receiver.
 */
class BackgroundSettings(context: Context) {

    private val prefs = context.getSharedPreferences("background", Context.MODE_PRIVATE)

    private val _enabled = MutableStateFlow(prefs.getBoolean(KEY, false))

    val enabled: StateFlow<Boolean> = _enabled

    private val packages = context.packageManager
    private val bootReceiver = ComponentName(context, BootReceiver::class.java)

    init {
        startAtBoot(_enabled.value)
    }

    fun set(enabled: Boolean) {
        prefs.edit().putBoolean(KEY, enabled).apply()
        _enabled.value = enabled
        startAtBoot(enabled)
    }

    private fun startAtBoot(enabled: Boolean) {
        val wanted = if (enabled) {
            PackageManager.COMPONENT_ENABLED_STATE_ENABLED
        } else {
            // What the manifest says: disabled.
            PackageManager.COMPONENT_ENABLED_STATE_DEFAULT
        }
        if (packages.getComponentEnabledSetting(bootReceiver) != wanted) {
            packages.setComponentEnabledSetting(bootReceiver, wanted, PackageManager.DONT_KILL_APP)
        }
    }

    private companion object {
        const val KEY = "receive_in_background"
    }
}
