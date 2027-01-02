package com.arcium.messenger

import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.ui.Modifier
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.arcium.messenger.messaging.BackgroundReceive
import com.arcium.messenger.startup.StartupState
import com.arcium.messenger.ui.NoPersonalizedLearning
import com.arcium.messenger.ui.navigation.AppNavigation
import com.arcium.messenger.ui.startup.StartupGate
import com.arcium.messenger.ui.theme.ArciumTheme
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        // This activity is exported (the launcher's), so any app on the phone
        // can start it, with any data and extras. The app reads none of them,
        // but the navigation library does: its own deep-link extras, and the
        // data matched against the routes, either of which would open a chat
        // with whatever key the other app chose (tracker R-57). So the intent
        // is replaced by the launcher's own, before anything reads it. Runs
        // on every creation, also when the system recreates the activity
        // with the intent it was first started with. A later intent reaches
        // onNewIntent, which this activity does not override, so nothing
        // reads it; handing one to the navigation library there
        // (handleDeepLink) would need the same cleaning.
        intent = launcherIntent(this)
        super.onCreate(savedInstanceState)
        // Keeps conversations out of screenshots, screen recordings and the
        // recent-apps preview (tracker R-18 a). The user cannot screenshot
        // their own chats either.
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        // Android 12 and later: other apps' ordinary floating windows and
        // toasts are hidden while this window is visible (not a window of an
        // accessibility service). Earlier versions cannot; on every version
        // RefuseCoveredTouches guards the confirmation dialogs and the
        // add-contact screen.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) window.setHideOverlayWindows(true)
        enableEdgeToEdge()
        // Messages are synced while the app is visible (MessengerService), and
        // only once start-up is Ready: before that, the messenger does not
        // exist. While visible, the app also starts background receive if the
        // user turned it on (it keeps syncing after the app leaves the screen),
        // and clears the "new message" notification.
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                ArciumApp.startup.state.first { it == StartupState.Ready }
                val messenger = ArciumApp.messenger
                BackgroundReceive.clearNewMessage(this@MainActivity)
                launch { BackgroundReceive.startWhileAllowed(this@MainActivity, messenger) }
                messenger.syncWhileVisible()
            }
        }
        setContent {
            ArciumTheme {
                // Wraps every screen of this activity, so each of their text
                // fields asks the keyboard not to learn from what is typed.
                NoPersonalizedLearning {
                    // The dark background and its text colour also for what is
                    // shown outside a Scaffold (start-up, its errors): the
                    // window's own background is light.
                    Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
                        StartupGate(ArciumApp.startup) { AppNavigation() }
                    }
                }
            }
        }
    }

    companion object {
        /**
         * What the launcher sends: this activity, `MAIN`, `LAUNCHER`, and no
         * data or extras.
         */
        fun launcherIntent(context: Context): Intent =
            Intent(context, MainActivity::class.java)
                .setAction(Intent.ACTION_MAIN)
                .addCategory(Intent.CATEGORY_LAUNCHER)
    }
}
