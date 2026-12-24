package com.arcium.messenger.ui

import android.app.Activity
import android.content.ComponentName
import android.content.Intent
import android.content.pm.ActivityInfo
import android.content.pm.PackageManager
import android.net.Uri
import androidx.lifecycle.Lifecycle
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.arcium.messenger.MainActivity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The activity has no task affinity for another app to name, and is the only
 * instance and the root of its task.
 *
 * What guards the fix here is the first test, which reads the installed
 * manifest. The CI emulator runs Android 11, which keeps the tasks of
 * different apps apart by itself (it adds the app's uid to every affinity):
 * there [aTaskAnotherAppPreparedIsNotUsed] and
 * [aNotificationReturnsToTheSameScreen] pass without the fix as well. They
 * show that the app still opens and returns as before. The versions the
 * attack is known for (Android 8 to 10) are not run.
 */
@RunWith(AndroidJUnit4::class)
class TaskHijackInstrumentationTest {

    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val app = instrumentation.targetContext

    /** As the launcher and the app's own notification start it. */
    private fun launcher() = MainActivity.launcherIntent(app).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)

    private fun finish(activity: Activity) {
        instrumentation.runOnMainSync { activity.finish() }
        instrumentation.waitForIdleSync()
    }

    private fun waitUntil(what: String, condition: () -> Boolean) {
        val until = System.currentTimeMillis() + 20_000
        while (!condition()) {
            assertTrue("timed out waiting for $what", System.currentTimeMillis() < until)
            Thread.sleep(100)
        }
    }

    private fun state(activity: MainActivity): Lifecycle.State {
        lateinit var state: Lifecycle.State
        instrumentation.runOnMainSync { state = activity.lifecycle.currentState }
        return state
    }

    /** Another app's screen with our package as its affinity, brought up in a task of its own. */
    private fun startHostile() {
        val hostile = ComponentName(instrumentation.context.packageName, "android.app.Activity")
        val info = app.packageManager.getActivityInfo(hostile, 0)
        assertEquals("the control: the other app names our package", app.packageName, info.taskAffinity)
        app.startActivity(Intent().setComponent(hostile).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
    }

    @Test
    fun theActivityHasNoAffinityAndOneInstance() {
        val info = app.packageManager.getActivityInfo(
            ComponentName(app, MainActivity::class.java),
            PackageManager.GET_META_DATA,
        )
        assertNull("an empty affinity reads as none", info.taskAffinity)
        assertEquals(ActivityInfo.LAUNCH_SINGLE_TASK, info.launchMode)
    }

    /**
     * Without it `setHideOverlayWindows` throws, and the app would not start
     * on Android 12 and later, which CI does not run.
     */
    @Test
    fun thePermissionToHideOtherAppsWindowsIsRequested() {
        val requested = app.packageManager
            .getPackageInfo(app.packageName, PackageManager.GET_PERMISSIONS).requestedPermissions
        assertTrue(requested.orEmpty().contains("android.permission.HIDE_OVERLAY_WINDOWS"))
    }

    /**
     * Tracker R-57, for an app that is already open: with one instance, a
     * later start reaches the running activity, which must not take the
     * other app's navigation fields as its intent.
     */
    @Test
    fun aForeignStartOfTheRunningAppLeavesItsIntentAlone() {
        val activity = instrumentation.startActivitySync(launcher()) as MainActivity
        try {
            waitUntil("the app on screen") { state(activity) == Lifecycle.State.RESUMED }
            startHostile()
            waitUntil("the app off screen") { !state(activity).isAtLeast(Lifecycle.State.RESUMED) }
            app.startActivity(
                launcher()
                    .setData(Uri.parse("android-app://androidx.navigation/chat/zz"))
                    .putExtra("android-support-nav:controller:deepLinkIds", intArrayOf(0, 1)),
            )
            waitUntil("the same screen again") { state(activity) == Lifecycle.State.RESUMED }
            instrumentation.waitForIdleSync()
            lateinit var intent: Intent
            instrumentation.runOnMainSync { intent = Intent(activity.intent) }
            assertNull(intent.data)
            assertNull(intent.extras)
        } finally {
            finish(activity)
        }
    }

    @Test
    fun aTaskAnotherAppPreparedIsNotUsed() {
        startHostile()
        Thread.sleep(2_000)
        val activity = instrumentation.startActivitySync(launcher()) as MainActivity
        try {
            assertTrue("started on top of another app's screen", activity.isTaskRoot)
        } finally {
            finish(activity)
        }
    }

    @Test
    fun aNotificationReturnsToTheSameScreen() {
        val activity = instrumentation.startActivitySync(launcher()) as MainActivity
        try {
            val task = activity.taskId
            waitUntil("the app on screen") { state(activity) == Lifecycle.State.RESUMED }
            // Another app comes to the front, then the notification is tapped.
            startHostile()
            waitUntil("the app off screen") { !state(activity).isAtLeast(Lifecycle.State.RESUMED) }
            app.startActivity(launcher())
            waitUntil("the same screen again") { state(activity) == Lifecycle.State.RESUMED }
            assertEquals(task, activity.taskId)
            assertTrue(activity.isTaskRoot)
        } finally {
            finish(activity)
        }
    }

    @Test
    fun anotherAppStartingItAgainMakesNoSecondOne() {
        val activity = instrumentation.startActivitySync(launcher()) as MainActivity
        val monitor = instrumentation.addMonitor(MainActivity::class.java.name, null, false)
        try {
            waitUntil("the app on screen") { state(activity) == Lifecycle.State.RESUMED }
            app.startActivity(launcher().addFlags(Intent.FLAG_ACTIVITY_MULTIPLE_TASK))
            // The monitor also sees an activity that is only resumed again.
            val seen = monitor.waitForActivityWithTimeout(5_000)
            assertTrue("a second instance", seen == null || seen === activity)
        } finally {
            instrumentation.removeMonitor(monitor)
            finish(activity)
        }
    }
}
