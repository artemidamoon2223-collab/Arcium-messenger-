package com.arcium.messenger.ui

import android.app.Activity
import android.content.ComponentName
import android.content.Intent
import android.content.pm.ActivityInfo
import android.content.pm.PackageManager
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
 * Another app's screen cannot share the messenger's task: the activity has no
 * task affinity to name, and is the only instance and the root of its task.
 * On the CI emulator (Android 11) only; the versions the attack is known for
 * (Android 8 to 10) are not run.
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
