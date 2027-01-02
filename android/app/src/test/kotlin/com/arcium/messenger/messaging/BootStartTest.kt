package com.arcium.messenger.messaging

import java.io.File
import javax.xml.parsers.DocumentBuilderFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.w3c.dom.Element

/**
 * What the manifest promises about starting after a reboot. Reads the source
 * manifest and build file (unit tests run in the module directory); what a
 * device does with them is not checked here.
 */
class BootStartTest {
    private companion object {
        val NOT_AT_BOOT_FROM_35 =
            setOf("dataSync", "camera", "mediaPlayback", "phoneCall", "mediaProjection", "microphone")
    }

    private val android = "http://schemas.android.com/apk/res/android"
    private val manifest: Element = DocumentBuilderFactory.newInstance().apply { isNamespaceAware = true }
        .newDocumentBuilder().parse(File("src/main/AndroidManifest.xml")).documentElement

    private fun elements(tag: String): List<Element> =
        manifest.getElementsByTagName(tag).let { nodes -> List(nodes.length) { nodes.item(it) as Element } }

    private fun named(tag: String, name: String): Element =
        elements(tag).single { it.getAttributeNS(android, "name") == name }

    @Test
    fun theReceiverIsOffUntilTheUserTurnsItOnAndWaitsForTheFirstUnlock() {
        named("uses-permission", "android.permission.RECEIVE_BOOT_COMPLETED")
        val receiver = named("receiver", ".messaging.BootReceiver")
        assertEquals("false", receiver.getAttributeNS(android, "enabled"))
        assertEquals("false", receiver.getAttributeNS(android, "exported"))
        // Running before the first unlock would find no readable store.
        val beforeUnlock = (elements("application") + receiver)
            .any { it.getAttributeNS(android, "directBootAware") == "true" }
        assertFalse("the app must not run before the first unlock", beforeUnlock)
        val actions = receiver.getElementsByTagName("action")
        assertEquals(1, actions.length)
        assertEquals(
            "android.intent.action.BOOT_COMPLETED",
            (actions.item(0) as Element).getAttributeNS(android, "name"),
        )
    }

    /**
     * An app that targets Android 15 (SDK 35) or later may not start a service
     * of the types below on BOOT_COMPLETED, and may run a dataSync one for 6
     * hours a day only (developer.android.com, "Behavior changes: Apps targeting Android
     * 15"). Raising the target therefore needs another service type first.
     */
    @Test
    fun theServiceTypeMayStillBeStartedAtBootUnderTheTargetSdk() {
        val target = Regex("""targetSdk\s*=\s*(\d+)""").findAll(File("build.gradle.kts").readText())
            .single().groupValues[1].toInt()
        val types = named("service", ".messaging.BackgroundReceiveService")
            .getAttributeNS(android, "foregroundServiceType").split("|")
        assertTrue(
            "targetSdk $target does not let a service of type $types start after a reboot",
            target < 35 || types.none { it in NOT_AT_BOOT_FROM_35 },
        )
    }
}
