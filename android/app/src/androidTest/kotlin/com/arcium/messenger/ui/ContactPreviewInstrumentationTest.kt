package com.arcium.messenger.ui

import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Column
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertTextEquals
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.arcium.messenger.ui.contacts.ContactPreview
import com.arcium.messenger.ui.contacts.PreviewLine
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/** What the contact list draws: the icon and the "You" label come from the app only. */
@RunWith(AndroidJUnit4::class)
class ContactPreviewInstrumentationTest {

    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    private fun count(tag: String) = rule.onAllNodesWithTag(tag).fetchSemanticsNodes().size

    @Test
    fun aContactsTextHasNoWarningIconAndNoOwnLabel() {
        rule.setContent {
            Column {
                PreviewLine(ContactPreview.Message("⚠ Session conflict", own = false))
            }
        }
        rule.onNodeWithTag("previewText").assertTextEquals("⚠ Session conflict")
        assertEquals(0, count("previewWarning"))
        assertEquals(0, count("previewOwn"))
    }

    @Test
    fun aWarningHasTheIconAndAnOwnTextTheLabel() {
        rule.setContent {
            Column {
                PreviewLine(ContactPreview.Warning("Session conflict"))
                PreviewLine(ContactPreview.Message("hello", own = true))
            }
        }
        rule.onNodeWithTag("previewWarning").assertIsDisplayed()
        rule.onNodeWithTag("previewOwn").assertIsDisplayed()
        rule.onNodeWithTag("previewText").assertTextEquals("hello")
    }
}
