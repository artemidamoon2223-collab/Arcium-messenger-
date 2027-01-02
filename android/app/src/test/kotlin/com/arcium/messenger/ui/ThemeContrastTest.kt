package com.arcium.messenger.ui

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import com.arcium.messenger.ui.theme.DarkColorScheme
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Text drawn with the theme's own colours has at least the contrast WCAG asks
 * for ordinary text (4.5 to 1). `primary` is both the fill of a button and the
 * text of an outlined or text button, so it is checked as both. Checks the
 * colours, not what a given screen looks like.
 */
class ThemeContrastTest {

    private fun contrast(a: Color, b: Color): Float {
        val (dark, light) = listOf(a.luminance(), b.luminance()).sorted()
        return (light + 0.05f) / (dark + 0.05f)
    }

    private fun assertReadable(what: String, text: Color, on: Color) {
        val ratio = contrast(text, on)
        assertTrue("$what: contrast $ratio, at least 4.5 wanted", ratio >= 4.5f)
    }

    @Test
    fun aFilledButtonsTextIsReadable() =
        assertReadable("text on a filled button", DarkColorScheme.onPrimary, DarkColorScheme.primary)

    @Test
    fun anOutlinedOrTextButtonIsReadableWhereverItIsShown() {
        val c = DarkColorScheme
        assertReadable("on a screen", c.primary, c.background)
        assertReadable("on a surface", c.primary, c.surface)
        assertReadable("in a dialog", c.primary, c.surfaceContainerHigh)
        assertReadable("in the user's own message", c.primary, c.primaryContainer)
    }

    @Test
    fun ordinaryTextIsReadable() {
        val c = DarkColorScheme
        assertReadable("text on a screen", c.onBackground, c.background)
        assertReadable("an error on a screen", c.error, c.background)
    }
}
