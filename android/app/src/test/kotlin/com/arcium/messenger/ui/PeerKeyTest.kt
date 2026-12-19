package com.arcium.messenger.ui

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * Tracker R-57: the chat screen reads the contact key from its route.
 * `MainActivity` drops what another app could put there; should a wrong
 * value reach the route all the same, only exactly 64 hex digits are a key,
 * and anything else is refused with null, never with an exception that ends
 * the process.
 */
class PeerKeyTest {

    @Test
    fun aKeyTheAppWritesIsReadBack() {
        val key = ByteArray(32) { (it * 7 - 100).toByte() }
        assertArrayEquals(key, peerKeyOrNull(key.toHex()))
        assertArrayEquals(key, peerKeyOrNull(key.toHex().uppercase()))
    }

    @Test
    fun anythingElseIsNoKey() {
        val wrong = listOf(
            null,
            "",
            "zz",
            "abc",
            "a".repeat(62),
            "a".repeat(63),
            "a".repeat(65),
            "a".repeat(66),
            "zz" + "a".repeat(62),
            // Each pair would parse as a number with a sign.
            "+1".repeat(32),
            "-1".repeat(32),
            " " + "a".repeat(63),
            "a".repeat(63) + "\n",
            "g".repeat(64),
        )
        for (hex in wrong) assertNull(hex, peerKeyOrNull(hex))
    }
}
