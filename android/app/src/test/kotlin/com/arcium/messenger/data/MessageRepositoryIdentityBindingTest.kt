package com.arcium.messenger.data

import com.arcium.messenger.ffi.ArciumCoreWrapper
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Version-2 sizes (`PREKEY_BUNDLE_V2`, `INITIATOR_HANDSHAKE_V2`), restated here
 * because the production copies are file-private in `MessageRepository.kt`.
 * Restating them is deliberate: if the production constants ever change, these
 * must be updated too and the tests below will fail loudly rather than
 * following along silently.
 */
private const val BUNDLE_BYTES = 1773
private const val HANDSHAKE_BYTES = 1652
private const val IDENTITY_OFFSET = 4

/**
 * Covers the identity binding between the peer the caller names and the peer
 * whose identity Rust would actually key the session from.
 *
 * ## What is and is not covered here
 *
 * Only the **rejection** paths. Every check below runs before the first FFI
 * call, so a mismatch throws without the native library ever being touched,
 * which is exactly what makes it testable off-device.
 *
 * The **acceptance** paths are not covered: a matching identity proceeds to
 * `localSessionHandle`, which crosses JNA into `libarcium_core`. Reaching it
 * from a JVM unit test would need either the native library loaded or a mocking
 * framework standing in for the wrapper, and neither is set up here. That gap is
 * real: these tests prove bad input is refused, not that good input is accepted.
 *
 * The repository is built with its own wrapper rather than the process-wide
 * one, since `ArciumApp` never runs in a unit test.
 *
 * Session ownership itself is not asserted here any more: it lives in the Rust
 * session store, and the tests that prove a rejected or failed establishment
 * leaves nothing behind are in `crates/mobile-ffi`.
 */
class MessageRepositoryIdentityBindingTest {

    private fun key(byte: Byte) = ByteArray(32) { byte }

    /** A `PREKEY_BUNDLE_V2`-shaped array (1773 bytes) carrying [identity]. */
    private fun bundle(identity: ByteArray): ByteArray {
        val b = ByteArray(BUNDLE_BYTES) { 7 }
        b[0] = 0x02 // protocol_version
        b[1] = 0x02 // cipher_suite
        b[2] = 0x00 // flags: none defined
        b[3] = 0x00 // reserved
        identity.copyInto(b, IDENTITY_OFFSET)
        b[204] = 0x03 // pq_key_type
        return b
    }

    /** An `INITIATOR_HANDSHAKE_V2`-shaped array (1652 bytes) carrying [identity]. */
    private fun handshake(identity: ByteArray): ByteArray {
        val h = ByteArray(HANDSHAKE_BYTES) { 7 }
        h[0] = 0x02
        h[1] = 0x02
        h[2] = 0x00
        h[3] = 0x00
        identity.copyInto(h, IDENTITY_OFFSET)
        return h
    }

    private fun repo() = MessageRepository(ArciumCoreWrapper())

    @Test
    fun `initiator rejects a bundle whose identity is not the named peer`() {
        val alice = key(1)
        val bob = key(2)

        val error = assertThrows(IllegalStateException::class.java) {
            repo().startSessionAsInitiator(peerIdentityPk = bob, peerPrekeyBundle = bundle(alice))
        }

        assertTrue(
            "message should explain the mismatch, got: ${error.message}",
            error.message!!.contains("peer identity mismatch"),
        )
    }

    @Test
    fun `responder rejects a handshake whose identity is not the named peer`() {
        val alice = key(1)
        val bob = key(2)

        val error = assertThrows(IllegalStateException::class.java) {
            repo().acceptSessionAsResponder(peerIdentityPk = bob, initiatorHandshake = handshake(alice))
        }

        assertTrue(
            "message should explain the mismatch, got: ${error.message}",
            error.message!!.contains("peer identity mismatch"),
        )
    }

    /**
     * A one-byte difference is still a different peer. Guards against a check
     * that only compares a prefix or a length.
     */
    @Test
    fun `initiator rejects an identity differing in a single byte`() {
        val named = key(1)
        val carried = key(1).also { it[31] = 2 }

        assertThrows(IllegalStateException::class.java) {
            repo().startSessionAsInitiator(named, bundle(carried))
        }
    }

    @Test
    fun `initiator rejects a bundle of unrecognised length before comparing identity`() {
        val alice = key(1)

        // Version 1's length (204) among them: this build parses version 2 only.
        for (size in listOf(0, 32, 161, 193, 203, 204, 205, 1772, 1774)) {
            val malformed = ByteArray(size).also { if (size >= 36) alice.copyInto(it, IDENTITY_OFFSET) }
            assertThrows(
                "a $size-byte bundle must be refused",
                IllegalStateException::class.java,
            ) { repo().startSessionAsInitiator(alice, malformed) }
        }
    }

    @Test
    fun `responder rejects a handshake that is not exactly 1652 bytes`() {
        val alice = key(1)

        // Version 1's length (84) among them.
        for (size in listOf(0, 32, 64, 83, 84, 85, 168, 1651, 1653)) {
            val malformed = ByteArray(size).also { if (size >= 36) alice.copyInto(it, IDENTITY_OFFSET) }
            assertThrows(
                "a $size-byte handshake must be refused",
                IllegalStateException::class.java,
            ) { repo().acceptSessionAsResponder(alice, malformed) }
        }
    }

    /**
     * An Ed25519 signing key is also 32 bytes, so passing one where the X25519 DH
     * identity belongs type-checks. It must still be refused, on content.
     */
    @Test
    fun `a wrong-but-same-length key is refused rather than accepted on size alone`() {
        val dhIdentity = key(1)
        val someOther32ByteKey = key(0x5A)

        assertThrows(IllegalStateException::class.java) {
            repo().startSessionAsInitiator(someOther32ByteKey, bundle(dhIdentity))
        }
    }

    @Test
    fun `a peer key of the wrong size is refused`() {
        val alice = key(1)

        for (size in listOf(0, 31, 33, 64)) {
            assertThrows(
                "a $size-byte peer key must be refused",
                IllegalStateException::class.java,
            ) { repo().startSessionAsInitiator(ByteArray(size), bundle(alice)) }
        }
    }

    @Test
    fun `a bundle of the right length is accepted structurally and still identity-checked`() {
        val alice = key(1)
        val bob = key(2)

        // A 1773-byte bundle passes the length check and fails on identity.
        val error = assertThrows(IllegalStateException::class.java) {
            repo().startSessionAsInitiator(bob, bundle(alice))
        }
        assertTrue(error.message!!.contains("peer identity mismatch"))
    }
}
