package com.arcium.messenger.ui.settings

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** What a debug build's Settings says about a development relay, without Android. */
class DevRelayNoteTest {

    /**
     * The note names the flag a development relay is started with
     * (`INSECURE_FLAG` in `crates/relay/src/bin/arcium-relay.rs`), not the
     * old "without --keys", which no longer starts a relay.
     */
    @Test
    fun theNoteNamesTheFlagADevelopmentRelayIsStartedWith() {
        assertTrue(DEV_RELAY_NOTE, DEV_RELAY_NOTE.contains("arcium-relay --insecure-dev-only"))
        assertFalse(DEV_RELAY_NOTE, DEV_RELAY_NOTE.contains("without --keys"))
    }
}
