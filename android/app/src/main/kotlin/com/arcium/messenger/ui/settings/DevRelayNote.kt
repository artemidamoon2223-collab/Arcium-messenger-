package com.arcium.messenger.ui.settings

/**
 * What a debug build's Settings says about a development relay. It names the
 * flag such a relay is started with: `arcium-relay` without `--keys` starts
 * only when given `--insecure-dev-only` (`crates/relay/src/bin/arcium-relay.rs`).
 */
internal const val DEV_RELAY_NOTE =
    "This debug build also accepts host:port of a development relay " +
        "(arcium-relay --insecure-dev-only): no TLS and no authentication, so " +
        "anyone on the network sees what the relay sees, and anyone who reaches " +
        "it can read or delete any mailbox."
