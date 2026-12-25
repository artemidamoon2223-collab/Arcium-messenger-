//! `arcium-relay keygen --out FILE --address HOST:PORT`
//!
//! `arcium-relay --listen HOST:PORT (--keys FILE | --insecure-dev-only) [--db FILE] [--log] [--canary TEXT] [--ttl-secs N] [--max-mailbox N] [--max-total-bytes N] [--max-sender-bytes N] [--max-bundle-bytes N] [--max-connections N] [--max-connections-per-address N]`
//!
//! `keygen` makes the relay's keys (an Ed25519 TLS key and an X25519 auth
//! key), writes both secrets to a new FILE readable by its owner only (mode
//! 0600; an existing file is never overwritten), and prints the connection
//! string clients use to reach the relay at HOST:PORT, its public address
//! (`relay::address`).
//!
//! `--keys FILE` serves `RELAY_PROTOCOL_V2` on `--listen` with the keys in
//! FILE: TLS 1.3 with the pinned key, and mailboxes only for their
//! authenticated owners. `--insecure-dev-only` serves `RELAY_PROTOCOL_V1`
//! instead: no TLS and no authentication, so anyone who reaches the port can
//! read or delete any mailbox and replace any bundle; for development builds
//! and tests only (release builds of the app accept only V2). One of the two
//! is required: with neither, or with both, the relay refuses to start,
//! before it reads, binds or opens anything (tracker R-58).
//!
//! `--max-mailbox` is 1 to 4096 (`DEFAULT_MAX_MAILBOX`, the default); any
//! other value is refused. `--db FILE` keeps mailboxes and bundles in that
//! SQLite file across restarts (created if missing); without it nothing is
//! persisted. `--max-connections N` (default 1024) and
//! `--max-connections-per-address N` (default 32) cap open connections, in
//! all and from one address (an IPv4 address, or an IPv6 /64 network); one
//! beyond either is closed at once. `--max-total-bytes N` caps what all mailboxes
//! together take: each envelope's bytes and 640 more, 1792 for each
//! mailbox that holds one, and with `--keys` 448 for each sender that has
//! one stored or room kept, and 320 for the room kept for each deleted one
//! (`relay::server::ROOM_PERIOD`; default 1 GiB, at least 68416). `--max-sender-bytes N` caps,
//! with `--keys`, what the stored envelopes of one sender count: each one's
//! bytes and 2432 more, also for up to about two days after it was deleted
//! (default 64 MiB, at least 67968). `--max-bundle-bytes
//! N` caps what all bundles together take: each one's bytes and 768 more
//! (default 256 MiB, at least 2816); past it the bundles put longest ago are
//! dropped.
//!
//! Runs the untrusted store-and-forward relay until killed, or until it can
//! no longer accept connections: then it exits with code 1, so that a service
//! manager starts it again (`relay::server`, "Failures inside the relay").
//! Not for production yet (docs/NET-MESSAGING.md, section 1).

use std::io::Write;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use relay::address::RelayAddress;
use relay::auth::RelayKeys;
use relay::protocol::DEFAULT_MAX_MAILBOX;
use relay::server::{
    serve, serve_v2, RelayConfig, BUNDLE_COST, ENVELOPE_COST, KEPT_COST, MAILBOX_COST, MIN_BUNDLE_BYTES,
    MIN_SENDER_BYTES, MIN_TOTAL_BYTES, SENDER_COST,
};

/// Without this flag (or `--keys`) the relay does not start: the only way to
/// serve `RELAY_PROTOCOL_V1`.
const INSECURE_FLAG: &str = "--insecure-dev-only";

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1).peekable();
    if args.peek().map(String::as_str) == Some("keygen") {
        args.next();
        keygen(args);
    }
    let mut listen = "127.0.0.1:7700".to_string();
    let mut keys: Option<PathBuf> = None;
    let mut insecure = false;
    let mut config = RelayConfig::default();
    while let Some(arg) = args.next() {
        let mut value = || args.next().unwrap_or_else(|| usage(&arg));
        match arg.as_str() {
            "--listen" => listen = value(),
            "--keys" => keys = Some(value().into()),
            INSECURE_FLAG => insecure = true,
            "--db" => config.db = Some(value().into()),
            "--log" => config.log = true,
            "--canary" => config.canary = Some(value().into_bytes()),
            "--ttl-secs" => {
                config.ttl =
                    Duration::from_secs(value().parse().unwrap_or_else(|_| usage("--ttl-secs")))
            }
            "--max-mailbox" => {
                config.max_mailbox = value().parse().unwrap_or_else(|_| usage("--max-mailbox"))
            }
            "--max-total-bytes" => {
                config.max_total_bytes =
                    value().parse().unwrap_or_else(|_| usage("--max-total-bytes"))
            }
            "--max-sender-bytes" => {
                config.max_sender_bytes =
                    value().parse().unwrap_or_else(|_| usage("--max-sender-bytes"))
            }
            "--max-bundle-bytes" => {
                config.max_bundle_bytes =
                    value().parse().unwrap_or_else(|_| usage("--max-bundle-bytes"))
            }
            "--max-connections" => {
                config.max_connections =
                    value().parse().unwrap_or_else(|_| usage("--max-connections"))
            }
            "--max-connections-per-address" => {
                config.max_connections_per_address = value()
                    .parse()
                    .unwrap_or_else(|_| usage("--max-connections-per-address"))
            }
            other => usage(other),
        }
    }
    // Before anything is read, bound or opened: a relay without keys is
    // never started by leaving an argument out.
    match (&keys, insecure) {
        (None, false) => {
            eprintln!(
                "arcium-relay: refusing to start without keys: there would be no TLS and no authentication\n\
                 make keys with `arcium-relay keygen --out FILE --address HOST:PORT` and start with --keys FILE\n\
                 for development and tests only, {INSECURE_FLAG} serves RELAY_PROTOCOL_V1, where anyone who \
                 reaches the port can read or delete any mailbox and replace any bundle"
            );
            std::process::exit(2);
        }
        (Some(_), true) => {
            eprintln!(
                "arcium-relay: --keys and {INSECURE_FLAG} exclude each other: with keys the relay serves \
                 RELAY_PROTOCOL_V2 only"
            );
            std::process::exit(2);
        }
        _ => {}
    }
    let keys = keys.map(|path| {
        RelayKeys::read(&path).unwrap_or_else(|e| {
            eprintln!("arcium-relay: cannot read keys from {}: {e}", path.display());
            std::process::exit(1);
        })
    });
    let listener = TcpListener::bind(&listen).unwrap_or_else(|e| {
        eprintln!("arcium-relay: cannot listen on {listen}: {e}");
        std::process::exit(1);
    });
    let handle = match &keys {
        Some(keys) => serve_v2(listener, config, keys),
        None => serve(listener, config),
    }
    .unwrap_or_else(|e| {
        eprintln!("arcium-relay: {e}");
        std::process::exit(2);
    });
    // Not `eprintln!`: it panics if stderr cannot be written, and the relay
    // serves without its log too.
    let _ = match &keys {
        // Public values only: what the connection string carries.
        Some(keys) => writeln!(
            std::io::stderr(),
            "arcium-relay: listening on {} (RELAY_PROTOCOL_V2, TLS 1.3), tls_pin={} auth_pk={}",
            handle.addr(),
            keys.tls_pin().map(|p| hex(&p)).unwrap_or_default(),
            hex(&keys.auth_public())
        ),
        None => writeln!(
            std::io::stderr(),
            "arcium-relay: listening on {} (RELAY_PROTOCOL_V1: no TLS, no authentication; development only)",
            handle.addr()
        ),
    };
    let code = handle.wait();
    let _ = writeln!(std::io::stderr(), "arcium-relay: no longer accepting connections, exiting");
    code
}

/// `keygen --out FILE --address HOST:PORT`: writes new keys, prints the
/// connection string, exits.
fn keygen(mut args: impl Iterator<Item = String>) -> ! {
    let (mut out, mut address) = (None, None);
    while let Some(arg) = args.next() {
        let mut value = || args.next().unwrap_or_else(|| usage(&arg));
        match arg.as_str() {
            "--out" => out = Some(PathBuf::from(value())),
            "--address" => address = Some(value()),
            other => usage(other),
        }
    }
    let out = out.unwrap_or_else(|| usage("keygen needs --out FILE"));
    let address = address.unwrap_or_else(|| usage("keygen needs --address HOST:PORT"));
    // Checked before anything is written.
    let (host, port) = RelayAddress::parse_host_port(&address).unwrap_or_else(|e| {
        eprintln!("arcium-relay: --address {address}: {e}");
        std::process::exit(2);
    });
    let (keys, connection) = RelayKeys::generate()
        .and_then(|k| k.address(&host, port).map(|a| (k, a)))
        .unwrap_or_else(|e| {
            eprintln!("arcium-relay: cannot make keys: {e}");
            std::process::exit(1);
        });
    keys.write_new(&out).unwrap_or_else(|e| {
        eprintln!("arcium-relay: cannot write keys to {}: {e}", out.display());
        std::process::exit(1);
    });
    eprintln!("arcium-relay: wrote the relay's secret keys to {} (mode 0600)", out.display());
    println!("{connection}");
    std::process::exit(0);
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn usage(bad: &str) -> ! {
    eprintln!(
        "arcium-relay: bad argument {bad}\n\
         usage: arcium-relay keygen --out FILE --address HOST:PORT\n\
         \x20      arcium-relay --listen HOST:PORT (--keys FILE | {INSECURE_FLAG}) [--db FILE] [--log] [--canary TEXT] [--ttl-secs N] [--max-mailbox N] [--max-total-bytes N] [--max-sender-bytes N] [--max-bundle-bytes N] [--max-connections N] [--max-connections-per-address N]\n\
         keygen           write new relay keys to FILE (mode 0600, never over a file) and print the connection string for HOST:PORT\n\
         --keys FILE      serve RELAY_PROTOCOL_V2 (TLS, authenticated mailboxes) with these keys\n\
         {INSECURE_FLAG}  serve RELAY_PROTOCOL_V1 instead: no TLS, no authentication, anyone who reaches the port reads and deletes any mailbox; development and tests only\n\
         \x20                one of the two is required\n\
         --db FILE        keep mailboxes and bundles in this SQLite file across restarts\n\
         --max-mailbox N  envelopes per mailbox, 1 to {DEFAULT_MAX_MAILBOX} (default {DEFAULT_MAX_MAILBOX})\n\
         --max-total-bytes N  bytes of all mailboxes together: each envelope's and {ENVELOPE_COST} more, {MAILBOX_COST} per mailbox in use, and with --keys {SENDER_COST} per sender with one stored or room kept and {KEPT_COST} per room kept for a deleted one (default 1 GiB, at least {MIN_TOTAL_BYTES})\n\
         --max-sender-bytes N  with --keys, bytes the envelopes of one sender count, stored or deleted in the last two days or so: each one's and {} more (default 64 MiB, at least {MIN_SENDER_BYTES})\n\
         --max-bundle-bytes N  bytes of all bundles together: each one's and {BUNDLE_COST} more (default 256 MiB, at least {MIN_BUNDLE_BYTES}); past it the bundles put longest ago are dropped\n\
         --max-connections N, --max-connections-per-address N  open connections in all (default 1024) and per address: an IPv4 address or an IPv6 /64 (default 32)",
        ENVELOPE_COST + MAILBOX_COST
    );
    std::process::exit(2);
}
