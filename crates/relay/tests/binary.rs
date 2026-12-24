//! How the `arcium-relay` binary starts (tracker R-58): it serves
//! `RELAY_PROTOCOL_V1` (no TLS, no authentication) only when told to with
//! `--insecure-dev-only`, serves `RELAY_PROTOCOL_V2` with `--keys`, and
//! refuses to start with neither or with both. And that it goes on serving
//! when its log cannot be written and when the system refuses it a thread.
//! The binary itself is run, on loopback.

use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use relay::client::Connection;

const BIN: &str = env!("CARGO_BIN_EXE_arcium-relay");
const INSECURE: &str = "--insecure-dev-only";

/// A started relay process, killed when the test is done with it.
struct Relay(Child);

impl Drop for Relay {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spawn(args: &[&str]) -> Relay {
    let child = Command::new(BIN)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the relay binary starts");
    Relay(child)
}

/// Runs the binary with `args` and expects it to exit by itself; its exit
/// code and what it wrote to stderr. A relay that keeps running instead
/// (it started serving) fails the test.
fn exited(args: &[&str]) -> (Option<i32>, String) {
    let mut relay = spawn(args);
    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Some(status) = relay.0.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "arcium-relay {args:?} did not refuse to start: it is still running");
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut stderr = String::new();
    relay.0.stderr.take().unwrap().read_to_string(&mut stderr).unwrap();
    (status.code(), stderr)
}

/// Starts the binary with `args` and waits for its "listening on" line;
/// that line, and the process.
fn listening(args: &[&str]) -> (Relay, String) {
    let mut relay = spawn(args);
    let stderr = BufReader::new(relay.0.stderr.take().unwrap());
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in stderr.lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut seen = Vec::new();
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok(line) if line.contains("listening on ") => return (relay, line),
            Ok(line) => seen.push(line),
            Err(_) => panic!("arcium-relay {args:?} did not start listening; it wrote: {seen:?}"),
        }
    }
}

/// Starts the binary with `args` as [`listening`] does, then closes the
/// reading end of its stderr: every line it writes after that fails.
fn listening_with_no_log_reader(args: &[&str]) -> (Relay, String) {
    let mut relay = spawn(args);
    let mut line = String::new();
    BufReader::new(relay.0.stderr.take().unwrap()).read_line(&mut line).unwrap();
    assert!(line.contains("listening on "), "arcium-relay {args:?} wrote: {line}");
    (relay, line)
}

/// The `HOST:PORT` of a "listening on HOST:PORT (...)" line.
fn address(line: &str) -> String {
    let rest = line.split("listening on ").nth(1).expect("the line names the address");
    rest.split_whitespace().next().expect("an address").to_string()
}

fn path(p: &Path) -> &str {
    p.to_str().expect("a UTF-8 temporary path")
}

/// Without `--keys` and without `--insecure-dev-only` the relay refuses to
/// start, whatever else it is given, says why and names both ways out, and
/// has not created its database by then.
#[test]
fn without_keys_and_without_the_insecure_flag_the_relay_refuses_to_start() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("relay.db");
    for args in [
        vec!["--listen", "127.0.0.1:0"],
        vec!["--listen", "127.0.0.1:0", "--db", path(&db), "--log"],
        vec![],
    ] {
        let (code, stderr) = exited(&args);
        assert_eq!(code, Some(2), "{args:?}: {stderr}");
        assert!(stderr.contains("refusing to start without keys"), "{args:?}: {stderr}");
        assert!(stderr.contains("--keys FILE") && stderr.contains(INSECURE), "{args:?}: {stderr}");
        assert!(!stderr.contains("listening on"), "{args:?}: {stderr}");
        assert!(!db.exists(), "{args:?}: the database was created");
    }
}

/// With `--insecure-dev-only` the relay serves `RELAY_PROTOCOL_V1`, as it
/// did without `--keys` before the flag existed, and says so.
#[test]
fn with_the_insecure_flag_the_relay_serves_v1() {
    let (relay, line) = listening(&["--listen", "127.0.0.1:0", INSECURE]);
    assert!(line.contains("RELAY_PROTOCOL_V1") && line.contains("development only"), "{line}");
    let mut c = Connection::connect(&address(&line), Duration::from_secs(5)).unwrap();
    c.send([2; 32], b"one".to_vec()).unwrap();
    let items = c.fetch([2; 32], 10).unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].1, b"one");
    drop(relay);
}

/// With `--keys` the relay serves `RELAY_PROTOCOL_V2` and needs no flag; a
/// V1 client gets nothing from it. `--keys` together with
/// `--insecure-dev-only` is refused: which of the two was meant is not
/// guessed.
#[test]
fn with_keys_the_relay_serves_v2_and_refuses_the_insecure_flag_beside_them() {
    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("relay.keys");
    let (code, stderr) = exited(&["keygen", "--out", path(&keys), "--address", "127.0.0.1:7700"]);
    assert_eq!(code, Some(0), "keygen: {stderr}");

    let (relay, line) = listening(&["--listen", "127.0.0.1:0", "--keys", path(&keys)]);
    assert!(line.contains("RELAY_PROTOCOL_V2") && !line.contains("RELAY_PROTOCOL_V1"), "{line}");
    let mut c = Connection::connect(&address(&line), Duration::from_secs(5)).unwrap();
    assert!(c.fetch([2; 32], 10).is_err(), "a V1 request is not answered by a V2 relay");
    drop(relay);

    for args in [
        vec!["--listen", "127.0.0.1:0", "--keys", path(&keys), INSECURE],
        vec!["--listen", "127.0.0.1:0", INSECURE, "--keys", path(&keys)],
    ] {
        let (code, stderr) = exited(&args);
        assert_eq!(code, Some(2), "{args:?}: {stderr}");
        assert!(stderr.contains("exclude each other"), "{args:?}: {stderr}");
        assert!(!stderr.contains("listening on"), "{args:?}: {stderr}");
    }
}

/// `--ttl-secs 2592000` gives envelopes thirty days. A relay loads its
/// database dropping the envelopes older than its lifetime, by the time
/// stored with each (`crate::disk`): of an envelope stored 30 days less an
/// hour ago and one stored 30 days and an hour ago, a relay started with it
/// serves the first and not the second (dropping it from the file), and one
/// started afterwards without the flag (7 days) drops the first too. A value
/// that is not a number of seconds stops the relay before it starts.
#[test]
fn ttl_secs_2592000_keeps_envelopes_thirty_days() {
    const HOUR_MS: u64 = 3600 * 1000;
    const THIRTY_DAYS_MS: u64 = 30 * 24 * HOUR_MS;
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("relay.db");
    let base = ["--listen", "127.0.0.1:0", INSECURE, "--db", path(&db)];

    let (relay, line) = listening(&base);
    let mut c = Connection::connect(&address(&line), Duration::from_secs(5)).unwrap();
    c.send([2; 32], b"younger".to_vec()).unwrap();
    c.send([2; 32], b"older".to_vec()).unwrap();
    drop(c);
    drop(relay);

    // Their stored times, moved back.
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let conn = rusqlite::Connection::open(&db).unwrap();
    for (bytes, age_ms) in [("younger", THIRTY_DAYS_MS - HOUR_MS), ("older", THIRTY_DAYS_MS + HOUR_MS)] {
        let moved = conn
            .execute(
                "UPDATE envelopes SET stored_at_ms = ?1 WHERE bytes = ?2",
                rusqlite::params![(now_ms - age_ms) as i64, bytes.as_bytes()],
            )
            .unwrap();
        assert_eq!(moved, 1, "{bytes}");
    }
    drop(conn);

    let served = |extra: &[&str]| {
        let args: Vec<&str> = base.iter().chain(extra).copied().collect();
        let (relay, line) = listening(&args);
        let mut c = Connection::connect(&address(&line), Duration::from_secs(5)).unwrap();
        let items = c.fetch([2; 32], 10).unwrap();
        drop(relay);
        items.into_iter().map(|(_, e)| e).collect::<Vec<_>>()
    };
    assert_eq!(served(&["--ttl-secs", "2592000"]), [b"younger".to_vec()]);
    assert!(served(&[]).is_empty(), "past 7 days, the default: dropped");

    let (code, stderr) = exited(&["--listen", "127.0.0.1:0", INSECURE, "--ttl-secs", "30d"]);
    assert_eq!(code, Some(2), "{stderr}");
    assert!(stderr.contains("bad argument --ttl-secs"), "{stderr}");
    assert!(!stderr.contains("listening on"), "{stderr}");
}

/// A cap for one sender, or for the bundles, that could not hold one of the
/// largest size is refused at the start, by name; the smallest that can is
/// taken.
#[test]
fn caps_below_their_least_values_are_refused_by_name() {
    for (flag, least, name) in [
        ("--max-sender-bytes", 67_968, "max_sender_bytes"),
        ("--max-bundle-bytes", 2_816, "max_bundle_bytes"),
        ("--max-total-bytes", 68_416, "max_total_bytes"),
    ] {
        let below = (least - 1).to_string();
        let (code, stderr) = exited(&[INSECURE, "--listen", "127.0.0.1:0", flag, &below]);
        assert_eq!(code, Some(2), "{flag}: {stderr}");
        assert!(stderr.contains(&format!("{name} must be at least {least}")), "{flag}: {stderr}");
        let (_relay, line) = listening(&[INSECURE, "--listen", "127.0.0.1:0", flag, &least.to_string()]);
        assert!(line.contains("listening on"), "{flag}: {line}");
        let (code, stderr) = exited(&[INSECURE, "--listen", "127.0.0.1:0", flag, "many"]);
        assert_eq!(code, Some(2), "{flag}: {stderr}");
        assert!(stderr.contains(&format!("bad argument {flag}")), "{flag}: {stderr}");
    }
}

/// The refusal comes before the key file is read and before the port is
/// bound: with a key file that does not exist, and on a port another
/// listener already holds, the relay still answers with the refusal (exit
/// code 2), not with "cannot read keys" or "cannot listen" (exit code 1).
#[test]
fn the_refusal_comes_before_keys_are_read_and_the_port_is_bound() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("no-such.keys");
    let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = held.local_addr().unwrap().to_string();

    let (code, stderr) = exited(&["--listen", &port]);
    assert_eq!(code, Some(2), "{stderr}");
    assert!(stderr.contains("refusing to start without keys"), "{stderr}");
    assert!(!stderr.contains("cannot listen"), "{stderr}");

    let (code, stderr) = exited(&["--listen", &port, INSECURE, "--keys", path(&missing)]);
    assert_eq!(code, Some(2), "{stderr}");
    assert!(stderr.contains("exclude each other"), "{stderr}");
    assert!(!stderr.contains("cannot read keys") && !stderr.contains("cannot listen"), "{stderr}");
    drop(held);
}

/// With `--log` and nobody left to read it, the relay serves as before: more
/// connections, one after another, than one address may hold open at once,
/// so each gave its place back; and one refused over a connection limit,
/// whose log line the accept loop writes, does not end that loop. A log line
/// that could not be written used to panic: the request got no answer, the
/// place stayed taken, and no later request was answered.
#[test]
fn a_relay_whose_log_nobody_reads_goes_on_serving() {
    let limit = ["--max-connections-per-address", "2"];
    let args = [&["--listen", "127.0.0.1:0", INSECURE, "--log"][..], &limit[..]].concat();
    let (relay, line) = listening_with_no_log_reader(&args);
    let connect = || Connection::connect(&address(&line), Duration::from_secs(5)).unwrap();
    // Waits out a place that a closed connection has not given back yet.
    let served = |what: &str| {
        let deadline = Instant::now() + Duration::from_secs(10);
        while connect().get_bundle([1; 32]).is_err() {
            assert!(Instant::now() < deadline, "not served: {what}");
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    for i in 0..5 {
        served(&format!("connection {i}"));
    }

    let mut held = [connect(), connect()];
    let deadline = Instant::now() + Duration::from_secs(10);
    for c in &mut held {
        while c.get_bundle([1; 32]).is_err() {
            assert!(Instant::now() < deadline, "not served while a place was free");
            std::thread::sleep(Duration::from_millis(20));
            *c = connect();
        }
    }
    assert!(connect().get_bundle([1; 32]).is_err(), "over the limit");
    held[0].send([2; 32], b"one".to_vec()).unwrap();
    assert_eq!(held[1].fetch([2; 32], 10).unwrap().len(), 1);
    drop(held);
    served("after the refused connection");
    drop(relay);
}

/// A request the database refuses closes its connection, and with nobody
/// reading the line about it that is all it does: more such requests, one
/// after another, than one address may hold connections, and that address is
/// still served.
#[test]
fn requests_not_stored_keep_no_place_when_nobody_reads_the_log() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("relay.db");
    let limit = ["--max-connections-per-address", "2"];
    let args = [&["--listen", "127.0.0.1:0", INSECURE, "--db", path(&db)][..], &limit[..]].concat();
    let (relay, line) = listening_with_no_log_reader(&args);
    let connect = || Connection::connect(&address(&line), Duration::from_secs(5)).unwrap();
    connect().send([2; 32], b"stored".to_vec()).unwrap();
    // From here on every SEND fails in the database.
    rusqlite::Connection::open(&db).unwrap().execute_batch("DROP TABLE envelopes").unwrap();

    let deadline = Instant::now() + Duration::from_secs(10);
    for i in 0..5 {
        let asked = Instant::now();
        assert!(connect().send([2; 32], vec![i]).is_err(), "request {i} was answered");
        assert!(asked.elapsed() < Duration::from_secs(5), "request {i}: left open, not closed");
    }
    while connect().get_bundle([1; 32]).is_err() {
        assert!(Instant::now() < deadline, "the address was not served again");
        std::thread::sleep(Duration::from_millis(20));
    }
    drop(relay);
}

/// A relay whose stderr is a full disk from the start (`/dev/full`: every
/// write fails) starts and serves.
#[cfg(target_os = "linux")]
#[test]
fn a_relay_that_cannot_write_a_line_starts_and_serves() {
    // Its "listening on" line cannot be read, so the port is chosen here, on
    // a loopback address no other test uses. Another process may still take
    // it in between: the relay then ends, and the next port is tried.
    for _ in 0..5 {
        let free = std::net::TcpListener::bind("127.0.0.77:0").unwrap().local_addr().unwrap().to_string();
        let child = Command::new(BIN)
            .args(["--listen", &free, INSECURE, "--log"])
            .stdin(Stdio::null())
            .stderr(std::fs::OpenOptions::new().write(true).open("/dev/full").unwrap())
            .spawn()
            .unwrap();
        let mut relay = Relay(child);
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let served = Connection::connect(&free, Duration::from_secs(5)).and_then(|mut c| {
                c.send([2; 32], b"one".to_vec())?;
                c.fetch([2; 32], 10)
            });
            if relay.0.try_wait().unwrap().is_some() {
                break;
            }
            if let Ok(items) = served {
                assert_eq!(items.len(), 1);
                return;
            }
            assert!(Instant::now() < deadline, "started, but does not serve: {served:?}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    panic!("the relay ended by itself each time");
}

/// The system itself refuses the relay a thread: its address space is
/// limited to 1 MiB more than it uses, room for small allocations but not
/// for a stack (2 MiB). The connection is closed, the relay says why once,
/// and when the limit is gone it serves again. The accept loop used to panic
/// there: the process stayed up, and nothing listened any more.
#[cfg(target_os = "linux")]
#[test]
fn a_relay_refused_a_thread_by_the_system_goes_on_accepting() {
    let mut relay = spawn(&["--listen", "127.0.0.1:0", INSECURE]);
    let mut stderr = BufReader::new(relay.0.stderr.take().unwrap());
    let mut line = String::new();
    stderr.read_line(&mut line).unwrap();
    let addr = address(&line);
    let pid = relay.0.id().to_string();
    // The soft limit only (`N:`), so that it can be raised again.
    let limit_address_space = |limit: &str| {
        let status = Command::new("prlimit").args(["--pid", &pid, &format!("--as={limit}:")]).status().unwrap();
        assert!(status.success(), "prlimit --as={limit}:");
    };
    let used_kib = || -> u64 {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
        let size = status.lines().find_map(|l| l.strip_prefix("VmSize:")).expect("VmSize");
        size.split_whitespace().next().unwrap().parse().unwrap()
    };
    let ask = || {
        let mut c = Connection::connect(&addr, Duration::from_secs(5))?;
        c.get_bundle([1; 32]).map(|_| c)
    };
    // The size read may be one the relay is just leaving, and the limit then
    // too high: so again, until a connection is refused. Those served
    // meanwhile stay open, so no finished thread's stack is free to use.
    let mut held = Vec::new();
    loop {
        limit_address_space(&((used_kib() + 1024) * 1024).to_string());
        let asked = Instant::now();
        match ask() {
            Ok(c) => held.push(c),
            Err(_) => {
                assert!(asked.elapsed() < Duration::from_secs(5), "left open, not closed");
                break;
            }
        }
        assert!(held.len() < 20, "the limit never held");
    }
    assert!(ask().is_err(), "a second one is refused too");
    limit_address_space("unlimited");
    let mut c = ask().expect("the relay still listens and serves");
    c.send([2; 32], b"one".to_vec()).unwrap();
    assert_eq!(c.fetch([2; 32], 10).unwrap().len(), 1);
    drop(relay);
    let mut said = String::new();
    stderr.read_to_string(&mut said).unwrap();
    assert_eq!(said.matches("no thread for a connection").count(), 1, "{said}");
}
