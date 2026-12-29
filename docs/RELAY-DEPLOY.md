# Running the relay on a server

What this covers: one `arcium-relay` process on one rented Linux server,
reachable by the app over TCP, keeping its mailboxes on disk. What it does
not cover: Tor (F-15), several relays, monitoring beyond the system journal.

## 1. What the relay is trusted with

Nothing secret. Envelopes are end-to-end encrypted by the phones; the relay
stores and forwards them. It does see, and its disk holds: recipient and
sender keys, sizes and times. Treat the server as a metadata store: full-disk
encryption, no other services on it, access only by SSH key.

## 2. Build

On a machine with a current stable Rust toolchain (`rustup`), or on the
server itself:

```bash
git clone https://github.com/artemidamoon2223-collab/Arcium-messenger-.git
cd Arcium-messenger-
cargo build --release --locked -p relay --bin arcium-relay
# binary: target/release/arcium-relay
```

## 3. Install

```bash
sudo useradd --system --home /var/lib/arcium-relay --shell /usr/sbin/nologin arcium-relay
sudo install -d -o arcium-relay -g arcium-relay -m 0700 /var/lib/arcium-relay
sudo install -m 0755 target/release/arcium-relay /usr/local/bin/arcium-relay
```

Keys: `sudo -u arcium-relay arcium-relay keygen --out /var/lib/arcium-relay/keys --address relay.example.org:7700`
(use the server's public name or IP and the port the app connects to)
prints the connection string the app needs:
`arcium-relay-v2:<host>:<port>:<tls pin>:<auth key>`.
Keep the key file only on the server, mode 0600; back it up offline. A new
key file means a new connection string in every app.

## 4. systemd unit

`/etc/systemd/system/arcium-relay.service`:

```ini
[Unit]
Description=Arcium Messenger relay
After=network-online.target
Wants=network-online.target

[Service]
User=arcium-relay
Group=arcium-relay
ExecStart=/usr/local/bin/arcium-relay --listen 0.0.0.0:7700 \
  --db /var/lib/arcium-relay/relay.db --keys /var/lib/arcium-relay/keys \
  --max-connections 256 --max-total-bytes 536870912
Restart=on-failure
RestartSec=2
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/var/lib/arcium-relay
LimitNOFILE=65536
TasksMax=2048

[Install]
WantedBy=multi-user.target
```

The relay does not start without `--keys`. Its other mode,
`--insecure-dev-only` (no TLS, no authentication: anyone who reaches the
port can read or delete any mailbox), is for development and tests and must
never be in this unit.

The last line of `ExecStart` is for a server with 2 GB of memory: at most 256
connections (1024 by default) and 512 MiB of waiting envelopes (1 GiB by
default). Do not take a server with less than 2 GB for this unit. At the
default limits the relay can need more than 2 GB: leave the line out only on
a server with 8 GB or more. Keep at least 3 GB of disk free for the database.

Measured on 2026-12-28 with a release build of `a4317ac`, in a cloud
container, over the loopback interface: with these two limits the relay's
memory peaked at 1224 MiB in the heaviest load tried, and at the default
limits at 3271 MiB. An empty relay took 6 MiB, and one with 1024 logged-in
connections and little else to do 42 MiB. The system and its network buffers
need memory besides. A rented server, a real network and Tor were not
measured, and a heavier load than the one tried is not ruled out.

`TasksMax` is how many threads the service may have. The relay uses one per
connection and two more, so keep it above `--max-connections`. Without the
line systemd sets a limit from the server's memory, which on a small server
can be lower. A container or a rented virtual server may have a limit of its
own below it.

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now arcium-relay
journalctl -u arcium-relay -f
```

## 5. Firewall

Open only SSH and the relay port, for example with `ufw`:

```bash
sudo ufw default deny incoming
sudo ufw allow OpenSSH
sudo ufw allow 7700/tcp
sudo ufw enable
```

## 6. Configure the app

In the app, open Settings and paste the connection string printed by
`keygen` into the relay field. Settings then shows "Encrypted relay". A
release build accepts only such a string (`android/README.md`, "Configuring
a relay"). Everyone who should reach each other enters the same string.

Check from any machine that the port answers (the TLS handshake itself
needs the app or the relay's own client):

```bash
nc -vz relay.example.org 7700
```

If the relay's name has an IPv6 (AAAA) record too, the unit above does not
answer on it: `0.0.0.0` is IPv4 only. The app tries the addresses of the name
in turn within its 10 s for connecting and stops at the first that accepts a
connection, so it still reaches the relay over IPv4 as long as nothing else
accepts on the IPv6 address. Where the IPv6 packets are dropped instead of
refused, a phone that tries IPv6 first then starts every connection later: by
up to 5 s with one address of each kind, longer with more IPv6 records.
Publish no AAAA record for the name unless the relay answers on IPv6 as well
(listening on IPv6 is not tested).

## 7. Backups and updates

- The database (`relay.db`, with its `-wal` and `-shm` files) holds only
  undelivered envelopes, bundles, and for up to about two days (and until the
  next request after that) a short row for each envelope delivered (its
  sender's key, size and time of arrival, and a hash of its recipient and
  bytes, not these themselves); losing it delays delivery (senders
  retransmit) but loses no message. A backup is optional.
- When a phone deletes an envelope, or the relay drops one past its
  lifetime, its row in `relay.db` is overwritten and `relay.db-wal` is cut
  to nothing before the deletion is answered; a `-wal` file left by a relay
  that was killed is cut when the relay next starts. That narrows what the
  disk holds, and does not empty it: `relay.db` can keep a stray copy of a
  deleted envelope in unused space until SQLite reuses it, and the `-wal`
  file is cut, not overwritten, so the disk's free space may still hold
  such bytes. That is what the full-disk encryption of section 1 is for. A
  backup or a snapshot of the files keeps whatever they held when it was
  taken.
- While another program reads `relay.db` (a backup tool, an open `sqlite3`
  shell), the relay cannot cut the `-wal` file. It does not wait: it writes
  "deleted envelopes may still be in the write-ahead log" to the journal,
  goes on serving, and tries again a minute later at the earliest. Keep
  such reads short.
- A database belongs to one kind of relay. One a relay with `--keys` has
  served is refused by a relay started without them. One a relay without
  `--keys` has stored anything in (an envelope, even one deleted or expired
  since, or a bundle) is refused by a relay with `--keys`: nothing
  authenticated who wrote it. Such a start ends at once with the error
  "this database was served by a relay without keys", and no row of the
  file is changed. Point `--db` at a new file, or move the old one away. A
  missing file, or one nothing was ever stored in, is taken.
- Keep the clock correct (NTP, enabled by default on most distributions):
  envelope ages are recomputed from the wall clock after a restart.
- The key file must be backed up: without it the apps cannot verify the
  relay.
- Update: build the new binary, `systemctl stop`, replace, `systemctl start`.
  The database survives restarts; a file of an unknown schema version is
  refused rather than reinterpreted.

## 8. Limits to know

The numbers below are the default limits. The unit of section 4 lowers two of
them: 256 connections and 512 MiB of envelopes.

- One thread per connection; at most 1024 connections, 32 per address
  (`--max-connections`, `--max-connections-per-address`); 4096 envelopes per
  mailbox and 1 GiB in all (`--max-total-bytes`). That 1 GiB counts each
  envelope's bytes and 640 more, 1792 for each mailbox that holds one and
  448 for each sender that has one stored or room kept, and 320 for the room
  kept for each deleted one (below), about what they take in memory; so it holds fewer small envelopes than
  their bytes alone suggest. No rate limit on SENDs beyond those caps.
- "Per address" means per IPv4 address, or per IPv6 /64 network (a host is
  given at least a /64 and can use any address in it). Phones behind one
  shared IPv4 address (a mobile carrier's, an office's) share its 32; raise
  `--max-connections-per-address` if they are refused. A relay reached only
  through a forwarder on its own host (an onion service, a local proxy)
  sees every phone as one local address: there the limit has to be as high
  as `--max-connections`, and no longer tells clients apart. This guide
  does not cover such a setup. A host that was given more than a /64 (a
  /56 or a /48 is common) can still take all 1024 places, from 32 of its
  networks.
- One sender's stored envelopes count at most 64 MiB (`--max-sender-bytes`):
  each one its bytes and 2432 more. One the recipient deleted goes on
  counting for up to about two days, until a daily mark, at a time of day of
  the relay's own that is the same for every sender: otherwise a sender could
  see when a recipient's phone came for its messages (tracker R-93). That is
  about 12,400 short messages and receipts of one phone a day. A phone past it is answered as if the
  recipient's mailbox were full, keeps its texts and tries again later.
  If you lower `--max-total-bytes` to 64 MiB or less, lower this with it,
  or one key can fill the relay.
- All bundles (the keys a phone publishes so that others can start a
  conversation with it) take at most 256 MiB (`--max-bundle-bytes`), each
  its bytes and 768 more: about 95,000 of the largest. Past that, the
  bundles put longest ago are dropped; a phone publishes its bundle again in
  every round, so only phones that have been away longest lose theirs, and
  nobody can start a conversation with such a phone until it is back.
- A connection that has not logged in (AUTH) is closed 60 s after its TLS
  handshake. One that has is closed when it sends nothing for 60 s, and when
  a request is not finished 120 s after the one before it. That does not
  stop a client that connects again and again, or one that logs in with a
  key of its own and goes on asking.
- When the system refuses the relay a thread for a connection, the relay
  closes that connection and goes on. It says "no thread for a connection"
  in the journal, at most once a minute: raise `TasksMax`, or lower
  `--max-connections`.
- If a request fails inside the relay in a way that may leave its memory
  wrong, the relay ends with exit code 1 at the next connection, and
  `Restart=on-failure` starts it again from the database.
- Anyone with the connection string can fill the 1 GiB with keys made for
  the purpose, and since the costs count, with far less traffic than 1 GiB:
  about 430,000 of the smallest envelopes, each to a key of its own. One
  sender key holds at most 64 MiB of it, so that takes at least sixteen
  sender keys, each on connections of its own; keys cost nothing. The
  relay then refuses every new envelope until those are 7
  days old; after that a refused SEND drops them (the relay looks at most
  once a minute). A restart does not clear them when `--db` is set. The
  same person can push the bundles of phones that are away out of the
  256 MiB by publishing bundles for keys made for the purpose. Denial
  of service is not prevented (tracker R-54, R-43).
- While the 1 GiB is full, each such look pauses every request for a time
  that grows with the envelopes stored (under a second per million
  envelopes in one test). Deleting 500,000 expired envelopes at once grew
  the database's write-ahead log to about the database's size in that
  test, so keep at least that much disk free.
- Anyone can still send to any mailbox (needed for first contact), but only
  after AUTH and only as itself: the relay stores an envelope only if its
  sender field is the authenticated key (tracker R-9). A full mailbox refuses
  new envelopes.
- The relay operator (whoever controls the server) can withhold, delete or
  reorder envelopes and sees metadata. The phones detect forgery and replay;
  they cannot detect withholding.

## 9. How long an envelope waits (`--ttl-secs`)

The relay keeps an envelope until its recipient's phone deletes it after
reading it, or until it is older than the envelope lifetime: 7 days by
default (`RelayConfig::default` in `crates/relay/src/server.rs`). The
"7 days" of section 8 are this lifetime. `--ttl-secs N` sets it in seconds.
For 30 days, extend `ExecStart` in the unit of section 4:

```ini
ExecStart=/usr/local/bin/arcium-relay --listen 0.0.0.0:7700 \
  --db /var/lib/arcium-relay/relay.db --keys /var/lib/arcium-relay/keys \
  --max-connections 256 --max-total-bytes 536870912 --ttl-secs 2592000
```

then `sudo systemctl daemon-reload` and `sudo systemctl restart arcium-relay`.
A value that is not a whole number of seconds stops the relay at start.
Do not use 0: every envelope then expires before it is read, and nothing
is delivered.

What a longer lifetime means:

- **A recipient away that long still gets what waited**, with one limit
  for first messages (the message that opens a conversation). The phone
  replaces its key pair for first messages only in a round it makes
  itself, at most once a round, and keeps the replaced pair as the
  previous one. So in its first round back, after an absence of any
  length, it opens a first message made from the bundle it had published.
  Tests: `a_first_message_that_waited_thirty_days_is_opened_in_the_first_round_back`
  (`crates/mobile-ffi/src/tests/spk_rotation.rs`),
  `a_thirty_day_lifetime_serves_an_envelope_29_days_old_and_not_one_30_days_old`
  (`crates/relay/src/server.rs`), `ttl_secs_2592000_keeps_envelopes_thirty_days`
  (`crates/relay/tests/binary.rs`).
- **Only one first message per absence is opened.** That bundle carries
  one one-time key, and opening a first message uses it up. Of the
  contacts who wrote to the phone for the first time while it was away,
  one gets through (none, if the phone used that key on a first message in
  its last round before it went away); each other sender's phone is refused, shows its first
  text as "not delivered", starts the conversation again by itself, and
  its later texts arrive. The text given up is not sent again by itself.
  Test: `two_first_contacts_to_an_offline_recipient_both_establish_in_either_key_order`
  (`crates/mobile-ffi/src/tests/first_contact.rs`). The longer the
  lifetime, the more such first contacts one absence can collect.
- **A first message is also refused if the recipient's phone replaced its
  keys twice before the message reached it**, for example when it was held
  back on the way. The sender's phone then does the same: "not delivered",
  and the conversation starts again from the new keys. Test:
  `a_handshake_past_its_grace_is_refused_and_the_initiator_starts_again`.
- **The limits fill sooner.** Envelopes stay longer, so more of them wait at
  once: for phones that stay offline, and for keys nobody reads. A mailbox
  holds at most 4096 envelopes (`--max-mailbox`) and all mailboxes together
  at most `--max-total-bytes` (1 GiB by default, 512 MiB in the unit of
  section 4), of which one sender's envelopes count at most
  `--max-sender-bytes` (64 MiB by default). When any of them is
  reached, new envelopes are refused (FULL); the sender's phone keeps the text and
  tries again after a wait that grows. Whoever fills the relay-wide cap on
  purpose (section 8) holds it for the whole lifetime, not 7 days.
- **Metadata stays longer.** While an envelope waits, the server's disk
  holds its recipient and sender keys, its size and the time it arrived
  (section 1): with 30 days, up to 30 days instead of 7. The row left after
  its delivery (section 7) goes after about two days whatever the lifetime.
- **A cancelled text can still arrive for the whole lifetime.** A text its
  sender cancels after the relay accepted it stays in the recipient's
  mailbox: only the recipient (and the server's operator) can delete it. If
  the recipient comes online within the lifetime, the phone accepts it;
  the sender's chat keeps showing it as cancelled. Test:
  `a_cancelled_transmitted_text_may_still_arrive`.
- **Changing the lifetime needs a restart, and raising it can bring
  envelopes back.** With `--db`, an envelope past the lifetime is deleted
  from the file when its mailbox is next sent to or read, when the
  relay-wide cap makes the relay drop expired envelopes everywhere (at most
  once a minute), or when the file is loaded at start. Loading keeps every
  envelope younger than the new lifetime, counted from the time stored with
  it (`Disk::load` in `crates/relay/src/disk.rs`). So after raising the
  lifetime, envelopes that were already past the old one but not yet
  deleted from the file are delivered after all. Lowering it deletes at the
  restart every envelope older than the new lifetime.
