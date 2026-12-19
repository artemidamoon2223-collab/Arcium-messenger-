# PSI query integrity: the server set, the signer and one-time queries — design (F-4, D1, D2)

**Status: design only; nothing here is implemented.** Written on the Owner's
order in the Builder chat "Arcium 1.15" on 2026-12-15: one fix design for
tracker finding F-4 and for two weaknesses of the contact-discovery program
that the Builder chat "Arcium 1.14" found the same day and reported in chat
only. They are called **D1** and **D2** here; these are not continuity
journal entries. By the Owner's decision of 2026-12-15 (journal D-410, item
7) the PSI program is not to be deployed anywhere, devnet included, until a
separate fix; this document designs that fix. The code is a separate task on
the Owner's word. The Owner's questions are **Р86–Р91** and, since the
revision of 2026-12-19, **Р100** (section 13); Р76–Р85 are taken
(`docs/DELETE-AND-EXPIRY-DESIGN.md`). **The Owner answered on 2026-12-15:
Р86 а, Р87 а, Р88 а, Р89 а, Р90 а, Р91 а**, the recommended option of each;
D1 and D2 go into the tracker as R-82 and R-83 by a separate PR (Р91 а).

When coded this is **rung 4**: the circuit's inputs and the nonce under which
its answer is encrypted change (PSI; key use and nonce rules are crypto in
the sense of `CLAUDE.md`, «Обращение с криптокодом»), and the program's
instructions and accounts change (PSI). Arcium 2 is required then.

Written against `main` `78e6f0dddb0966b0981c23f6c17b1edaf93ddd01`; every
repository `path:line` below was read at that commit. The Arcium libraries
were read from their published packages (1.2). Labels: `SOURCE_VERIFIED`
(read in the source), `INFERRED` (reasoned, not observed), `NOT_VERIFIED`
(not checked, with the reason). **Nothing was built or run**: no build, no
test, no computation.

**Revised 2026-12-19** by the Builder chat "Arcium 1.25", on the Owner's
order: corrections of the text after an outside model and an adviser
compared this design with the code. Each of their points was checked here
against the sources before it went in. The Owner's answers Р86–Р91 are
unchanged; one new question, **Р100**, is open (section 13). Passages added
or rewritten then carry "(rev. 2026-12-19)". Their repository `path:line`
were read at `main` `f1336e70ba4881bc5b9973252b3b07a768022b99`, where every
file under `arcium-psi/` is the same as at `78e6f0d`; their library
citations were read in the packages downloaded again from crates.io that
day, with two packages more than in 1.2: `anchor-attribute-account 1.0.2`
and `solana-falcon512 0.2.1`. Again nothing was built or run.

The weaknesses are described by their class (role confusion, replay, nonce
reuse) and only as far as the fix needs; this is not a procedure for using
them. No property of X25519, Rescue or any other primitive is examined; only
how this project's program and circuit use them (`CLAUDE.md`, «Анализ
безопасности»).

---

## 0. In one paragraph

`submit_psi_query` takes both encrypted lists from its caller. The Arcium
libraries bind an encrypted input to nothing but its X25519 key and its
nonce, and the circuit encrypts its answer to the first list's key with the
first list's nonce plus one. So a list anyone ever submitted (all are public
in transaction data) can be put in the second position by someone else, who
then gets an answer about it (D1); and someone else's first list can be
submitted again next to a second list whose answer the resubmitter can
predict, which reuses the keystream of the original answer, also public
(D2). Both are **confirmed by reading** the program and the libraries;
neither was run. The recommended fix: the second list is never an argument
again, but a set the program keeps in its own account, encrypted to the
Arcium cluster (`Enc<Mxe>`), written only through a circuit called by one
operator wallet fixed in the program, from entries encrypted under one
operator encryption key also fixed in the program, so that no user's
encrypted list can be written into the set (decision A); the circuit
encrypts each answer under a fresh nonce drawn inside the computation
(`Shared::new`), and the program accepts each client key once (decision C);
the signer pays and is recorded with the key, and a stricter binding is
offered as an option (decision B). All of this holds the same way on Arcium
0.10.4, 0.16.0 and 0.20.0-rc.2; the newer versions make reading the stored
set simpler, and change other things the code would have to follow (section
9; rev. 2026-12-19: this said they "only" make reading the set simpler).

---

## 1. Scope, sources

### 1.1 In scope

F-4 (`docs/SECURITY-FINDINGS.md:119`), D1, D2. The program
`arcium-psi/programs/arcium-psi/src/lib.rs`, the circuit
`arcium-psi/encrypted-ixs/src/lib.rs`, the TS client
`arcium-psi/tests/src/client.ts` and the helpers of the localnet test
`arcium-psi/tests/src/localnet/psi.localnet.ts`. Classes checked: role
confusion, replay, nonce reuse.

### 1.2 Library sources read

- crates.io, crates `arcis`, `arcis-compiler`, `arcis-interpreter`,
  `arcium-anchor`, `arcium-client`, `arcium-macros`, each at **0.10.4**
  (ours; published 2026-05-27), **0.16.0** (the newest release, 2026-10-23)
  and **0.20.0-rc.2** (the newest version, a release candidate published on
  2026-12-15 at 11:53 UTC; not a release).
- npm, `@arcium-hq/client` **0.10.4** and **0.20.0-rc.2** (dist-tags:
  `latest` 0.16.0, `rc` 0.20.0-rc.2).
- Versions, dates and dist-tags were read from the crates.io and npm
  registry APIs on 2026-12-15; the fresh review of this document had no
  network and did not re-check them.
- A citation names the package, its version and the path inside it, e.g.
  `arcis-compiler 0.10.4 src/utils/crypto/rescue_cipher.rs:94-148`.
- The on-chain Arcium program and the Arx node software are not in these
  packages. What they do is read only from the IDL shipped in
  `arcium-client` (`idls/arcium.json`), and marked as such.

---

## 2. What the libraries do

### 2.1 Which key and nonce encrypt the circuit's answer

- The circuit returns `client_data.owner.from_arcis(MatchResult { … })`
  (`arcium-psi/encrypted-ixs/src/lib.rs:99`). `from_arcis` on a `Shared`
  owner adds one to the owner's nonce and encrypts to the owner's X25519
  public key: `arcis-interpreter 0.10.4 src/mock-library/cipher.rs:26-33`
  (the library the compiler builds circuits from) and
  `src/interpreter/library/cipher.rs:162-215` (`encrypt_client_func`: the
  key from the owner's public key, the owner's nonce). The native mirror
  does the same: `arcis 0.10.4 src/enc.rs:168-177`, `:204-209`.
  `SOURCE_VERIFIED`. The "+ 1" was also observed on localnet MPC: the
  localnet test decrypts real answers with `decryptResult`
  (`psi.localnet.ts:378`), which requires the request's nonce + 1
  (`client.ts:125-128`), and the tracker's F-3 row records that job passing
  in CI run 37400401705 (`RUNTIME_VERIFIED` there, by CI; not re-run here).
- **Key.** `RescuePrimeHash(1 ‖ X25519(MXE secret, client public key) ‖ 5)`,
  the last element being `RESCUE_KEY_COUNT` = 5:
  `arcis-compiler 0.10.4 src/utils/crypto/rescue_cipher.rs:58-85`,
  `src/utils/crypto/key.rs:33`; the TS
  client derives the same key from its side,
  `@arcium-hq/client 0.10.4 src/cryptography/rescueCipherCommon.ts:67-70`.
  Nothing else goes in: no circuit, instruction, parameter position or role.
  `SOURCE_VERIFIED`.
- **Mode.** Counter mode without an authentication tag. Keystream block `i`
  is the Rescue permutation, under that key, of `(nonce, i, 0, 0, 0)`; a
  ciphertext element is the plaintext plus the keystream in the field:
  `rescue_cipher.rs:94-148`; TS `rescueCipherCommon.ts:200-210`,
  `rescueCipher.ts:6-9`. `SOURCE_VERIFIED`.
- **Consequence.** An answer's keystream is a function of the first input's
  public key and nonce only. Two computations whose first input carries the
  same key and nonce encrypt their answers under the same keystream.
  `INFERRED` from the three facts above.
- **Newer versions: the same.** `arcis-interpreter 0.20.0-rc.2
  src/mock-library/cipher.rs:26-33`; `arcis-compiler 0.20.0-rc.2
  src/utils/crypto/key.rs:114-149` (the same derivation, moved),
  `src/utils/crypto/rescue_cipher.rs:89-100`, `:120-143` (the same counter
  mode); `arcis-interpreter 0.16.0 src/mock-library/cipher.rs:26-33`.
  `SOURCE_VERIFIED`.

### 2.2 Can an input made for one role be used in the other

- **Yes, wherever the two parameters have the same shape.** The key
  derivation holds no role and no circuit (2.1). The program-side argument
  check compares only kinds — an X25519 key, a `u128`, "a ciphertext":
  `arcium-anchor 0.10.4 src/arg_match_param.rs:66-101`. In our circuit
  `ClientContacts` and `ServerContacts` have the same shape, ten `u64` and
  one field element (`encrypted-ixs/src/lib.rs:30-39`), and
  `submit_psi_query` packs both the same way
  (`programs/arcium-psi/src/lib.rs:127-157`). A list encrypted as a "client"
  list is decrypted correctly in the "server" position, and the reverse.
  Each step `SOURCE_VERIFIED`; the end-to-end behaviour `INFERRED` (not run).
- A different shape would not be a defence either: counter mode without a
  tag decrypts any field element to some value (tracker F-3, limit 1).
  (rev. 2026-12-19: this said "any bytes". A ciphertext element travels as
  32 bytes; what the nodes do with 32 bytes that are not the canonical form
  of a field element was not read, `NOT_VERIFIED`.) What closes
  role confusion is who can produce a valid ciphertext for a position (2.5),
  not the type of the position.
- 0.20.0-rc.2: the same (`arcium-anchor 0.20.0-rc.2
  src/arg_match_param.rs:137` onward; the derivation as in 2.1).

### 2.3 Is there protection against replay

- **Of inputs: recorded, but no check against a repeat is visible.**
  (rev. 2026-12-19: this said "Nothing records a key and nonce or an
  input", which the IDL contradicts.) `queue_computation` takes a
  computation offset chosen by the caller and the arguments
  (`arcium-anchor 0.10.4 src/lib.rs:248-283`; the IDL's `queue_computation`,
  `arcium-client 0.10.4 idls/arcium.json:6386`). The Arcium program's
  account for a computation stores that computation's arguments, while
  that account exists (the IDL also has `claim_computation_rent`,
  `:634`):
  `ComputationAccount` (`idls/arcium.json:11083`) has a field `arguments`
  (`:11136`) of type `ArgumentList` (`:11139`). So the key, nonce and
  ciphertexts of a queued input are held in that account as well as in the
  transaction. What the libraries and the IDL do not show is any comparison
  of one computation's arguments with another's: the account's address is
  derived from the cluster and the caller's offset alone
  (`idls/arcium.json:6448`, seeds `:6477`, `:6482`;
  `arcium-anchor 0.10.4 src/lib.rs:546-558`), no account or field is
  indexed by a key and nonce, and the errors name a computation already
  initialized or already called back (`:9774`, `:9779`), not a repeated
  input. `SOURCE_VERIFIED` for the libraries and the IDL. Whether the
  on-chain Arcium program compares a new computation's arguments with
  earlier ones is `NOT_VERIFIED`: its source is not in the packages. This
  design assumes it does not (3.2, fact 2).
- **Of outputs: partly.** The message the cluster signs covers the output
  bytes and the slot and slot counter of the computation account passed to
  the callback: `arcium-anchor 0.10.4 src/lib.rs:191-233` (message
  `:201-213`); `0.20.0-rc.2 src/lib.rs:325-345`. `SOURCE_VERIFIED`. It
  covers neither the circuit, nor the program that queued the computation,
  nor the address of that account (rev. 2026-12-19; section 8). But
  the slot and counter are read from fixed offsets of whatever account is
  passed (`0.10.4 src/lib.rs:372-393`); our callback takes that account
  unchecked (`programs/arcium-psi/src/lib.rs:309-311`); and the callback
  macro's other gate is that the previous instruction is an Arcium callback
  instruction (`arcium-macros 0.10.4 src/arcium_program_macro.rs:87-112`).
  Whether the Arcium program binds the passed account to the computation,
  and whether a slot and counter are unique per computation, is in the
  on-chain program: `NOT_VERIFIED`. This protects the callback at best, not
  the inputs. It matters once a callback writes state (section 8).
- **Our program keeps no record either.** The accounts of
  `submit_psi_query` include no user state (`lib.rs:253-297`). The program's
  only nonce check is in the legacy `submit_query` (`lib.rs:73-74`), which
  the MPC path does not use. `SOURCE_VERIFIED`.

### 2.4 How data from an account reaches a circuit

- **0.10.4: `ArgBuilder::account(pubkey, offset, length)`**
  (`arcium-anchor 0.10.4 src/arg_builder.rs:118-128`). It covers
  `length / 32` consecutive circuit parameters, each read as a 32-byte word,
  with no kind check (`src/arg_match_param.rs:113-122`). The account is not
  among `queue_computation`'s accounts in the IDL, so the on-chain program
  cannot read it when it queues; the nodes read it later. That it is not
  passed: `SOURCE_VERIFIED`. That the nodes read it at execution time:
  `INFERRED`. How a `u128` parameter (an `Enc`'s nonce) is read from a
  32-byte word: `NOT_VERIFIED`.
- **0.10.4, without new library behaviour:** the program reads its own
  account and passes the values as ordinary arguments
  (`.plaintext_u128`, `.encrypted_u64`), exactly as it passes the caller's
  today (`lib.rs:128-157`). The computation then sees a snapshot taken at
  queue time. `INFERRED` (the same calls, another source of bytes).
- **0.16.0 and 0.20.0-rc.2 add `packed_account`:** each parameter at its
  natural width (16 bytes for a `u128`, 32 for a ciphertext or a key), "the
  layout of computation outputs, so outputs can be stored as they are"
  (`arcium-anchor 0.16.0 src/arg_builder.rs:179-197`; `0.20.0-rc.2
  src/arg_builder.rs:196-214`). `SOURCE_VERIFIED`.
- **Writing an account from a computation:** the callback instruction can
  carry extra accounts, writable on request (`arcium-macros 0.10.4
  src/callback_macros.rs:122-148`; the same lines in 0.20.0-rc.2). Our
  program passes none today (`lib.rs:161-165`). `SOURCE_VERIFIED`.

### 2.5 Two library facts the fix relies on

- **A fresh nonce inside the computation.** `Shared::new(public_key)` makes
  an owner whose nonce is 128 bits drawn inside the computation and made
  public (`ArcisRNG::gen_public_integer_from_width(128)`): `arcis 0.10.4
  src/standard_library/crypto.rs:14-19`, `src/rng.rs:35-37`; the same in
  `0.20.0-rc.2 src/standard_library/crypto.rs:14-19`. An answer encrypted
  to `Shared::new(client_data.owner.public_key)` instead of
  `client_data.owner` gets a keystream that no input determines.
  `SOURCE_VERIFIED` for the library. That this compiles in our circuit, and
  that real nodes draw a fresh value for every computation: `NOT_VERIFIED`
  (to check in the code task).
- **Only a circuit can make an `Enc<Mxe>`.** `Enc<Mxe, T>` is encrypted
  under the cluster's own Rescue key (`RescueCipher::new_for_mxe`,
  `arcis-compiler 0.10.4 src/utils/crypto/rescue_cipher.rs:87-92`);
  decrypting it "requires participation from all nodes that comprise the
  MXE cluster" (`arcis 0.10.4 src/standard_library/crypto.rs:21-27`). So a
  client cannot produce an `Enc<Mxe>` of a content it chooses.
  `SOURCE_VERIFIED` for the code path; that the cluster's key stays secret is
  the library's stated trust model, `INFERRED` here.

### 2.6 Summary across versions

| Question | 0.10.4 | 0.16.0 | 0.20.0-rc.2 |
|---|---|---|---|
| Answer's key | from the first input's X25519 key only | same | same; also `MlKemShared` (ML-KEM-768), same nonce rule |
| Answer's nonce | first input's nonce + 1 | same | same |
| Authentication tag | none (counter mode) | none; AES-CTR inputs added, no tag | same |
| Role or circuit in the key | no | no | no |
| Input replay protection | none | none | none |
| Fresh nonce in a circuit | `Shared::new`, `Mxe::get` | same | same |
| Account data as input | `account` (32-byte words) | + `packed_account` | + `packed_account` |
| Cluster's output signature | BLS, covers the slot | BLS | one Falcon-512 per node |
| `anchor-lang` required | `=1.0.2` | `=1.0.2` | `=1.2.2` (Solana v4 crates) |

Sources for the rows not cited above: AES-CTR, `arcis 0.16.0
src/aes_enc.rs:21` and `0.20.0-rc.2 src/aes_enc.rs:21` (that AES inputs
carry no tag is `INFERRED` from the mode's name, not read further);
`MlKemShared`, `arcis 0.20.0-rc.2 src/standard_library/crypto.rs:21-41`;
Falcon-512, `arcium-anchor 0.20.0-rc.2 src/lib.rs:119-126`; `anchor-lang`,
each version's `arcium-anchor` `Cargo.toml`. `SOURCE_VERIFIED` unless
marked.

---

## 3. D1 and D2 against the code

### 3.1 D1 — the second position accepts anyone's list. CONFIRMED (read, not run)

1. Both lists are instruction arguments; the only check is that neither key
   is all zeros (`programs/arcium-psi/src/lib.rs:105-120`).
   `SOURCE_VERIFIED`.
2. Nothing binds an encrypted list to a role (2.2). `SOURCE_VERIFIED`.
3. The answer goes to the key of the first list
   (`encrypted-ixs/src/lib.rs:99`; 2.1). `SOURCE_VERIFIED`.
4. Every list ever submitted is public, as instruction data of a Solana
   transaction; so is every answer, as data of the callback transaction (the
   localnet test reads it back from there, `psi.localnet.ts:501-549`).
   `INFERRED`.

So whoever holds any list ever submitted — another user's own contact list
included — can have phone numbers of its choice compared against that list
and read the answer, ten numbers per query, for the fee. Class: **role
confusion** (a ciphertext accepted in a role its author did not give it).
1.14's "from the blockchain" is right, with one precision: the lists on
chain are those inside earlier `submit_psi_query` transactions, in either
position. Phone numbers are a small space to guess from (tracker C-12),
which makes a membership answer about chosen numbers useful.

Exposure today: none known. The program is not to be deployed anywhere
until a separate fix (D-410, item 7), its program ID is a placeholder
(tracker F-14), whether an earlier build was ever deployed is
`NOT_VERIFIED` (tracker F-3, limit 6), and the app does not call PSI
(tracker C-12). Severity: HIGH once deployed (tracker R-82, Р91 а).

### 3.2 D2 — an answer's keystream can be reused. CONFIRMED (read, not run)

1. An answer's keystream depends only on the first input's key and nonce
   (2.1).
2. The program accepts the same first input any number of times, each with
   a new computation offset (2.3).
3. The second list is the caller's choice (3.1, fact 1), so a caller can
   choose one whose answer it knows in advance. `INFERRED` from the
   circuit's logic (`encrypted-ixs/src/lib.rs:78-99`).
4. All answers are public (3.1, fact 4).

So a third party can obtain a second answer under the same keystream as a
user's real answer, with a plaintext it knows, and from them read the real
answer: which of the user's contacts are in the set. By repeating with other
second lists it can also compare the user's contacts against lists of its
choice. Class: **nonce reuse caused by replay**. The user's client cannot
prevent it: its key and nonce were fresh (`psi.localnet.ts:431-435`).
1.14's references hold: `client.ts:82-97` computes the answer's nonce as the
request's plus one, and `client.ts:114-146` decrypts with it and checks it
(`:125-128`). They show the "+ 1" rule; they are not themselves the cause.

Exposure today: none known, for the same reasons as D1. Severity: HIGH
once deployed (tracker R-83, Р91 а).

### 3.3 Noticed while checking (not D1 or D2)

- **N1, a rule for the future client.** If one key ever served two queries
  with nonces `n` and `n + 1`, the first query's answer and the second
  query's input would share a keystream. `encryptContacts` takes its nonce
  from the caller with no rule (`client.ts:69-80`); the localnet test makes
  a fresh key for every list (`psi.localnet.ts:432`). No production client
  exists. Rule for the client: one fresh key per query. `INFERRED`.
- **N2, size.** Removing the second list from the transaction frees about
  400 bytes; `submit_psi_query` was 1231 of 1232 bytes (tracker F-3,
  limit 4). `INFERRED`.
- **N3, a tracker detail.** The F-3 row says the circuit passes six mock-MPC
  tests; `encrypted-ixs/src/lib.rs` has five `#[test]` functions (`:180`,
  `:196`, `:207`, `:221`, `:244`). `SOURCE_VERIFIED`; for a later tracker
  update, not changed here.

---

## 4. What the fix must achieve

- **G1.** The second position is filled only from a set the program holds,
  and only the operator's own entries reach that set; no caller, the
  operator included, can put another user's ciphertext there. (F-4, D1)
- **G2.** No answer is encrypted under a keystream used before, whatever
  callers do — provided the nodes draw the answer's nonce freshly (2.5,
  `NOT_VERIFIED`), and up to the chance that two random 128-bit nonces
  collide. (D2)
- **G3.** One client input leads to at most one computation. (D2; it also
  covers the case where G2's proviso fails)
- **G4.** Each query is attributed to the wallet that signed and paid for it.
  (The Owner's "bind the query to its signer".)

Not goals of this fix (section 11): hiding who queries; limiting how many
numbers an honest querier tests; delivering the answer (F-14); how the client
gets the MXE key (AS-11 of
`docs/SECURITY-REVIEW-2026-12-15-attack-surface.md`); the unsalted contact
hash (C-12); authenticating the answer (F-3, limit 1); the Rust RescueCipher
stub (M-3).

---

## 5. Decision A — where the second list comes from, and who may write it (Р86, Р87)

**а) A set the program holds, written only by the operator, from entries
encrypted under one fixed operator key (recommended).** The circuit's
second parameter becomes `Enc<Mxe, ServerContacts>`, read from a program
account (PDA); `submit_psi_query` loses `server_data`. To write the set, the
operator encrypts the entries to the cluster as
`Enc<Shared, ServerContacts>` and calls a new instruction, signed by the
operator wallet; a new circuit re-encrypts them as `Enc<Mxe>`, and its
callback stores the result, nonce included, in the PDA. Since only a circuit
can make an `Enc<Mxe>` (2.5), no caller can put a list of its own making in
the second position.

The set-writing circuit is itself a second place that decrypts an
`Enc<Shared>` of the client list's shape, so it must not accept another
user's ciphertext, or a hostile or stolen operator wallet could write a
user's published list — or any other public ciphertext of the same shape,
such as an answer — into the set and then query it: D1 again, moved to the
operator. Hence two constants, like the circuit URL (`lib.rs:8-11`), so
nobody takes either role by calling an initialisation first:
1. the operator **wallet** that alone may sign the set update;
2. the operator **encryption key**: the set update accepts entries only
   under this one X25519 public key, with a nonce strictly greater than the
   last one used, which the PDA keeps (one writer, so a counter is sound
   here, unlike for clients in 7). No user ciphertext is under that key, and
   `submit_psi_query` refuses it as a client key.

- Weak points: the operator sees every registered number in clear, and the
  unsalted hash is the number (C-12); whoever holds the operator wallet
  decides which numbers answer "registered"; the operator encryption key's
  secret decrypts every set ever written from chain, so a thief of it learns
  all registered numbers, past ones included; both keys are program
  constants, so replacing a lost or stolen key needs a program upgrade, and
  whoever holds the program's upgrade authority is the stronger role (it can
  replace keys, circuits and checks); the set is replaced as a
  whole, ten entries as today (Р87). (rev. 2026-12-19: this cited tracker
  F-14 for the upgrade authority. F-14's text does not mention it: that row
  is about the placeholder program ID, the undelivered result and "MXE
  authority semantics". No tracker row and no document under `docs/` says
  who holds the upgrade authority; that is an open item for before a
  deploy.)

Not offered: fresh operator encryption keys guarded only by the one-time key
record of 7 а. An operator that sees a user's query before it lands could
still write that user's list into the set; the record would then be all
that stands between the operator and D1.

**б) A set the program holds; each wallet adds its own number.** As а, but a
circuit appends one entry per wallet to the stored set.
- Weak points: nothing proves the wallet owns the number, so anyone can make
  any number answer "registered"; a fixed-size set fills up with entries from
  throwaway wallets; appending and removing need count logic and a "full"
  answer in the circuit. Needs a way to prove a number's owner (for example
  an SMS check), which is a design of its own.

**в) The caller still supplies the list, signed by the operator.** The
program checks an operator signature over the list (key, nonce,
ciphertexts) through Solana's Ed25519 signature-check instruction.
- Weak points: the set stays `Enc<Shared>` under an operator key, so that
  key's secret decrypts the set from chain forever; a signed list can be
  replayed until it expires, so it needs an expiry; a signature path on the
  phone and in the program; role confusion is closed only by program checks,
  not by who can produce the ciphertext.

**Advice: а** for the coming tests on the Owner's two phones; б later, as a
separate design, once a number's owner can be proved.

**Size (Р87).** The circuit compares 10 client entries with 10 server
entries; that circuit measured 1,307,059,902 ACUs (tracker F-3, CI run
37400401705). A larger set costs more; about linearly in its size is
`INFERRED`, not measured.

**How the program hands the stored set to the circuit** (a technical choice,
recorded here, not a question): on 0.10.4, copy it from the PDA into the
arguments when queuing (2.4, second bullet): a consistent snapshot with calls
already in use. `account` (32-byte words) leaves the reading of the `u128`
nonce `NOT_VERIFIED`, and since the nodes read it later, a set rewritten in
between could pair an old nonce with new ciphertexts (decryption to garbage,
most likely a `valid = false` answer; `INFERRED`). On 0.16 or later,
`packed_account` over the stored output reads nonce and ciphertexts in one
piece.

---

## 6. Decision B — binding a query to its signer (Р88)

What binding is for, once A and C are done: the answer can be read only by
the holder of the client key's secret, and under a fresh keystream (C, with
G2's proviso), and no input can be written into the set (5 а), so a copy of
someone's input gives the copier nothing readable. What is left is
G4 (cost, and any future limit, attributed to a wallet) and stopping a third
party from using up someone's input: a copier that gets in first makes the
owner's query fail. That is **griefing** (spoiling without gain), not a
leak.

**а) Record the signer; no strict binding (recommended).** The program's
one-time key record (decision C) stores the signer; the signer pays for the
computation and the record.
- Weak points: a copier that watches pending transactions can use a key
  first; the owner's query then fails and is retried with a new key; the
  copier learns nothing and pays. The record links wallet and key, as the
  signed transaction already does (C-12).

**б) A key registered in advance.** A wallet registers the key of its next
query in an earlier transaction (the same one-time record, with the wallet
as owner); `submit_psi_query` accepts a key only from the wallet that
registered it.
- Weak points: two transactions per query (or each query registers the next
  key, and a watcher can then register that key first: the griefing moves,
  it does not vanish); more state; the next key's secret waits on the
  phone.

**в) Proof that the signer holds the key.** The client signs (wallet,
program, key, nonce) with a key made from the same secret as its X25519
key; the program checks that signature and that the two keys belong
together.
- Weak points: new crypto code on the phone and in the program, a rung-4
  change of its own; the check that two keys belong together is costly on
  chain and easy to get wrong; it closes only the griefing.

Not offered: a "signer" field inside the encrypted input, checked by the
circuit. Counter mode without a tag lets anyone shift a field whose value it
knows, and the signer is public, so such a check could be forged (class:
malleability; F-3, limit 1).

**Advice: а**; reconsider б if griefing is ever seen.

---

## 7. Decision C — making each query one-time (Р89)

Why A alone is not enough: with the second list taken from the program, a
copied input meets the same set and gets the same answer under the same
keystream, which shows nothing; but once the set has changed between the
two, the two answers under one keystream show which of them changed.
`INFERRED`.

**а) A fresh answer nonce and a permanent one-time key record
(recommended).**
1. The circuit encrypts the answer to
   `Shared::new(client_data.owner.public_key)` (2.5). This closes keystream
   reuse at its root, even if a program check is bypassed or a later
   instruction forgets it — provided the nodes draw the nonce freshly (G2).
2. The program accepts each client key once: `submit_psi_query` creates a
   record at a PDA derived from the key alone (not key and nonce), which
   fails if it exists, and keeps it. Any later instruction that takes a
   client-encrypted input must create the same record. The record also
   covers the case where the nodes' nonce is not fresh. (The operator's set
   update needs no record: its key is fixed and its nonce counted, 5 а.)
3. (rev. 2026-12-19) **One record per key assumes one byte string per key.**
   The record's address comes from the 32 bytes of the key as sent. If two
   different byte strings stood for the same key inside the computation, the
   same input could be queued under two records and G3 would fail (G2 would
   still stand on the fresh nonce). What the library checks is the key as a
   field element, not the 32 bytes sent: a circuit gets the key from a
   field-element container (`arcis 0.10.4 src/enc.rs:376-381`) through
   `ArcisX25519Pubkey::new_from_x` (`:307-317`), which writes that element
   back as its canonical bytes and checks those (`arcis-compiler 0.10.4
   src/utils/crypto/key.rs:342-350`): not 0, 1, the two listed order-8
   values or the generator, and a point of the prime-order subgroup
   (`src/utils/elliptic_curve.rs:573-625`); a key that fails is not refused
   but replaced by one fixed default key (`enc.rs:313-315`;
   `key.rs:363-367`). The library's comment says the node checks the client
   key and inputs it as a curve value (`key.rs:236-237`). `SOURCE_VERIFIED`
   for the library. So whether the 32 bytes must be the canonical form is
   decided where the nodes turn them into a field element, in the node
   software: `NOT_VERIFIED`. A second byte string per key is plausible: the
   library's own bytes-to-key helper adds the bytes up in the field, which
   reduces them modulo the field's prime (`arcis 0.10.4
   src/standard_library/crypto.rs:82-94`), and the key's value plus that
   prime still fits in 32 bytes (`INFERRED`). Section 10 has a localnet test
   for it. If that test shows a second byte string accepted, G3 does not
   hold: the code task stops there and brings it to the Owner, with the
   remedy it sees (for example the program refusing key bytes that are not
   the canonical form), which would be a change of this design. (rev.
   2026-12-19, corrected after the fresh check: the first wording read the
   library's byte check as applying to the bytes sent.)
- Weak points: rent for one small account per query, never returned — about
  0.0012 SOL for a 41-byte account at the standard rent rate (`INFERRED`);
  the client must take the answer's nonce from the output instead of
  computing request + 1 (`client.ts:82-97` and `:125-128` change), so the
  "+ 1" link between request and answer is gone and the answer is matched to
  its query by the computation account, as the localnet test already does
  (`psi.localnet.ts:538`).

**б) A fresh answer nonce only.**
- Weak points: the same input can be computed again (no leak while the
  nodes' nonce is fresh, but no "one input, one computation"), and D2 then
  rests on a single mechanism, the nodes' randomness, which is
  `NOT_VERIFIED` (2.5). Cheaper.

**в) A record with expiry.** The nonce carries a recent slot number; the
program accepts recent ones only, and records older than the window can be
closed and their rent returned.
- Weak points: a rule on the nonce's format (a protocol change); the client
  needs a recent slot; more cases to test; outside the window only the
  fresh nonce stands, as in б.

Not offered: a per-wallet increasing counter, as in the legacy
`submit_query` (`lib.rs:73-74`): another wallet can resubmit the same input
with its own counter.

**Advice: а.**

---

## 8. The recommended fix, end to end (design for the code task)

With Р86 а, Р88 а, Р89 а:

**Circuit** (`arcium-psi/encrypted-ixs/src/lib.rs`)
- `psi_intersect(client_data: Enc<Shared, ClientContacts>, server_set:
  Enc<Mxe, ServerContacts>) -> Enc<Shared, MatchResult>`, answering to
  `Shared::new(client_data.owner.public_key)`. The comparison logic and the
  count checks stay as they are (F-3).
- New `set_server_set(entries: Enc<Shared, ServerContacts>) ->
  Enc<Mxe, ServerContacts>`, re-encrypting with `Mxe::get()`. A stored set
  with an out-of-range count already fails closed: every answer comes back
  with `valid = false` (`encrypted-ixs/src/lib.rs:78-80`, `:94`).
- The circuit file changes, so its hash, URL and release asset change
  (`lib.rs:13-29`, `docs/HOME-DEPLOY.md` step 1b), and the second circuit
  gets its own computation definition and off-chain source.

**Program** (`arcium-psi/programs/arcium-psi/src/lib.rs`)
- Two constants: the operator wallet and the operator encryption key (5 а).
- A PDA for the set, at fixed seeds: the stored `Enc<Mxe>` (its nonce and
  eleven ciphertexts, the shape of the library's `MXEEncryptedStruct`,
  `arcium-anchor 0.10.4 src/lib.rs:62-65`), the last operator input nonce,
  the computation offset of the update in flight, and a flag `written`
  (rev. 2026-12-19; the states are listed below).
- (rev. 2026-12-19) The stored set is held as the program's own fields
  (a `u128` and eleven 32-byte arrays), not as a nested
  `MXEEncryptedStruct<11>`. That library type derives only
  `AnchorSerialize` and `AnchorDeserialize`
  (`arcium-anchor 0.10.4 src/lib.rs:61-65`), while `#[account]` adds
  `#[derive(…, Clone)]` to the account struct
  (`anchor-attribute-account 1.0.2 src/lib.rs:227`), and a derived `Clone`
  needs every field to be `Clone`. So an account struct with the library
  type nested in it would not compile (`INFERRED` from Rust's rule for a
  derived `Clone`; `NOT_VERIFIED` by a build, nothing was built).
- `set_server_set(entries, computation_offset)`: the signer must be the
  operator wallet; `entries.encryption_key` must be the operator encryption
  key and `entries.nonce` greater than the stored one, which it replaces;
  records `computation_offset` as the update in flight (a newer update
  replaces an older one in flight); queues the new circuit with the set PDA
  as a writable callback account.
- The callback of `set_server_set` must call `verify_output` on its output
  before it uses anything from it, with the cluster account pinned to this
  MXE's cluster, as the answer callback does today
  (`programs/arcium-psi/src/lib.rs:190-193`, `:314-315`) (rev. 2026-12-19:
  stated here as a requirement). It writes the set only if its computation
  account is the one derived from the offset in flight and is owned by the
  Arcium program, and only on a success output; it then sets `written` and
  clears the offset. A failure output leaves the account as it was (the
  states below).
- (rev. 2026-12-19; this replaces "So an older, foreign or replayed signed
  output cannot overwrite the set, whatever the Arcium program checks".)
  **What that check rests on.** The cluster's signature covers one domain
  byte, the output bytes, and the slot and slot counter read from the
  computation account passed to the callback
  (`arcium-anchor 0.10.4 src/lib.rs:190-234`, `:372-393`). It does not
  cover the circuit, the program that queued the computation, or the
  address of the computation account; that address is derived from the
  cluster and the offset, not from the program (`:546-558`).
  `SOURCE_VERIFIED`. The key is the
  cluster account's (`:196-199`), so the same key signs the outputs of
  other computations of that cluster, of other programs too (`INFERRED`).
  The callback macro's gate checks that the previous instruction is an
  Arcium `callback_computation`, not which computation it is for
  (`arcium-macros 0.10.4 src/arcium_program_macro.rs:87-112`). A queued
  computation names its callback instructions with a program ID of their
  own (`CallbackInstruction.program_id`,
  `arcium-client 0.10.4 idls/arcium.json:10743`, `:10751`); whether the
  Arcium program lets a computation queued by one program name an
  instruction of another is `NOT_VERIFIED`. So the program's own check is
  enough to tie an output to the update in flight under two conditions
  that lie in the on-chain Arcium program and the node software: (1) the
  cluster key never signs two messages of the form [success byte, output,
  slot, slot counter] with the same slot and slot counter — no two
  computations whose outputs it signs carry the same pair, and nothing
  else it signs takes that form; (2) for as long as this program keeps an
  update's offset as the one in flight, the account at the derived address
  holds the slot and counter of that update and of no other computation.
  Condition 2 reaches past the computation's own life: this design keeps
  the offset after a failure output or a missing callback (the states
  below), and the IDL has instructions named `claim_computation_rent` and
  `reclaim_expired_computation_fee` that take the computation account
  (`arcium-client 0.10.4 idls/arcium.json:634`, `:7002`); if one closes
  it, the offset could be queued again by another caller on the cluster
  (`INFERRED` from their names and the address's seeds). Both conditions
  are `NOT_VERIFIED`: the program's and the nodes' source is not in the
  packages. If one of them fails, the set rests on whether the Arcium
  program binds a callback to its own computation and to the program that
  queued it (2.3, `NOT_VERIFIED`); without that, nothing the program itself
  checks tells a signed output of another computation of the same length
  (368 bytes: a nonce and eleven ciphertexts,
  `arcium-macros 0.10.4 src/gen_callback_types.rs:51`) from the update's
  own. Whether the program gets a further check of its own is question
  Р100 (section 13).
- `submit_psi_query(client_data, computation_offset)`: refuses the operator
  encryption key; creates the one-time record for
  `client_data.encryption_key` (payer and recorded owner: the signer);
  refuses if the set was never written; passes the client input as now and
  the stored set as copied arguments (5, last paragraph).
- (rev. 2026-12-19) **The arguments, named.** The client input stays as
  today: one `x25519_pubkey`, one `plaintext_u128` and eleven
  `encrypted_u64` (`lib.rs:130-142`). The stored set follows as one
  `plaintext_u128` (the stored nonce) and eleven `encrypted_u64` (the
  stored ciphertexts) (`arcium-anchor 0.10.4 src/arg_builder.rs:84`, `:92`),
  with no key: an `Mxe` owner holds a nonce only
  (`arcis 0.10.4 src/standard_library/crypto.rs:25-27`). That is 25
  arguments, against 26 today. `set_server_set` passes the operator's
  entries the way a client input is passed. That these are the circuit's
  parameters is `INFERRED` until `#[check_args]` compiles it.
- (rev. 2026-12-19) **States of the set account.**
  - *Not created* (before the first `set_server_set`): the account does not
    exist and `submit_psi_query` fails when Anchor loads it, as the
    program's comment records for a missing signer PDA (`lib.rs:266-268`).
  - *Created, never written*: the first `set_server_set` creates it, after
    the operator-wallet check, the operator paying. `written` is false; the
    stored nonce and ciphertexts are zero and are not a set.
    `submit_psi_query` refuses with an error of its own on
    `written == false`. "No set yet" is never read from zero bytes: an
    all-zero `Enc<Mxe>` handed to the circuit would decrypt to some value.
  - *Written*: `written` is set by the set callback on a verified success
    output and by nothing else, and is never cleared.
  - *The operator's counter* (the last operator input nonce) starts at 0,
    so the first accepted nonce is 1 or more and 0 is never accepted. A
    nonce equal to the largest `u128` ends the series; only the operator
    can send it, and the way out would be a program upgrade.
  - *After an update that did not complete* — a failure output, no callback
    at all, or a newer update queued over it — the stored set and `written`
    are unchanged, so queries go on against the last written set (or are
    refused if there is none). The counter already holds that update's
    nonce, or a newer one's if a newer update was queued over it, because
    `set_server_set` replaces it when it queues; the same ciphertext
    cannot be sent again, and the operator encrypts the entries again
    under a higher nonce. The offset in flight stays
    recorded until the next `set_server_set` replaces it; a late success
    output of the replaced update is then refused. On a failure output
    `verify_output` returns an error without checking any signature
    (`arcium-anchor 0.10.4 src/lib.rs:228`), so the callback returns that
    error and changes nothing. It must not clear the offset in flight on a
    failure output, which `verify_output` does not authenticate. What the
    Arcium program does with a callback that returns an error, and whether
    the failed or expired computation's account is closed while its offset
    is still recorded here (condition 2 above), is `NOT_VERIFIED`.
- The non-zero key check stays; the callback of `psi_intersect` is unchanged
  (delivering the answer is F-14).

**Client** (`arcium-psi/tests/src/client.ts`, later the app)
- Take the answer's nonce from the output; drop the "+ 1" check; match the
  answer to its query by the computation account; one fresh key per query
  (N1); forget the key's secret once the answer is read.

**Transaction size.** One 400-byte input fewer, two accounts more (the key
record and the set, about 64 bytes unless they go into the lookup table):
roughly 900 bytes, `INFERRED`; the copied set travels in the program's call
to `queue_computation`, not in the transaction. To be measured as the
localnet test does today.

**Migration.** No migration is designed: nothing is to be deployed before
the fix (D-410, item 7), and no deployed program or account of ours is
known. (rev. 2026-12-19: this said "so nothing migrates", firmer than what
is known. Whether any circuit is deployed is `NOT_VERIFIED` (tracker F-3,
limit 6), and whether an earlier program build was ever deployed was not
checked either; if one turns up, what happens to it and its accounts is an
open item, not decided here.) The placeholder program ID
stays F-14's question.

---

## 9. What changes on 0.16.0 or 0.20.0-rc.2

- **D1 and D2 exist the same way** on both: nonce + 1, a key made from the
  X25519 key alone, no tag, no input replay protection (2.6). The fix is the
  same.
- **0.16.0 and later:** `packed_account` reads the stored `Enc<Mxe>` output
  as it is, nonce and ciphertexts together, so the program no longer needs
  to copy the set into the arguments, and the set may be larger than the
  argument budget of one instruction. The nodes read it at execution
  (`INFERRED`), so a set update between queuing and running changes what a
  query sees; both states are valid sets, so this is acceptable.
- (rev. 2026-12-19) **0.16.0 and later, the call that queues:**
  `queue_computation` takes one argument more, a last
  `callback_cu_limit: u32` (`arcium-anchor 0.16.0 src/lib.rs:332-340`, the
  argument at `:339`; `0.20.0-rc.2 src/lib.rs:398-406`, `:405`); in 0.10.4
  the list ends with `cu_price_micro` (`src/lib.rs:248-255`, `:254`). Every
  call changes, and a compute-unit limit for each callback has to be
  chosen. `SOURCE_VERIFIED`.
- (rev. 2026-12-19) **0.16.0 and later, the computation account:** before
  it reads the slot and counter, the library requires the account to be
  owned by the Arcium program (`0.16.0 src/lib.rs:465-468`;
  `0.20.0-rc.2 src/lib.rs:531-534`) and to start with the
  `ComputationAccount` discriminator (`0.16.0 :472-475`;
  `0.20.0-rc.2 :538-541`). 0.10.4 reads the two fields from whatever
  account is passed (`src/lib.rs:372-393`). `SOURCE_VERIFIED`. The owner
  check the design gives the set callback (section 8) is then also the
  library's; the signed message is the same (output, slot, slot counter),
  so the two conditions of section 8 stay.
- **0.20.0-rc.2 only:**
  - `MlKemShared` lets the client's key be agreed by ML-KEM-768 (meant to
    resist a quantum computer). The same "+ 1" rule applies and
    `MlKemShared::new` draws a fresh nonce, so the fix carries over. The
    1088-byte ML-KEM ciphertext must reach the computation
    (`ml_kem_ciphertext`, or `packed_account` from an account,
    `arcium-anchor 0.20.0-rc.2 src/arg_builder.rs:144-159`); next to the
    rest it does not fit in one 1232-byte transaction unless stored in an
    account first (`INFERRED`).
  - The cluster signs outputs with one Falcon-512 signature per node
    instead of one BLS signature (`src/lib.rs:118-126`, `:325-345`): the
    callback's size and its check change and must be measured again.
    (rev. 2026-12-19) One signature is 666 bytes
    (`solana-falcon512 0.2.1 src/lib.rs:91`, the lowest version
    `arcium-anchor 0.20.0-rc.2` accepts), the library requires exactly
    one per node (`arcium-anchor 0.20.0-rc.2 src/lib.rs:361-364`), and they
    travel in the data of the callback instruction, after the output
    (`:228-261`; for a raw output `:181-208`). `SOURCE_VERIFIED`. For a
    cluster of two nodes that is 1332 bytes of signatures, more than the
    1232 bytes of a whole transaction in the format our transactions use
    today (`INFERRED`: arithmetic). How such a callback is delivered —
    several transactions, a larger transaction format — was not read:
    `NOT_VERIFIED`. The set callback's 368-byte output comes on top.
  - `anchor-lang` moves from `=1.0.2` to `=1.2.2` with Solana v4 crates: a
    toolchain change across the workspace and CI
    (`arcium-hq/setup-arcium@v0.10.4`; `CLAUDE.md`, «Версии»).
- 0.20.0-rc.2 is a release candidate published today. Moving to any new
  version is a separate decision (`CLAUDE.md`, «Версии — не менять без
  причины»; a dependency change). **Advice:** fix on 0.10.4; consider 0.16.0
  only if `packed_account` is needed (Р90).

---

## 10. Review and test plan for the code task

- Rung 4: `engineering-code-review`, `arcium-security-review`, a
  fresh-context review agent, Arcium 2, the Owner's word.
- Circuit, through Arcis mock MPC like the five tests today
  (`encrypted-ixs/src/lib.rs:107-271`): the same input computed twice gives
  two different answer nonces, and neither equals the input's nonce + 1; the
  second parameter is an `Enc<Mxe>`; `set_server_set` keeps the count rules.
  The mock draws its randomness from the test machine (`arcis 0.10.4
  src/rng.rs:15-17`), so these tests show that the circuit uses a drawn
  nonce, not that real nodes draw a fresh one.
- Mutations that a new test must catch: answering to `client_data.owner`
  again (the nonce test fails); dropping the one-time record (a second
  submit succeeds); dropping the operator-wallet check, the operator-key
  check or the nonce counter of `set_server_set`; dropping the callback's
  check of the computation in flight. (rev. 2026-12-19) Also: clearing the
  offset in flight on a failure output; accepting a query while `written`
  is false; recording another key than the signer's as the one-time
  record's owner. Dropping `verify_output` from the set callback is caught
  only by a test that delivers a wrongly signed output, or one whose slot
  does not match, right after an Arcium `callback_computation`
  (`arcium-macros 0.10.4 src/arcium_program_macro.rs:105-112`); localnet's
  outputs are signed honestly. If the code task cannot build such a test,
  this mutation is checked by review only, and the PR says so.
- Program, localnet: a second submit with the same key fails; a submit
  under the operator encryption key fails; a `set_server_set` not signed by
  the operator wallet, under another key, or with a nonce not above the last
  one fails; the set callback refuses a computation account other than the
  one in flight, and writes nothing on a failure output; of two updates
  queued in turn, only the newer one is written; a submit before any set
  fails; the answer decrypts with the nonce taken from the output.
- (rev. 2026-12-19) Program, localnet, G4: after a `submit_psi_query` the
  one-time record names the signer as its owner; the record's rent and the
  computation's fee left the signer's balance and no other account's; and
  the Arcium computation account names the signer as its `payer`
  (`arcium-client 0.10.4 idls/arcium.json:11091`; that this field is the
  signer is `INFERRED`).
- (rev. 2026-12-19) Program, localnet, a set update that does not
  complete (the states of section 8): after a failure output the stored
  set, `written` and the offset in flight are unchanged, the same entries
  under the same nonce are refused, and an update under a higher nonce is
  written; a query between the queuing of an update and its callback is
  answered from the last written set, or refused if there is none; a
  query against an account created but never written is refused; a first
  update with nonce 0 is refused; and what becomes of the Arcium
  computation account of a failed or expired update while its offset is
  still recorded (condition 2 of section 8). If a failure output cannot be
  produced on localnet, the PR says so and names what stands in for it.
- (rev. 2026-12-19) Program, localnet, the key's byte string (7 а,
  point 3): the input of an answered query is submitted again with the
  same key written differently — the key's value plus the field's modulus,
  and the key with its top bit set. Each must be refused or must give no
  answer that the first key's secret decrypts; if one does, 7 а point 3
  says what follows.
- TS: `decryptResult` takes the nonce from the result; the "+ 1" tests are
  replaced.
- (rev. 2026-12-19) Existing tests and helpers that the fix breaks and
  that change with it: the test of `submit_psi_query`'s data length, two
  inputs and 816 bytes (`arcium-psi/tests/src/crypto.test.ts:216-226`, the
  length at `:224`); the helper `buildSubmitPsiQueryIx`, which serializes
  the server input (`arcium-psi/tests/src/program.ts:197-246`, at `:224`);
  the mock-MPC helper `Psi::run`, which builds the server list as an
  `Enc<Shared>` and reads the answer back
  (`arcium-psi/encrypted-ixs/src/lib.rs:135-154`, at `:147-153`); the
  helper `submitPsiQuery`, which takes the server arguments
  (`program.ts:248-258`); the test that `buildSubmitPsiQueryIx` accepts
  ten hashes and a count per side
  (`arcium-psi/tests/src/scenarios.test.ts:102-113`);
  the helper `circuitResult` (`crypto.test.ts:37-40`), which builds the
  result of every `decryptResult` test with the "+ 1" nonce, and with it
  those tests, the "+ 1" ones first (`crypto.test.ts:165`, `:175`); the
  circuit hash constant (`scenarios.test.ts:21`) and the localnet test's
  calls.
- Not testable from this sandbox: devnet, and whether real nodes draw a
  fresh nonce (`CLAUDE.md`, «Окружение»).

---

## 11. What remains after the fix

- **Testing chosen numbers through honest queries.** Any wallet can test ten
  numbers per query against the set, wallets are free, and only fees slow
  it. This is in the nature of contact discovery; a limit is a separate
  decision.
- **The cluster.** All nodes together can decrypt every `Enc<Shared>` and
  every `Enc<Mxe>` (`arcis 0.10.4 src/standard_library/crypto.rs:4-8`,
  `:21-27`); the design trusts the cluster as the library does.
- **Answers are not authenticated** beyond the cluster's output signature
  (F-3, limit 1).
- **The operator sees registered numbers**, and a thief of the operator
  encryption key reads every set ever written (5 а).
- **The upgrade authority** of the program can replace the operator keys,
  the circuits and every check; who holds it is recorded nowhere yet, an
  open item for before a deploy (rev. 2026-12-19: this named tracker F-14,
  whose text does not cover it; 5 а).
- **Griefing** (6 а).
- **The Arcium program's own binding of a callback to its computation** is
  `NOT_VERIFIED` (2.3). The set callback's own check is enough under the
  two conditions of section 8; where they fail, the set rests on that
  binding (rev. 2026-12-19: this said the set callback's check did not
  depend on it; Р100); the answer callback only logs.
- F-14, AS-11, C-12, F-15 (a) and M-3 are unchanged.

---

## 12. What this design does not establish

- Nothing was built or run. D1 and D2 are confirmed by reading the code and
  the libraries; they were not demonstrated on localnet.
- The on-chain Arcium program and the node software are known here only from
  the IDL and the client libraries.
- That `Shared::new(client_data.owner.public_key)` compiles in our circuit,
  and that real nodes draw a fresh nonce for every computation:
  `NOT_VERIFIED`.
- Rent, ACU cost and transaction size of the fix: `INFERRED`.
- Whether the Arcium program binds a callback to its computation account,
  and whether a slot and counter are unique per computation:
  `NOT_VERIFIED`. (rev. 2026-12-19: this said the design does not rely on
  it for the set.) For the set the design relies either on the two
  conditions of section 8 (slot and counter unique to what the cluster key
  signs; the computation account keeping them while an update's offset is
  recorded) or on that binding; Р100 asks whether the program gets a
  further check.
- (rev. 2026-12-19) That a client key has one byte string the nodes accept
  (7 а, point 3), on which "one record per key" rests: `NOT_VERIFIED`. The
  library checks the key only as a field element; the nodes' reading of
  the 32 bytes is not in the packages, and a second byte string per key is
  plausible (`INFERRED`).
- (rev. 2026-12-19) That an account struct holding the stored set
  compiles as section 8 lays it out, and that the circuit's parameters are
  the 25 arguments named there: `NOT_VERIFIED` (nothing was built).
- The behaviour of two set updates in flight is designed (the newer wins)
  but not tried.
- 0.20.0-rc.2's new primitives (ML-KEM, Falcon-512) were read only at their
  interfaces.
- A review is analysis, not proof; this design has had one fresh review (PR
  body), not Arcium 2.

---

## 13. Questions for the Owner

**Answered by the Owner on 2026-12-15 in the Builder chat "Arcium 1.15":
Р86 а, Р87 а, Р88 а, Р89 а, Р90 а, Р91 а.** The questions are kept as they
were asked. (rev. 2026-12-19: in Р86 а the "(F-14)" after "the upgrade
authority is the stronger role" is not borne out by F-14's text, see 5 а;
the wording is left as it was asked and the answer is unchanged. Р100, at
the end, is new and not answered.)

**Р86 — Where does the second list come from, and who may write it?**
- **а) A set the program keeps, encrypted to the Arcium cluster, written
  only by one operator wallet, from entries under one operator encryption
  key, both fixed in the program (recommended).** Weak points: the operator
  sees every registered number; the operator wallet decides who is
  "registered"; a thief of the encryption key reads every set ever written;
  replacing either key needs a program upgrade, and the upgrade authority
  is the stronger role (F-14); ten entries, replaced as a whole.
- б) The same set, but each wallet adds its own number. Weak points: anyone
  can register any number; throwaway wallets fill the set; needs a proof of
  number ownership, a design of its own.
- в) The caller still brings the list, signed by the operator. Weak points:
  the operator key decrypts the set from chain forever; a signed list can be
  replayed until it expires; only program checks stand in the way.

**Р87 — How large is the set in the first version?**
- **а) Ten entries, as now (recommended).** Enough for tests on the Owner's
  phones. Weak point: not a service for many users.
- б) Larger, after measuring the cost. Weak point: the cost grows with the
  size (measured today only for 10 × 10).
- в) A separate design for a large set (several accounts, or parts). Weak
  point: a project of its own, and it changes what the set reveals.

**Р88 — How is a query tied to the wallet that signs it?**
- **а) The program records the signer with the one-time key; no stricter
  binding (recommended).** Weak point: someone watching pending
  transactions can use a key first and make the owner's query fail (it is
  retried with a new key); the watcher learns nothing and pays.
- б) The key is registered in an earlier transaction. Weak points: two
  transactions per query, or the same race moved to registration; more
  state.
- в) The signer proves it holds the key. Weak points: new crypto code on the
  phone and in the program; costly on chain; closes only the race above.

**Р89 — How is each query made one-time?**
- **а) Both: the answer under a fresh random nonce drawn inside the
  computation, and a permanent record that accepts each client key once
  (recommended).** Weak points: about 0.0012 SOL of rent per query, never
  returned; the client reads the answer's nonce from the output; how fresh
  the nodes' random nonce is was not checked (the record covers that case).
- б) Only the fresh nonce. Weak points: a copied input can be computed
  again; D2 then rests only on the nodes drawing a fresh nonce, which was
  not checked.
- в) Fresh nonce and a record that expires after a time window, rent
  returned. Weak points: a rule on the nonce's format; more cases.

**Р90 — Which library version does the fix use?**
- **а) Stay on 0.10.4 (recommended).** Weak point: the set is copied into
  the arguments; when the Arcium network retires 0.10.x, a move is due
  anyway.
- б) Move to 0.16.0 first (newest release; same `anchor-lang`). Weak points:
  a dependency change with its own review, before the fix.
- в) Wait for 0.20 to be released. Weak points: a new toolchain
  (`anchor-lang` 1.2.2, Solana v4) and a new output signature; unknown date.

**Р91 — Do D1 and D2 go into the findings tracker?**
- **а) Yes, as two open rows in a separate small tracker PR now, citing
  this document (recommended).** Weak point: `main` then lists the
  weaknesses before the fix, as this document's public branch already
  does (the program is not to be deployed before the fix, D-410, item 7).
- б) Only together with the fix. Weak point: until then they live only in
  this document.
- в) Only in this document. Weak point: the tracker, read as the list of
  known problems, does not show them. (On 2026-12-15 the Owner decided that
  items reported in chat only are not written to the repository, D-410, item
  8; this document was then ordered, so the question is open again.)

**Р100 — Does the program get a further check of its own that a set
callback belongs to the computation it queued?** (rev. 2026-12-19; asked
then, **not answered**.) Background, section 8: the cluster's signature
covers the output, the slot and the slot counter, not the circuit, the
program or the computation account's address. The design's check (the
computation account of the offset in flight, owned by the Arcium program)
is enough under two conditions inside the Arcium program and the node
software, whose source could not be read; where they fail, the set rests on
whether the Arcium program binds a callback to its own computation and
program, which could not be read either. No option below is recommended
here: the Builder was told to leave the choice to the Owner.
- а) No further check. The code task tests the two conditions as far as
  localnet and Arcium's published documentation allow, and what stays
  unchecked is recorded as a residual. Weak point: the set's integrity
  then rests on the behaviour of a program whose source is not available.
- б) The program records more when it queues and compares it in the
  callback: it reads the new computation account's slot and slot counter
  after queuing and stores them with the offset in flight; the callback
  requires the passed account to hold the same values and to name this
  program and the set circuit (`ComputationAccount.mxe_program_id`,
  `.computation_definition_offset`, `arcium-client 0.10.4
  idls/arcium.json:11095`, `:11102`), and requires the preceding
  `callback_computation` instruction to name the same computation account.
  Weak points: it reads another program's account at fixed byte offsets,
  which a library change can move (the library reads the slot the same
  way, `arcium-anchor 0.10.4 src/lib.rs:375-376`); more code in a rung-4
  change; it closes an account reused for, or swapped with, another
  computation (condition 2) and ties the callback to the instruction
  before it, but not two computations with one slot and counter
  (condition 1). Whether the account can be read in the queuing
  instruction is `NOT_VERIFIED`.
- в) The set circuit also returns, in clear, a value the program chose when
  it queued (for example this update's operator nonce), and the callback
  compares it. Weak points: the circuit and the output format change; it
  tells this program's own computations apart, but another program's
  circuit can output chosen bytes, that value included, so neither
  condition is closed for other programs' computations.

Condition 1 — the cluster key never signs two messages of that form under
one slot and counter — is closed by none of the three. Condition 2 is
closed by б as far as an account reused, swapped, or closed and queued
again then holds other values or names another program; в does not close
it for other programs' computations. What stays open can be confirmed with
Arcium or accepted as a residual.
