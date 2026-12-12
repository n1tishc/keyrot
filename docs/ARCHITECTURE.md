# keyrot architecture

## Components

```mermaid
flowchart LR
  subgraph client["EDT platform (keyrot side)"]
    CLI["keyrot CLI<br/>cmd/keyrot"]
    INV["inventory.yaml<br/>endpoints + policy"]
    KEYS["lab/.keys/<br/>private keys + &lt;endpoint&gt;.current"]
    KH["known_hosts<br/>pinned vendor host keys"]
    DB[(".keyrot/keyrot.db<br/>SQLite key inventory")]
    LOG[".keyrot/audit.log.jsonl<br/>append-only audit trail"]
    JOB["transfer jobs<br/>(keyrot transfer)"]
  end
  subgraph vendors["External vendor SFTP endpoints"]
    A["vendor-a :2221<br/>~/.ssh/authorized_keys"]
    B["vendor-b :2222"]
    C["vendor-c :2223"]
  end
  INV --> CLI
  CLI -- "SSH + SFTP<br/>strict host key check" --> A & B & C
  KH --> CLI
  CLI --> DB & LOG
  CLI -- "atomic symlink swap" --> KEYS
  KEYS --> JOB
  JOB -- "SFTP upload" --> A & B & C
```

| Package | Responsibility |
|---|---|
| `internal/inventory` | `inventory.yaml` parsing/validation; SQLite store (first_seen / last_seen / removal per key) |
| `internal/sshx` | strict `known_hosts` dialing, error classification, `authorized_keys` parse/edit, atomic SFTP writes, transfer verification |
| `internal/audit` | pure policy engine: `(policy, clock, observations) → findings` |
| `internal/rotate` | rotation state machine behind three small interfaces (`Server`, `Prober`, `ClientKeys`) |
| `internal/eventlog` | JSONL audit log (fsync per event) |

## How SSH public key authentication works (and where keyrot touches it)

1. **Transport + host authentication.** The client opens TCP, both sides negotiate algorithms and run
   a key exchange. The server signs the exchange hash with its **host key**. The client checks that
   host key against `known_hosts`. *This is the only thing stopping a man-in-the-middle*: without it,
   an attacker could terminate the connection, accept any client key and receive the files.
   keyrot pins `HostKeyAlgorithms` to the key types it holds and fails closed on mismatch.
2. **User authentication.** The client offers its public key. The server (sshd) looks it up in the
   account's `~/.ssh/authorized_keys` and, with `StrictModes yes`, first checks that the home
   directory, `~/.ssh` and `authorized_keys` are not writable by group/other. If the key is listed
   and the modes are sane, the server says "this key is acceptable".
3. **Proof of possession.** The client signs the session identifier with the **private** key; the server
   verifies the signature with the listed public key. The private key never leaves the client.

**Host keys** identify servers (pinned in `known_hosts` on the client). **User keys** identify
clients (listed in `authorized_keys` on the server). keyrot rotates user keys, and *watches* host keys.

A **fingerprint** (`SHA256:…`) is the base64 SHA-256 hash of the public key's wire encoding. It is an
identifier, not a strength measure: an RSA-1024 key has a fingerprint just as long as an ed25519 key,
which is why audit reads the key material to get the bit length.

**Why ed25519 over RSA-2048:** ~128-bit security vs ~112-bit; small fixed-size keys (68-char public
key); deterministic signatures (no RNG failure mode at signing time); fast; no parameter choices to
get wrong. RSA-3072+ is acceptable where a vendor's legacy stack can't do ed25519.

## The rotation state machine

```mermaid
stateDiagram-v2
  [*] --> PREFLIGHT
  PREFLIGHT --> GENERATE: control session (old key) ok,<br/>perms ok, baseline transfer ok
  PREFLIGHT --> FAILED_NO_CHANGE: auth / host key / perms / baseline fails
  GENERATE --> STAGE
  STAGE --> VERIFY_NEW: old + new both authorized
  VERIFY_NEW --> CUTOVER: new key round-trips a file
  CUTOVER --> GRACE: .current → new key (atomic)
  GRACE --> REVOKE
  REVOKE --> VERIFY_REVOKED
  VERIFY_REVOKED --> SUCCESS: old key REJECTED,<br/>new key transfers
  STAGE --> ROLLBACK: any failure
  VERIFY_NEW --> ROLLBACK
  CUTOVER --> ROLLBACK
  REVOKE --> ROLLBACK
  VERIFY_REVOKED --> ROLLBACK
  ROLLBACK --> FAILED_ROLLED_BACK: snapshot restored,<br/>pointer restored, old key authenticates
  ROLLBACK --> FAILED_MANUAL: restore impossible → backup paths reported
```

### Why the overlap period makes rotation zero-downtime

The naive approach ("replace the key in `authorized_keys`, then switch the client") has a window where
the server only knows the new key but jobs still present the old one, or vice versa. keyrot never
creates that window:

| Moment | Server accepts | Client uses | Transfers |
|---|---|---|---|
| before | old | old | ✅ |
| after STAGE | **old + new** | old | ✅ |
| after CUTOVER | old + new | **new** | ✅ |
| during GRACE | old + new | new (stragglers: old) | ✅ |
| after REVOKE | new | new | ✅ |

Supporting details that each remove a smaller window:

* **Atomic server-side writes.** `authorized_keys` is written to a temp file in the same directory,
  `chmod`ed to the original mode, then `posix-rename`d over the original. sshd sees the old file or
  the new file, never an empty or half-written one.
* **Atomic client-side cutover.** `<endpoint>.current` is a symlink. keyrot creates a new symlink and
  `rename(2)`s it over the old one, so a job reading the pointer never finds it missing.
* **Grace period** (`--grace`, default 2s) between CUTOVER and REVOKE, for jobs that loaded the old key
  just before cutover and have not yet authenticated. Sessions that are *already* authenticated are
  unaffected by revocation: sshd only consults `authorized_keys` at authentication time.

`make demo` and the CI integration test run `keyrot transfer` in a 50 ms loop during the rotation and
assert **0 failed transfers** with a visible switch from the old fingerprint to the new one.

### Verification is a transfer, not a login

VERIFY_NEW doesn't stop at "the new key authenticated". It uploads 64 KiB of random data, downloads it,
compares SHA-256 and deletes it, which is exactly what a production job needs to work. PREFLIGHT runs
the same check with the *current* key first (the **baseline**). If the endpoint already can't transfer
(full disk, unwritable upload directory), rotation stops before touching anything. Otherwise a
pre-existing fault would be misdiagnosed as a rotation failure. This was found by testing with a
read-only upload directory.

### Rollback: what it restores, and how it can still reach the server

On any failure from STAGE on, rollback:

1. **If clients had already cut over, it bridges first**: the snapshot *plus* the new key is
   written, so both keys work again. This is the overlap period in reverse.
2. **Repoints `<endpoint>.current`** at the old key (if cutover happened).
3. **Restores `authorized_keys` byte-for-byte** from the snapshot taken in PREFLIGHT (also saved as
   `~/.ssh/authorized_keys.keyrot-bak-<run>` on the server and in `.keyrot/backups/` locally). It
   restores the snapshot rather than "removing the new key", so anything else on the server
   (vendor monitoring keys, options, comments) is untouched.
4. **Discards the new private key** (it never went into service).
5. **Verifies the old key authenticates** (and reports whether a transfer works too).

Order matters. Restoring the exact snapshot *before* moving clients back removes the key every job
is using, and they fail until the repoint. Over SFTP that window was milliseconds and never showed
up. Through SSM it was two seconds and 14 failed transfers
([RCA](RUNBOOK.md#rca-rollback-opened-an-authentication-gap)). The invariant is now a unit test for
both engines: after every server change and every client repoint, the credential that
`<endpoint>.current` points at is accepted by the server. If the bridge step itself fails, clients
are deliberately left on the new key, which is the one the server is known to accept.

The subtle part is *how* keyrot can still write to the server after REVOKE has already removed the
old key. The **control session** is opened with the old key in PREFLIGHT and held open for the whole
rotation. Revoking a key doesn't kill sessions that are already authenticated, so that session can
always restore the file. If it has died anyway (network blip), rollback reconnects with the old key,
then with the new key, whichever the server currently accepts.

`--drill-fail-at <STEP>` injects a failure immediately *after* a step has really executed, so rollback
can be rehearsed against a live server (the integration suite drills `VERIFY_REVOKED`, i.e. after
the old key has really been revoked and verified rejected).

### Audit trail

Every step appends a line to `.keyrot/audit.log.jsonl` (fsynced, so it survives a crash
mid-rotation):

```json
{"ts":"2026-12-01T20:40:06.71Z","run_id":"20261201T204006Z-59cf07","host":"vendor-a","account":"svc_edt",
 "action":"ROTATE_REVOKE","old_fingerprint":"SHA256:JMqU…","new_fingerprint":"SHA256:5yi+…","result":"ok"}
```

## Backends

| | `authorized_keys` (lab vendors) | `aws-transfer` (AWS Transfer Family) | `ssm` (servers we operate) |
|---|---|---|---|
| Key store | `~/.ssh/authorized_keys` on the server | service-managed user's key list (API) | `~/.ssh/authorized_keys` on our server |
| Control channel | SFTP session opened with the **old** key, held open | IAM credentials (independent of the SSH key) | IAM → SSM Run Command (`AWS-RunShellScript`), agent on the node; no inbound SSH needed |
| STAGE / REVOKE | atomic file rewrite (temp + `posix-rename`) | `ImportSshPublicKey` / `DeleteSshPublicKey` | atomic rewrite on the node (temp in the same dir, `chown`, `chmod`, `mv`); content travels base64, never as shell text |
| Snapshot / Restore | file bytes + mode; restore byte-for-byte | key list; restore = reconcile (import missing, delete extra) | file bytes + mode; restore byte-for-byte; backup copy on the node |
| Preflight | StrictModes permission check + baseline transfer | API access to the user + baseline transfer | node answers Run Command + StrictModes check (`stat`) + baseline transfer |
| VERIFY_* | SFTP round trip, strict `known_hosts` | same; "old key rejected" retried for up to 30 s (revocation is eventually consistent) | SFTP round trip, strict `known_hosts` |
| Host key trust | collected out of band via `docker exec` | `host_key_fingerprint` from the AWS API → `keyrot hostkey accept` | collected out of band (lab: `docker exec`; production: Run Command `cat /etc/ssh/*.pub`) |
| Audit trail | keyrot JSONL | keyrot JSONL + CloudTrail | keyrot JSONL + SSM command history (comment `keyrot <run id>`) + CloudTrail |

The `ssm` backend is for SFTP servers we run ourselves (gateways, on-prem MFT nodes, EC2), not
for vendors. It works for EC2 and for **hybrid** nodes (`mi-…`) registered with an activation.
Least privilege for the operator is `ssm:SendCommand` on the `AWS-RunShellScript` document and on
managed nodes tagged `Project=keyrot`, plus `ssm:GetCommandInvocation` (`terraform/ssm`,
`operator_policy_json` output). The activation's tags propagate to the node, which is what makes
the tag condition work. That propagation was verified live, but the live test itself ran with
administrator credentials, so the policy as a whole has not been exercised yet.

The scheduled AWS audit (EventBridge Scheduler → Lambda → CloudWatch → alarm) reuses
`internal/audit` unchanged. The Lambda feeds it Transfer Family keys, with age taken from the `created=`
tag, else `DateImported`.

## Certificate endpoints (FTPS mutual TLS)

FTPS with client certificates has the same lifecycle as SFTP keys, with three structural
differences, each handled explicitly:

| | SFTP endpoint | FTPS endpoint (`protocol: ftps`) |
|---|---|---|
| Client credential | SSH key pair (ed25519) | X.509 certificate + key (ECDSA P-256, self-signed, `cert_validity_days`) |
| Where the vendor trusts it | `~/.ssh/authorized_keys`, editable by our own account | vendor's server config (vsftpd `ca_certs_file`, an MFT product's user record), **not** ours to edit |
| How keyrot changes that | SFTP control session, atomic rewrite | `trust_exchange` hook: `get` → PEM bundle, `put FILE` → replace; keyrot verifies by reading back |
| Server identity | SSH host key in `known_hosts` | server certificate's SPKI SHA-256 in `tls_pins` (no CA trust) |
| "Due" | `max_key_age_days` after `created=` | `NotAfter` (certificates expire; age policy would be redundant) |
| Revocation evidence | sshd rejects the key at userauth | the server refuses the certificate in the TLS handshake (fresh connection) |

The state machine (`internal/certrot`) uses the same steps, result type and audit events as SSH
rotation, so `rotate --all`, the summary table, the report and the runbook cover both. The
trust-list order is meaningful for some partners (the planned AS2 support maps the first certificate to the primary alias and
the next as fallback), so STAGE appends the new certificate and REVOKE moves it to the front.

```mermaid
sequenceDiagram
  participant K as keyrot
  participant H as trust_exchange hook
  participant V as vendor FTPS server
  K->>V: PREFLIGHT: login with OLD cert, baseline round trip
  K->>H: get  (snapshot -> .keyrot/backups/…-trust-<run>.pem)
  K->>K: GENERATE new cert (unique subject, SKI = AKI)
  K->>H: put [old, …others, new]
  K->>H: get  (must contain old AND new)
  K->>V: VERIFY_NEW: login with NEW cert, PROT P round trip, SHA-256
  K->>K: CUTOVER: <endpoint>.current -> new cert dir
  K->>H: put [new, …others]   (REVOKE)
  K->>H: get  (must contain new, must NOT contain old)
  K->>V: VERIFY_REVOKED: OLD cert must get a TLS alert; NEW must transfer
```

Design notes, all learned against the real server:

* **vsftpd must run per connection** (`listen=NO` under `tcpsvd`). Standalone vsftpd loads
  `ca_certs_file` once at start-up, and SIGHUP doesn't reload it, so a trust change would need a
  restart that drops in-flight transfers. Per connection, every login sees the current file.
* **Never write an empty trust list.** vsftpd treats an empty `ca_certs_file` as a fatal TLS error
  for *every* account (`500 OOPS: SSL: could not load verify file`). The engine and the lab hook
  both refuse, and the engine never computes one (REVOKE always contains the new certificate).
* **Certificates need key identifiers or distinct subjects.** OpenSSL finds a self-signed trust
  anchor by subject name. Two of our certificates with the same subject and no
  Authority Key Identifier made the server reject the new one. See the
  [RCA](RUNBOOK.md#rca-ftps-new-certificate-rejected-during-overlap).
* **TLS session reuse.** vsftpd's `require_ssl_reuse=YES` (data connection must resume the
  control connection's TLS session) is kept on. Go's session cache is keyed by `ServerName`, so
  the client sets it explicitly for both connections.

## Inbound: partner accounts on our MFT gateway

Everything above is **outbound**: keyrot holds the private key and logs in to a vendor. The
**inbound** direction (partners log in to our gateway, the usual Axway SecureTransport case)
reverses who holds what:

| | Outbound (vendor endpoints) | Inbound (`gateways:` in the inventory) |
|---|---|---|
| Private key | ours (`<endpoint>.current`) | **the partner's**, never seen by keyrot |
| Public key lives in | the vendor's `authorized_keys` / API | our gateway's user record (`public_keys[]`), behind its admin API |
| Who can make the new key | keyrot (GENERATE) | only the partner: keyrot can ask and wait |
| Proof the new key works | keyrot logs in with it (`Prober`) | the gateway's login log shows the partner using it |
| Proof the old key is retired | keyrot's login with it is *rejected* | no login with it for N days, then removal |
| keyrot's access | SFTP as the service account | admin API key + the gateway's log file; no shell, no `docker exec` |

The world (`world/`) uses **SFTPGo 2.8.0**, a real MFT product, because SecureTransport has no
public image or trial. A spike against the real server established the facts the design rests on:

* **Telemetry per key exists.** A successful key login is logged as
  `{"sender":"login","username":…,"ip":…,"method":"publickey: SHA256:<fp>:<comment> (<type>)"}`.
  Failed logins (`connection_failed`, debug level) carry no fingerprint. The Defender API
  (`/api/v2/defender/hosts`) gives the score and ban for each IP instead.
* **`PUT /api/v2/users/{name}` is a full replace.** Omitting `public_keys` deletes every key, and
  omitting `status` disables the account (reproduced on the real server by
  `TestNaivePutWipesAccount`). `internal/sftpgo` edits the raw JSON read-modify-write, then re-reads
  and checks the result. A key that vanished means a concurrent edit, and the operation fails.
* **The Defender bans per IP and counts a failed key login once per session.** Every partner the
  host connects as shares one IP (the Docker bridge gateway), so one partner's failures would ban
  all of them. So each partner bot runs in its own container at a fixed IP (`172.30.0.21-25`),
  and its account's `allowed_ip` is that address, as on a real gateway. keyrot joins
  `/api/v2/defender/hosts` to accounts through `allowed_ip`, which is how it sees failed logins
  (`LOGIN_FAILURES`, `PARTNER_BANNED`). **Retrying while banned extends the ban**
  (`ban_time_increment`, +50% per attempt), so a partner whose server hammers a removed key stays
  locked out far longer than `ban_time`.
* **Time.** The world runs on a scaled clock (`internal/simclock`, x1440). Partner schedules,
  office hours, response times and key ages are sim time. The gateway's log, `last_login` and
  Defender ban expiry are real time. They are converted with `simclock.ToSim` at the two points
  where they enter keyrot (`scanGateways` for scans and audits, `telemetry.Ingest` for the
  stored login history), and nowhere else. The Defender's own windows (`ban_time`,
  `observation_time`) stay real minutes, so a "5 minute" ban lasts 5 sim days. This is the one place
  where the scaling leaks.
* **Key age has no field on the gateway.** keyrot records when it added a key, and under which
  change, in the user's admin-only `additional_info` as `{"keyrot":{"keys":{"<fp>":{"added":…,"ref":…}}}}`,
  so the gateway stays the system of record. Free text an admin left there is never overwritten.
  In that case age falls back to a `created=` tag, then to keyrot's first sighting.

## Inbound key-change campaigns (`internal/campaign`, `internal/telemetry`)

The partner owns its key pair, so an inbound "rotation" is a conversation, and keyrot runs it:

```
AWAITING_KEY ──valid key──▶ AWAITING_SWITCH ──new key in the log──▶ REMOVAL_SCHEDULED
  ▲   │ bad key: key_rejected (why + what we accept)                 │ notice over; each old key
  └───┘ silent: reminder → escalation → STUCK                        ▼ provably unused; no failures
                    ROLLED_BACK ◀──login failures── VERIFYING ──quiet──▶ DONE
```

* **`Step` is pure.** It takes the rotation and a `View` (the ticket, the account's keys and key
  registry, login telemetry, the Defender score on the partner's IPs, the sim time) and returns
  the next rotation plus actions (`comment`, `add_key`, `remove_key`). Every persona is a unit
  test with no world running (`campaign_test.go`). `Engine` gathers the view and carries out the
  actions.
* **Every action is safe to repeat.** If keyrot crashes after acting but before saving, the step
  runs again:
  - Comments are skipped when the same action is already EDT's latest word since the partner last
    spoke (`AlreadySaid`).
  - `AddKey` is idempotent, and a key that is already gone is not removed again.
  - A key keyrot installed itself (its registry `ref` is the rotation ID) is recognised as its own.
* **"Unused" must be proven** (`internal/telemetry`). The login log is read incrementally into
  SQLite, per gateway, account and key: first and last use, count, and the longest gap between
  uses (the key's rhythm). The verdict is `UNUSED` only if:
  - the key is unseen for max(`quiet_days`, 3 × its longest gap);
  - the log is known to cover that whole stretch;
  - the log was read within the last sim hour.

  Otherwise it is `IN_USE` or `UNKNOWN`, and neither ever removes a key. Coverage restarts when the
  log is truncated or replaced (detected by size, plus a hash of the first line, so a replaced
  file that has already grown past the old offset is still caught). A log emptied under a writer
  that doesn't use O_APPEND (`logrotate copytruncate`) restarts with a hole of NUL bytes as long as
  the old content. The reader skips NUL runs, and the first-line hash is taken after the hole, so
  this is caught as a reset too. A line longer than 1 MiB is dropped instead of failing the whole
  read. Lines from before the world's
  clock started are ignored. Usage is per account: `fjord` and `fjord_test` share a key, so a login
  to one says nothing about the other.
* **The weekly batch server** (Delta's forgotten box) is the case this was built around. Seen once,
  the key has no rhythm yet, so the floor alone protects it. `quiet_days` must exceed the longest
  partner schedule: 8 in the world, 35 by default, which allows for monthly jobs. Once seen twice
  a week apart, the key needs 21 days of silence. A key the logs show in use after the notice
  period produces `old_key_still_in_use` with the IP and time. keyrot re-tells the partner only if
  it claims a fix and the key shows up again.
* **No removal while the partner is dark.** Silence is evidence only while the partner is
  otherwise logging in. If its *new* key has been silent for more than three of its own longest
  gaps (at least a day), something is stopping everything it sends (a network outage, our gateway's
  changed host key, its servers down), and every key is silent for that reason. A server still on
  the old key would fail the day the partner came back, so keyrot holds the removal until the
  partner logs in again. (Found by thinking through Slice 15's gateway host-key chaos; the case is
  `TestNoRemovalWhilePartnerIsDark`.) An outage that has *ended* is covered by the 3× rhythm rule,
  not by this one: one missed run of the forgotten server still leaves two inside the window.
* **No removal while the partner is failing.** A Defender score on the partner's allow-listed
  IPs blocks removal. After removal, any score means rollback: the old keys are re-added from the
  snapshot, with their original registry records, and a person takes over. keyrot never lifts a
  ban itself.
* **No auto-answers, no deadline revokes.** A partner's question ("is this request genuine?")
  waits for a person (`keyrot campaign reply`); a bot vouching for itself proves nothing. A partner
  that stays silent ends up `STUCK`; it never has a key it still uses removed on a deadline.
  "Silent" means no comment from the partner: any comment restarts the clock, even one keyrot
  can't act on yet (a "switched" before the new key shows up in the log).
* **One world, one runner.** Rotations are stamped with the sim clock's epochs, and keyrot refuses
  to resume them in a reset world. A ticket is acted on only if its account and `ref` match the
  rotation, because desk ticket numbers restart after a reset. A lease row allows one reconciler at
  a time.

## The referee (`keyrot-world score`)

The scorecard lives in `cmd/keyrot-world`, on the world's side of the trust boundary, because it
reads what keyrot must not: the partners' own transfer logs and key files. Its sources are those,
the ticket desk's store, and the gateway's admin API through the admins' own login (not the EDT API
key). It does not import `internal/campaign` or open keyrot's database. A referee that graded
keyrot from keyrot's records would only repeat keyrot's opinion of itself.

What only the referee can check:
* **Did a transfer fail?** The gateway logs only successful logins. keyrot sees failures only
  indirectly, through the Defender score.
* **Did a bad key get in?** The referee judges each key the partner sent by itself, then looks for
  its fingerprint on the gateway.
* **Was the old key really unused?** The partner's log shows the old key's last real use, so the
  margin between that and its removal is measured, not inferred from the gateway's log.

It also checks how EDT behaved on the ticket: a reminder or escalation within a day of the
partner's own comment is a problem, because it tells the partner, or its manager, something false.

Waiting time is split three ways by the last comment that asks something of a side: partner, us,
or planned (notice, quiet window, watch). That way the quiet window isn't charged to either side.
keyrot's `campaign status` derives the same split from its own state (`Rotation.WaitingOn`), for
use during a run. The two are computed independently on purpose.

The Defender column is a snapshot: the API shows current entries only, and an expired ban leaves
nothing. Failed transfers are the lasting record. The command exits 2 on FAIL, which is what
`TestCampaignCobalt` and `make world SCENARIO=...` assert on.

**Chaos is excused narrowly** (`cmd/keyrot-world/chaosscore.go`). The chaos runner writes every
event it plays to `.sim/chaos.jsonl` (kind, target, from, to); keyrot never reads it. A failure is
the event's, reported but not counted, only if both hold:
* its time is in the event's reach: inside the recorded span, give or take 15 real seconds of sim
  time (the runner's tick, and a transfer that started just before and timed out after). For a
  gateway host-key change, also any later failure whose error is `knownhosts: key mismatch`,
  however long the partner takes to accept the new key;
* its error is the kind the event produces: never a failed login (`unable to authenticate`,
  `AUTH_FAILED`), which is what a bad key change produces. A key removed too early still fails at
  authentication during a maintenance window, and still counts.

Outage minutes are computed from the failures that count; the excused ones get their own column.

## Scenario packs and chaos (`world/scenarios/`, `cmd/keyrot-world/chaos.go`)

A pack `extends` the base `world/scenario.yaml` and changes only what it names: top-level fields
replace, a partner or vendor entry is merged field by field onto the base's entry with the same
account or name, and a pack can't add to the cast (the containers are fixed in
`docker-compose.yml`). `world.sh seed` resolves the pack into `.sim/scenario.yaml`, which every
container and the referee read, so they can't disagree about the world. A pack also says what a
run does: `sim_start`, `run_days`, which key changes the operator starts, and its `chaos` list.

Chaos is done to the world for real, on the sim clock, by a host-side runner (world tooling, like
`world.sh`; never keyrot):
* `vendor_maintenance`: `docker compose pause vendor-<v>`, then `unpause`. Connections open and
  then nothing answers, so our jobs time out and keyrot's logins are inconclusive. Pausing keeps
  the vendor's in-memory Defender state; stopping would wipe the evidence of a ban.
* `gateway_host_key`: our gateway is "rebuilt" with new host keys (delete them, restart; SFTPGo
  makes new ones). Every partner's pinned key now mismatches, so they fail before they log in,
  and nothing reaches the Defender. The gateway team's notice (the new host keys) lands in each
  partner's directory; each partner's people accept it after their usual response time, in
  office hours. The restart also loses the gateway's in-memory Defender state, which the chaos log
  says.

Latency and connection resets were in the plan and are not built: the two events above already
produce every signal keyrot must cope with (timeouts, cut handshakes, partners going dark).

## Outbound: our key on vendors' own servers (`backend: vendor`, `internal/campaign/outbound.go`)

The mirror image of inbound. We own the private key; the vendor's admins own the key store on
their server, and keyrot can only ask them by ticket. keyrot can't see the vendor's key list, its
logs or its brute-force counter. What it has: its own key store (`keys_dir`, `<vendor>.current`
is what our scheduled jobs use), our MFT's outbound transfer log, the desk, and logins of its own.

```
AWAITING_ADD ──key_added──▶ VERIFYING_NEW ──new key moves a file, old still logs in──▶ PROVING
  │ key_rejected "RSA-4096 only": new RSA key (never below policy)     cutover: pointer moved │
  │ silent: reminder → escalation → STUCK          a production transfer used the new key, │
  │ our jobs fail on the old key: cut over at once        then the fallback period is over ▼
  └─ vendor REPLACED our key (old refused): cut over, tell them ──▶ DONE ◀── AWAITING_REMOVAL
                                                           old key refused at login  (remove_key, nudges)
```

* **Prove, don't trust.** "Installed" on the ticket starts a proof: a login with the new key that
  moves a file, and a login with the old key to learn whether the vendor added (both work) or
  replaced (old refused). "Removed" is proven by one login the vendor refuses. While waiting for
  removal, keyrot checks once a sim day whether the old key still logs in: free while it does, and
  the one refusal that ends it is the proof.
* **Same IP as production.** The vendor allow-lists one IP, our egress. keyrot's logins go through
  it (forwarders on 127.0.0.1:2501-2503), so the vendor sees one customer, and keyrot's failures
  and our jobs' failures add up on the same Defender counter, which is why both count against one
  budget.
* **A probe budget, because the counter is invisible.** Each failed login (ours, or our jobs')
  scores against our IP; five points is a ban for all our transfers. keyrot keeps every login it
  made in SQLite (`outbound_probes`, per vendor, across key changes), adds our jobs' failures from
  the transfer log, and won't probe when the window (`failure_window_days`) already holds
  `failure_budget` failures. It waits for them to age out instead.
* **An inconclusive login: wait for our own jobs.** A login that ends other than by an answer (a
  cut handshake, a timeout) is what a banned IP looks like, and also what a vendor's maintenance
  window looks like. keyrot's own login can't tell them apart (it reaches the vendor through the
  egress forwarder, which accepts the connection whatever is behind it). So keyrot makes no more
  logins until one of our scheduled jobs gets through after it, which proves the path is open and
  the IP not blocked. Then it tries once more. A second inconclusive login in a row, or nothing
  getting through for `UnsureMax` (two sim days), halts the change, and a person deals with the
  vendor and runs `keyrot campaign resume`. Before Slice 15 the first inconclusive login halted;
  the `vendor_maintenance` chaos would have halted every change it touched.
* **Only failed logins spend the budget.** Our jobs' failures count only if they failed *at
  authentication*: that is what the vendor's Defender scores. A job that timed out during
  maintenance never reached it.
* **Cutover is a pointer move**, the same atomic symlink swap as `keyrot rotate`, and the fallback
  stays: the old key is asked to be removed only after a production transfer used the new one and
  `verify_hours` have passed. If a job fails *at authentication* with the new key and the old one
  still works, the pointer goes back. A job that timed out or found the server down is waited out:
  moving back to the old key would not help it, and before Slice 15 a maintenance window right
  after the cutover rolled the key back and halted (or, with the old key already gone, halted with
  a false "DOWN").
* **Emergency path without a probe.** If our jobs fail authentication with the old key after we
  sent the new one, the vendor has replaced it. Moving the pointer can't make that worse, so keyrot
  does it without spending a login, and the next job proves the new key.
* **Our MFT must pick up the change.** A job that starts after the cutover but still uses the
  old key halts the change. Many MFTs load keys into their own store and need a reload. The world
  hit a version of this: Docker Desktop's file sharing kept serving the old target of the
  replaced symlink until the directory was listed again.
* **Key types are negotiated within policy.** A refusal is prose. keyrot reads an RSA size from
  it conservatively. If the size is allowed (at least `min_rsa_bits`) it deletes the refused key
  and makes an RSA key; anything else (unreadable, weaker than policy) goes to a person.
* **Crash safety.** The new key is generated and saved before the ticket that carries its public
  half is opened. A probe's result is recorded before the next step reads it, so a replay never
  probes twice. The `remove_key` comment names only the old fingerprint, because a vendor's admin
  (or script) that acts on the first fingerprint it sees must not be able to pick the key we now
  depend on.
* **Keyed by endpoint.** Two vendors may know us by the same account name (`acme`); rotation IDs,
  tickets (`kind: our_key`, account = the vendor's name on the desk) and the one-open-change index
  are per endpoint.

The referee scores the outbound side from our MFT's log (failed transfers and outages), each
vendor's server through that vendor's own admin login (the keys on our account, its Defender entry
for our egress IP), and the `our_key` tickets (waiting on vendor, on us, planned).

## Threat model (brief)

| Threat | Mitigation in keyrot |
|---|---|
| **Stale keys** (long-lived, possibly copied) | `max_key_age_days` policy, `created=` tag stamped into every generated key's comment, first_seen tracking for legacy keys, `ROTATION_DUE` early warning |
| **Weak algorithms / sizes** | allowed-types list and `min_rsa_bits`; rotation always produces ed25519 |
| **Unknown keys** (departed contractor, vendor-side "temporary" access) | every authorized key must be keyrot's current key or documented in `extra_authorized_keys`; otherwise `UNKNOWN_KEY` |
| **Key reuse across vendors** (one theft = every vendor) | `DUPLICATE_KEY`; rotation generates a distinct key per endpoint |
| **Host key spoofing / MITM** | strict `known_hosts`, pinned algorithms, fail closed with `HOST_KEY_MISMATCH`, explicit audited acceptance only after out-of-band confirmation. FTPS: SPKI pins, `SERVER_CERT_MISMATCH`, same acceptance flow |
| **Certificate expiry outage** (the classic FTPS/AS2 incident) | `CERT_EXPIRING` for our certificates and `SERVER_CERT_EXPIRING` for the vendor's, `cert_expiry_warning_days` ahead; expired certificates are errors |
| **Partner trust list drifts** (old certs never removed) | scan reads the vendor's trust list through the hook: `UNKNOWN_KEY`, `CERT_EXPIRED` for leftovers |
| **Botched rotation causing an outage** | overlap period, verify-by-transfer, baseline check, automatic rollback, drills |
| **Private key exposure** | keys never leave the client; `0600` enforced on load; `lab/.keys/` gitignored; CI fails if key material appears in git history |

### Known limitations

* `authorized_keys` edits are read-modify-write. A vendor editing the file at the same instant could
  lose an edit (keyrot re-reads and verifies after each write, which detects but doesn't prevent it).
* Hashed `known_hosts` entries are not parsed for algorithm pinning (lab uses plain entries).
* The FTPS `trust_exchange` hook in the lab edits the vendor container directly (`docker exec`),
  standing in for a vendor API or change ticket. keyrot never trusts the hook's exit code alone and
  always reads the list back. A hook backed by a human-completed ticket would need a polling `get`
  with a timeout, which isn't implemented.
* The `ssm` backend has no CI coverage (CI has no AWS credentials). It was exercised live against
  a hybrid node, and its unit tests use a fake SSM API that simulates the node's file.
* Private keys are stored unencrypted on disk (as most unattended SFTP clients do). Production
  would use an HSM/KMS-backed agent or a secrets manager.

## Context: SFTP vs FTPS vs AS2 vs Connect:Direct

keyrot manages SFTP keys and FTPS client certificates. EDT platforms usually speak all four.

| | SFTP | FTPS | AS2 | Connect:Direct |
|---|---|---|---|---|
| What it is | file-transfer subsystem of **SSH** (not FTP) | classic **FTP over TLS** | EDI messaging over **HTTP(S)** (RFC 4130) | IBM Sterling's proprietary point-to-point transfer (ex-NDM) |
| Port / connections | 22, one connection | 21 (explicit `AUTH TLS`) or 990 (implicit) + a separate data channel, so firewalls need passive port ranges | 80/443, one HTTP POST per message | 1364 by default |
| Authenticates client with | **SSH keys** (or password) | password and/or X.509 client cert | X.509 certs (S/MIME sign + encrypt) | node/user credentials; Secure+ adds TLS certs |
| Credential to rotate | client key pair, trusted via `authorized_keys` / vendor portal | TLS certificates (expiry-driven) | signing/encryption certs, exchanged with each partner | Secure+ certs / node keys |
| Stands out for | simple, firewall-friendly, ubiquitous | legacy FTP compatibility | **signed receipts (MDNs)** give non-repudiation; standard in retail/supply-chain EDI | checkpoint/restart, mainframe and banking batch |
| Server identity | SSH host key (`known_hosts`) | server TLS certificate (CA chain) | partner certificate | partner node config / certificate |

### Connect:Direct and the mainframe (documented, not built)

Both need licensed software: IBM Sterling Connect:Direct and z/OS have no free edition that can
run in a lab. What carries over from keyrot, and what is different:

| | Connect:Direct (Secure+) | Mainframe (z/OS) SFTP / FTPS |
|---|---|---|
| Credential | Secure+ TLS key certificate per node, plus trusted root/partner certificates, set **per remote node** in the Secure+ parameters file | SSH: `authorized_keys` in the user's z/OS UNIX (USS) home. FTPS: certificates and private keys in a **RACF key ring** (`RACDCERT`) |
| Who changes trust | each side's C:D administrator, via the Secure+ CLI/admin tool (`spcli.sh`) for that node record | the z/OS security administrator (RACF); application teams usually can't |
| Overlap | add the partner's new certificate to the trusted store before they switch keys; the node record names **one** key certificate at a time, so the switch is a scheduled cutover (often at a quiet batch time) | SSH: same as keyrot's SFTP overlap. RACF: connect the new certificate to the key ring as a non-default label, switch `DEFAULT`, then remove the old one |
| Verify | `submit` a test process (`COPY`) and check the statistics record (`select statistics`) for completion code 0 | a real test transfer; for RACF, `RACDCERT LISTRING` shows the ring contents |
| Typical outage cause | expired Secure+ certificate, or a partner's root not trusted after they renew | expired certificate in a key ring; `authorized_keys` encoded in EBCDIC instead of ASCII in USS |
| How keyrot would plug in | a `trust_exchange` hook wrapping `spcli.sh` for the partner's node record, and a prober that submits a test process | the SFTP path works as-is for USS `authorized_keys`; RACF changes would be a hook that raises a change for the security team |

`keyrot program` already covers the coordination side for these: due dates, change windows,
notice periods and drafted notices don't depend on the protocol.

The lifecycle problems keyrot solves (inventory, expiry/age policy, overlap-then-revoke rotation,
verification by real transfer) carry over directly to certificate-based protocols. There the
"overlap" is a partner trusting both the old and new certificate during a cutover window.
