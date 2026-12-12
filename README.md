# keyrot

[![ci](https://github.com/n1tishc/keyrot/actions/workflows/ci.yml/badge.svg)](https://github.com/n1tishc/keyrot/actions/workflows/ci.yml)

**Credential lifecycle automation for enterprise secure file transfer: SSH keys and X.509 certificates.**

Enterprise file-transfer (EDT) platforms authenticate to dozens of external vendor SFTP endpoints
with SSH keys. Those keys sprawl. Nobody knows which keys are on which vendor, weak RSA-2048 keys
live for years, and departed contractors' keys stay authorized. The same key gets reused across vendors.
Rotation gets postponed because a botched swap breaks a nightly payment or claims feed.

`keyrot` is a Go CLI that automates the whole lifecycle against a local lab of vendor servers
(three SFTP, one FTPS with mutual TLS): **inventory → audit → zero-downtime rotation →
verification → reporting**. The same state machine rotates SSH client keys and FTPS client
certificates.

![demo](docs/demo.gif)

## 60-second demo

Requirements: Go 1.27+, Docker with Compose v2, `ssh-keygen`, `make`. For the Ansible path you also
need `ansible-core` and `ansible-galaxy collection install ansible.posix`.

```bash
make lab-up    # 3 SFTP + 1 FTPS vendor containers, deliberately messy key/cert estate, pinned server keys
make demo      # scan -> audit -> rotate-all (while a transfer job runs) -> audit -> report.html
```

## Features

* **Inventory**: `scan` reads every vendor's `authorized_keys` over SFTP and records each key
  (SHA256 fingerprint, type, bits, comment, first/last seen) in SQLite.
* **Policy audit**: weak algorithms and sizes, stale keys, keys due soon, unknown keys, keys reused
  across vendors, unsafe `~/.ssh` permissions, unreachable endpoints. Exits 2 on violations, so it
  works as a CI/cron gate.
* **Zero-downtime rotation**: stage (overlap) → verify by real SFTP round trip → atomic cutover →
  grace → revoke → prove the old key is *rejected*. Automatic, verified rollback on any failure, and
  `--drill-fail-at` rehearses rollback against a live server.
* **Fleet rotation**: `--all --concurrency N`, per-vendor rotation windows, per-endpoint failure
  isolation, summary table. Includes an **Ansible** playbook doing the same, with `--check` support
  and a rollback drill (`make ansible-drill`).
* **Host key change detection**: fails closed on `HOST_KEY_MISMATCH`. Explicit, audited
  `hostkey accept` only after out-of-band confirmation.
* **FTPS client certificates (mutual TLS)**: the same inventory, audit (`CERT_EXPIRING`,
  `CERT_EXPIRED`, unknown/duplicate certificates, vendor server certificate expiry) and
  zero-downtime rotation, against a real vsftpd. The vendor's trust list is changed through a
  pluggable `trust_exchange` hook and verified by reading it back. Server certificates are pinned
  (SPKI) and fail closed on change.
* **AWS Systems Manager backend**: for SFTP servers *we* operate, keyrot edits `authorized_keys`
  through SSM Run Command, so the control channel is IAM rather than the key being rotated.
  Exercised live against a hybrid-registered lab node.
* **Rollback keeps the overlap too**: if clients already cut over, rollback re-authorizes the old
  credential alongside the new one *before* moving clients back. A live SSM drill showed why
  ([RCA](docs/RUNBOOK.md#rca-rollback-opened-an-authentication-gap)).
* **Vendor rotation programme**: `keyrot program` plans every rotation around each vendor's change
  window and notice period (OVERDUE / AT_RISK / NOTIFY_NOW / SCHEDULED). It drafts the vendor
  notice emails and exports an iCalendar file with notify-by reminders.
* **Programme sizing**: `keyrot simulate --endpoints 17000` plans a synthetic estate with the same
  planner: statuses, weekly rotations and notices, the peak week and the engine time it needs.
* **Inbound partners on a real MFT gateway** (`keyrot gateway`): partners log in to *our*
  gateway, an SFTPGo server (a real third-party MFT product) standing in for Axway
  SecureTransport. Partners own their private keys, so keyrot reads their public keys through the
  gateway's admin API and learns which key each login used from the gateway's log.
* **Inbound key-change campaigns** (`keyrot campaign`): keyrot asks each due partner for a new key
  by ticket, validates and installs it next to the old one, and waits for the logs to show the
  switch. It removes the old key only once the logs prove it unused, and rolls back on any login
  failure. The partner bots are simulated with human behaviour, on a scaled clock.
* **Independent scorecard** (`keyrot-world score`): a referee grades every key change from the
  partners' side, using their own transfer logs, the ticket desk and the gateway. It never uses
  keyrot's records. It reports failed transfers, outage minutes, Defender entries, bad keys that
  got in, and how long each change waited on the partner, on us, or on purpose.
* **Fleet lab**: 20 more vendors (16 SFTP, 4 FTPS) in a separate compose project; `rotate --all
  --concurrency 8` rotates the fleet in about 8 s with live traffic on both protocols, 0 failed.
* **Operator console**: `keyrot tui` shows status, findings and the programme per endpoint, and runs
  dry runs, rotations (with live traffic) and simulations through the same CLI.
* **Audit trail**: every state-changing step is appended to a JSONL log (fsync per event).
* **KPI report**: one static HTML page with key age buckets, keys due, violations by type, rotation
  success rate, mean rotation time and last rotation per vendor.
* **Docs**: [ARCHITECTURE](docs/ARCHITECTURE.md) (state machine, overlap, rollback, threat model) and
  [RUNBOOK](docs/RUNBOOK.md) (procedure, weekly rotation programme, vendor checklist, troubleshooting,
  and three RCAs from real failures: StrictModes, an FTPS certificate rejected during overlap, and
  a rollback that opened an authentication gap). [SECURETRANSPORT](docs/SECURETRANSPORT.md) maps
  what keyrot needs from its gateway onto Axway SecureTransport, with verified and unverified items marked.

## Architecture

```mermaid
flowchart LR
  subgraph platform["EDT platform"]
    K["keyrot CLI"] --> DB[("SQLite<br/>key inventory")]
    K --> L["audit.log.jsonl"]
    K --> R["report.html"]
    K -- "atomic symlink swap" --> P["&lt;vendor&gt;.current<br/>client keys"]
    J["transfer jobs"] --> P
    AN["Ansible<br/>rotate.yml"] --> P
  end
  subgraph vendors["Vendor endpoints"]
    A["vendor-a SFTP"]
    B["vendor-b SFTP"]
    C["vendor-c SFTP"]
    D["vendor-d FTPS (mTLS)"]
  end
  K -- "SSH/SFTP, strict known_hosts" --> A & B & C
  K -- "FTPS, client cert + SPKI pin" --> D
  K -. "trust_exchange hook (get/put trust list)" .-> D
  AN -- "authorized_key module" --> A & B & C
  J -- "SFTP" --> A & B & C
```

## Quick tour

```bash
./bin/keyrot scan --host vendor-a
```

```
vendor-a  svc_edt@localhost:2221  (Acme Freight)
  host key (verified): SHA256:JtsDjiufYKowQuf0zlDQhbw2MoBopiM/7DBNXnz+KY8
  1 authorized key(s)   (* = key keyrot currently authenticates with)

     LINE  TYPE     BITS  FINGERPRINT                                         COMMENT
  *  1     ssh-rsa  2048  SHA256:JMqUMdQpzTR1b6SM1FWxhtUpGFsu06G86extV8rHMa0  svc_edt@edt-platform created=2023-06-01 host=vendor-a
```

## Audit

```bash
./bin/keyrot scan --all          # live scan of every endpoint -> .keyrot/keyrot.db (first_seen/last_seen)
./bin/keyrot audit               # scan + policy check; exit 2 on violations (CI/cron gate)
./bin/keyrot audit --json | jq .summary
```

```
ENDPOINT  SEVERITY  CODE           FINGERPRINT           DETAIL
vendor-a  error     WEAK_KEY_SIZE  SHA256:JMqUMdQpzTR1…  RSA-2048 "svc_edt@edt-platform created=2023-06-01 host=vendor-a" is below the policy minimum of RSA-3072
vendor-a  error     KEY_TOO_OLD    SHA256:JMqUMdQpzTR1…  RSA-2048 "…" is 1279 days old (created 2023-06-01, from comment); max is 90
vendor-b  error     UNKNOWN_KEY    SHA256:QxJRrOg9oeWk…  RSA-2048 "jdoe@contractor-laptop" is authorized but is not keyrot's key for this endpoint …
vendor-b  error     DUPLICATE_KEY  SHA256:QxJRrOg9oeWk…  RSA-2048 "jdoe@contractor-laptop" is also authorized on vendor-c; …
vendor-b  warning   ROTATION_DUE   SHA256:beKiGGq743En…  RSA-4096 "…" is 80 days old; reaches max age (90) in 10 day(s)
…
Summary: 8 violation(s), 1 warning(s)
```

| Code | Meaning |
|------|---------|
| `WEAK_ALGORITHM` / `WEAK_KEY_SIZE` | key type not allowed, or RSA below `min_rsa_bits` |
| `KEY_TOO_OLD` / `ROTATION_DUE` | age from the key's `created=` comment tag, else the first time keyrot saw it |
| `UNKNOWN_KEY` | authorized on the server, but not keyrot's key and not in `extra_authorized_keys` |
| `DUPLICATE_KEY` | the same key trusted by more than one vendor (blast radius) |
| `INSECURE_PERMISSIONS` | `~/.ssh` or `authorized_keys` group/world-writable |
| `SCAN_FAILED` | unreachable, auth failure, or host key mismatch: the endpoint could not be audited |

Policy lives in [`inventory.yaml`](inventory.yaml). The engine (`internal/audit`) is a pure function
of policy + clock + observations, and is unit tested table-style.

## Zero-downtime rotation

```bash
./bin/keyrot rotate --host vendor-a --dry-run              # read-only preflight + plan
./bin/keyrot transfer --host vendor-a --duration 12s --interval 50ms &   # a "job" hammering the vendor
./bin/keyrot rotate --host vendor-a --account svc_edt
```

```
rotate vendor-a (svc_edt@localhost:2221)
  PREFLIGHT       ok    current key SHA256:JMqU… works (baseline transfer ok); 435 bytes of authorized_keys snapshotted
  GENERATE        ok    ssh-ed25519 SHA256:5yi+uWpP77yu+Gn1H/VrY2sUUDpdfVG2Sr2iNNLL7Xk
  STAGE           ok    old + new keys both authorized (overlap); backup ~/.ssh/authorized_keys.keyrot-bak-… (remote), .keyrot/backups/… (local)
  VERIFY_NEW      ok    65536 bytes round-tripped, sha256 5cc22fdb12f1…
  CUTOVER         ok    client now uses the new key
  (grace)         2s
  REVOKE          ok    old key removed
  VERIFY_REVOKED  ok    old key rejected; new key transferred 65536 bytes

SUCCESS  vendor-a rotated in 2.178s

# and from the transfer job running at the same time:
transfers: 128 ok, 0 failed | SHA256:JMqUMdQpzTR1×23 | SHA256:5yi+uWpP77yu×105
```

Any failure after PREFLIGHT rolls back automatically, and rollback keeps an overlap of its own. If
jobs already cut over, the old key is re-authorized *alongside* the new one, the client is
repointed, and only then is `authorized_keys` restored byte-for-byte. Then the new key is
discarded and the old key re-verified. Rehearse it against a live server, ideally with a transfer
job running (the integration tests require 0 failed transfers during the drill):

```bash
./bin/keyrot rotate --host vendor-b --force --drill-fail-at VERIFY_REVOKED
#  VERIFY_REVOKED  FAIL  injected failure (rollback drill) after VERIFY_REVOKED completed
#  ROLLBACK        ok    old key re-authorized alongside the new one; client key pointer restored; authorized_keys restored; new key discarded; old key verified (auth + transfer)
```

The bridging step exists because restoring first and repointing second left jobs on a revoked key.
That was invisible over SFTP but cost 14 failed transfers over SSM
([RCA](docs/RUNBOOK.md#rca-rollback-opened-an-authentication-gap)).

### Fleet rotation, rotation windows and failure isolation

```bash
make break-vendor-c                       # chmod 777 ~/.ssh on vendor-c -> sshd StrictModes rejects all keys
./bin/keyrot rotate --all --concurrency 2
```

```
SUMMARY
ENDPOINT  STATUS   DURATION  DETAIL
vendor-a  SUCCESS  2.22s     SHA256:JMqUMdQpzTR1… → SHA256:3ug/81iNxsQ7…
vendor-b  SKIPPED  -         outside rotation window (Sat,Sun 02:00-06:00 America/Chicago); now Tue 14:45 CST
vendor-c  FAILED   40ms      at PREFLIGHT [AUTH_FAILED], no changes made

1 succeeded, 1 failed, 1 skipped
```

The full investigation (`ssh -vvv` → sshd log → root cause → fix → preventive actions) is in the
[RUNBOOK RCA](docs/RUNBOOK.md#rca-vendor-c-auth-failure).

**Ansible-native alternative:** [`ansible/rotate.yml`](ansible/rotate.yml) runs the same
stage → verify → cutover → revoke → verify flow with `ansible.posix.authorized_key`, per-host
`block`/`rescue` rollback, `--check` support, and the same JSONL audit log:

```bash
make ansible-check     # ansible-playbook rotate.yml --check
make ansible-rotate
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the state machine, why the overlap period makes
this zero-downtime, and how rollback can still reach the server after the old key is revoked.

## Host key change detection

```bash
make rotate-vendor-b-hostkey          # vendor-b rebuilds its server: new host keys
./bin/keyrot scan --host vendor-b     # → HOST_KEY_MISMATCH … possible MITM … (refusing to connect)
./bin/keyrot hostkey show --host vendor-b
./bin/keyrot hostkey accept --host vendor-b --fingerprint SHA256:<confirmed with vendor> --ticket CHG-1042
```

keyrot fails closed on any mismatch and logs a `HOST_KEY_MISMATCH` security event. `hostkey accept`
only pins a fingerprint the server is *currently presenting* and that the operator typed in from an
out-of-band source. It is audited with operator and ticket. See the
[runbook](docs/RUNBOOK.md#vendor-announces-host-key-change).

## FTPS client certificates (mutual TLS)

vendor-d ("Delta Logistics") is explicit FTPS where login needs a password **and** a client
certificate. The vendor allow-lists each customer's own self-signed certificate, so its trust list
plays the role `authorized_keys` plays for SFTP.

```bash
./bin/keyrot scan --host vendor-d     # our certificate + everything the vendor trusts for us
./bin/keyrot audit --host vendor-d    # CERT_EXPIRING (ours, 20 days left), CERT_EXPIRED + UNKNOWN_KEY (a forgotten legacy cert)
./bin/keyrot rotate --host vendor-d   # same state machine: PREFLIGHT … STAGE (overlap) … VERIFY_REVOKED
```

```
  STAGE           ok    partner trusts old + new (overlap); backup .keyrot/backups/vendor-d-trust-….pem
  VERIFY_NEW      ok    4096 bytes round-tripped over FTPS (PROT P), sha256 6a6a40fb9f7a…
  CUTOVER         ok    jobs now use the new certificate
  REVOKE          ok    old certificate removed from the partner trust list
  VERIFY_REVOKED  ok    old certificate rejected; new: 4096 bytes round-tripped over FTPS (PROT P) …
# transfer job running at the same time:
transfers: 68 ok, 0 failed | SHA256:X92f+TDj2of7×7 | SHA256:UTvFBxWW1EPJ×61
```

* **The vendor's side is a hook, not an assumption.** keyrot cannot edit a vendor's server
  config the way it edits `authorized_keys`. In real life it is the vendor's MFT admin API, a portal
  or a change ticket. `trust_exchange` is a two-verb command (`get` prints the trust list, `put FILE`
  replaces it). keyrot computes every change itself and **reads the list back** to prove it took
  effect, so a hook that silently does nothing fails STAGE instead of causing an outage at REVOKE.
  In the lab, [`lab/vendor-ops.sh`](lab/vendor-ops.sh) plays Delta's ops team.
* **Revocation is real.** Certificates are self-signed and allow-listed individually (no CA), so
  removing one from the trust list makes the server refuse it in the TLS handshake. VERIFY_REVOKED
  proves it with a fresh connection.
* **Vendor server certificates are pinned** in `lab/.keys/tls_pins` (SHA-256 of the SPKI, so a
  renewal with the same key is not an alarm but a new key is). `make rotate-vendor-d-servercert`
  then `scan` → `SERVER_CERT_MISMATCH`, and `hostkey show/accept` work exactly as for SSH.
* Lessons from building it are in the runbook: vsftpd only reads its trust file at start-up unless
  run per connection, an empty trust file takes the whole server down, and
  [two certificates with the same subject broke the overlap](docs/RUNBOOK.md#rca-ftps-new-certificate-rejected-during-overlap).

## Vendor rotation programme

```bash
./bin/keyrot program --notices notices/ --ics rotations.ics
```
```
STATUS      ENDPOINT  VENDOR           CREDENTIAL          DUE        PLANNED (UTC)    NOTIFY BY  NOTICE
OVERDUE     vendor-a  Acme Freight     ssh key             Wed 08-30  Wed 12-09 18:00  Wed 12-02  7d
AT_RISK     vendor-b  Borealis Bank    ssh key             Sat 12-12  Sat 12-19 08:00  Sat 12-05  14d
NOTIFY_NOW  vendor-d  Delta Logistics  client certificate  Tue 12-22  Wed 12-09 18:00  Wed 12-02  7d
OK          vendor-c  Cobalt Health    ssh key             Sat 02-20  Sat 02-06 00:00  Sat 01-30  7d

AT_RISK vendor-b: the first window after 14 days' notice (2026-12-19) is after the due date (2026-12-12): ask the vendor for an earlier window or shorter notice
```

For each credential, the planned date is the first slot in the vendor's `rotation_window` that is
inside the warning horizon before the due date **and** gives the vendor its `notice_days`. AT_RISK
means no such slot exists, which is worth knowing weeks ahead rather than on the due date.
`--notices` drafts one email per vendor that needs telling (fingerprints only) and records it in the
audit log. `--ics` exports the schedule with a reminder at each notify-by time. Exit code 2 when
anything is OVERDUE, AT_RISK or UNREACHABLE. The weekly routine is in the
[runbook](docs/RUNBOOK.md#running-the-rotation-programme-weekly).

## Fleet: 20 live vendors, SFTP and FTPS

```bash
make fleet-up                                   # 16 SFTP (localhost:2301-2316) + 4 FTPS (localhost:2317-2320)
./bin/keyrot -i lab/fleet/inventory.yaml audit  # 16 violations, 5 warnings
./bin/keyrot -i lab/fleet/inventory.yaml rotate --all --concurrency 8
```
```
17 succeeded, 0 failed, 3 skipped                                  # about 8 s wall time
transfers: 135 ok, 0 failed | SHA256:2KwV6mObVB4s×40 | SHA256:TDBfe2bMtmDY×95   # live SFTP job on fleet-02
transfers: 105 ok, 0 failed | SHA256:uDj9TmfEFiXN×32 | SHA256:4rdOJBmaNFP7×73   # live FTPS job on fleet-18
```

A second, separate lab (`lab/fleet/`): its own compose project, inventory, keys and state, so the
4-vendor lab is untouched. The seeded mix: on SFTP, four weak, years-old RSA-2048 keys, three
RSA-4096 keys coming due, nine healthy ed25519 keys and a shared "ops-shared" key on two vendors;
on FTPS (mutual TLS), two client certificates about to expire and an expired legacy certificate a
vendor still trusts. Three vendors have weekend change windows, so a weekday `rotate --all` skips
them. The FTPS vendors use the same vsftpd image as vendor-d, each with its own passive port range
and server certificate; `lab/fleet/fleet-ops.sh` is their trust-list hook. `make fleet-seed`
resets the fleet; `./bin/keyrot -i lab/fleet/inventory.yaml tui` shows it in the console. Vendor
names are invented.

`make fleet-break` reproduces a real failure on fleet-09 (or `FLEET_HOST=fleet-NN`): its `~/.ssh`
becomes 0777, so sshd StrictModes rejects every key. Audit reports `SCAN_FAILED AUTH_FAILED`, and
`rotate --all` gives 16 succeeded, 1 failed, 3 skipped. The broken vendor fails at PREFLIGHT with
"no changes made" and a StrictModes hint, and doesn't stop the others. `make fleet-fix` (or
`fleet-seed`) undoes it.

`make prove-delivery` (or `FLEET_HOST=fleet-NN`, default fleet-04) checks a rotation with tools
other than keyrot. It rotates the vendor, then plain OpenSSH `sftp` uploads a named file with only
the new key. Inside the container (`docker exec`) the file has the same SHA-256, the vendor's sshd
log shows `Accepted publickey` for the new key's fingerprint, `sftp` with the old key gets
`Permission denied`, and `authorized_keys` holds only the new key. The file stays in the vendor's
`upload/` folder until the next `make fleet-seed`.

## Inbound: partners on a real MFT gateway (`keyrot gateway`)

```bash
make world-up                                        # SFTPGo 2.8.0: SFTP 127.0.0.1:2400, API/WebAdmin http://127.0.0.1:8400
./bin/keyrot -i world/inventory.yaml gateway scan    # every partner account, key, age and LAST USED
./bin/keyrot -i world/inventory.yaml gateway audit   # 11 violations, 1 warning (exit 2)
docker compose -f world/docker-compose.yml logs -f partner-delta   # a partner's day, in sim time
make test-world                                      # world tests against the running gateway
```
```
our-gateway  [sftpgo]  partners connect to sftp://127.0.0.1:2400  admin API http://127.0.0.1:8400
  8 account(s), 8 key(s); telemetry: 11 login(s) in .state/gateway-logs/sftpgo.log

  ACCOUNT     PARTNER             STATE       #  TYPE     BITS  ADDED                    LAST USED             FINGERPRINT           COMMENT
  borealis    Borealis Bank       enabled     1  rsa      2048  2023-04-11               2026-12-12 07:41 (2)  SHA256:Rf/lUVmVjyH/…  borealis-prod-2023
  cobalt      Cobalt Health       enabled     1  ed25519  256   2026-11-22               2026-12-12 07:41 (3)  SHA256:fSFHrKYcfpJR…  cobalt-mft01
  delta       Delta Logistics     enabled     1  rsa      4096  2026-09-23               2026-12-12 07:41 (2)  SHA256:ACLGUvc8mW8I…  delta-sftp-2026
                                              2  rsa      2048  2022-02-07               2026-12-12 07:41 (1)  SHA256:t3IhEy4Tvlie…  delta-legacy-batch
  echo        Echo Freight        enabled+pw  1  ed25519  256   2026-12-12 (first_seen)  2026-12-12 07:41 (1)  SHA256:kvj9kVkinsdZ…  echo@freight-gw
  fjord       Fjord Insurance     enabled     1  ed25519  256   2026-11-12               2026-12-12 07:41 (1)  SHA256:0chj3EwGbcwJ…  fjord-prod
  granite     Granite Retail      MISSING     -                                                                (no keys)             
  fjord_test  (not in inventory)  enabled     1  ed25519  256   2026-11-12               2026-12-12 07:41 (1)  SHA256:0chj3EwGbcwJ…  fjord-prod
  hollis      (not in inventory)  disabled    1  ed25519  256   2021-08-30               never seen            SHA256:HMK1D88KMGpe…  hollis-2021
```

Everything above runs in the **outbound** direction: we hold the private key and log in to the
vendor. Companies running Axway SecureTransport mostly see the other direction: **partners log in to
our gateway**, which changes the problem:

* **We can't rotate a partner's key.** The partner owns the private key. We can only ask for a new
  public key, add it *next to* the old one, and wait.
* **We can't test a partner's key either**, so the evidence that a partner switched is the
  gateway's login log. SFTPGo records the fingerprint of the key behind every login (`"method":
  "publickey: SHA256:…"`). keyrot reads the log file, the way a SIEM feed would, and shows `LAST USED`
  per key. In the seeded world, Delta's 2022 RSA-2048 key is weak and four years old, *and still in
  use*: deleting it would break one of Delta's servers.
* **Keys live in the product's database**, behind its admin API, on virtual accounts with no
  `~/.ssh`. keyrot gets an admin API key and the log, and nothing else. It has no shell on the
  gateway, and a test checks that keyrot's code never shells out to `docker`.

`world/` is a separate compose project with a *real* MFT product, SFTPGo (AGPL, `drakkan/sftpgo`).
Axway SecureTransport has no public image or trial. SFTPGo has the concepts keyrot needs: accounts with
several login keys, an admin REST API, key-only login settings, partner IP allow-lists, and a
brute-force **Defender** that bans IPs. [docs/SECURETRANSPORT.md](docs/SECURETRANSPORT.md) maps
each one to SecureTransport and marks which have a public Axway source and which are still
questions. The biggest open one: whether ST logs which key a login used. Around it:

* **Partners that behave like partners** (`world/scenario.yaml`). One container per partner, each at its
  own fixed IP, and its gateway account accepts logins only from that IP. Its servers send files
  on a schedule with their own private keys. Its people answer tickets in their office hours and
  time zone, observe change freezes, and get things wrong. Borealis Bank sends RSA-2048 first ("our
  standard") and phones to confirm. Delta pastes its key into an email that wraps it, retries hard,
  and has a forgotten batch server on the 2022 key. Echo's ticket sits unread until someone escalates.
  Fjord installs fast and switches very late. The partners' choices are seeded. Exact timelines
  still vary with real-time scheduling, so tests assert outcomes, not timestamps.
* **A ticket desk** (`http://127.0.0.1:8500`): the channel for key changes. Each comment has a
  structured action (`request_new_key`, `public_key`, `key_installed`, `switched`, ...), so both
  sides can be automated.
* **A scaled clock** (`world/.sim/clock.json`, x1440: 1 real minute = 1 sim day). The bots, the desk and
  keyrot (`settings.sim_clock`) share it. The gateway's own timestamps (log lines, `last_login`,
  Defender bans) are real time and are converted through `internal/simclock` where they enter keyrot.

`world/.state/` is our side (the API key, the gateway log, keyrot's state). `world/.partners/` is
the partners' side (their private keys and state), which keyrot never reads. `bin/keyrot-world`
plays the gateway admins (seeding accounts through the API, back-dating when each key was
registered), the desk, and the partners.

**What one wrong removal does.** Remove Delta's `shipments` key by hand while that server still
uses it. The server retries every 10 sim minutes, and within about 10 real seconds the Defender bans
Delta's IP. That ban also locks out Delta's legacy server, *whose key is still valid*. Retrying
while banned extends the ban (SFTPGo's `ban_time_increment`), so the 5-sim-day ban grew to about 57
sim days. keyrot sees it through the Defender API joined to each account's allow-listed IP
(`PARTNER_BANNED`, or `LOGIN_FAILURES` before the threshold). The gateway's info-level log records
only successful logins, so this is where failures show.

Gateway audit codes (on top of the key rules): `UNMANAGED_ACCOUNT` (an account no partner in the
inventory owns: a test account, a partner that left), `MISSING_ACCOUNT` (onboarding not finished),
`PASSWORD_LOGIN` (a partner account that accepts passwords), `PARTNER_BANNED` / `LOGIN_FAILURES`
(the Defender has banned / scored the partner's IP). A key's age comes from the date
recorded when it was added to the gateway (kept in the account's admin-only `additional_info`), then
a `created=` tag, then the first time keyrot saw it.

**The API trap.** SFTPGo's `PUT /api/v2/users/{name}` replaces the *whole* user. A PUT that carries
only the field you meant to change deletes every public key and disables the account.
`TestNaivePutWipesAccount` shows this on the real server. keyrot's client therefore does a
read-modify-write on the raw JSON, so unknown fields travel back untouched. It then re-reads the
account and checks that no other key disappeared, which catches a concurrent admin edit. It
refuses to remove an account's last key.

`TestCobaltKeyChangeByTicket` plays the EDT side of one inbound rotation by hand against the live
Cobalt bot. It asks by ticket, gets the public key about a sim day later, adds it next to the old one
and says so. It then watches the gateway log show Cobalt's server switch, removes the old key, and
checks Cobalt's next transfers succeed.

### Inbound key-change campaigns (`keyrot campaign`)

keyrot runs that conversation itself, for every partner whose key is due:

```bash
./bin/keyrot -i world/inventory.yaml campaign start --dry-run   # who is due, and why
./bin/keyrot -i world/inventory.yaml campaign start             # one ticket per partner
./bin/keyrot -i world/inventory.yaml campaign run --every 1s    # drive them; or --once from cron
./bin/keyrot -i world/inventory.yaml campaign status --history
./bin/keyrot -i world/inventory.yaml campaign reply borealis "Confirmed by phone (TKT-0001)."
make world-campaign     # every due partner plus Cobalt and Echo, driven until Ctrl-C
```

`make world-campaign` does not finish by itself, on purpose. Borealis asks whether the request is
genuine, and nothing moves until a person answers with `campaign reply`. Rough durations, worked
out from the personas rather than measured, in sim days (1 sim day is 1 real minute):
* **Cobalt**, about 9 days (measured: see below).
* **Fjord**, about 3–4 weeks: it installs fast but takes 5–14 days to switch.
* **Echo**, about 3–4 weeks: silent until the day-7 escalation.
* **Delta**, about 5–6 weeks: once the forgotten weekly key has been seen twice, it needs 21 days
  of silence.
* **Borealis**, about 6–8 weeks: it waits for the reply, then the year-end change freeze
  (20 Dec–3 Jan) and 14 days' notice.

For each partner keyrot:
1. Asks for a new public key on the desk.
2. Checks it: one line, an allowed type and size, not reused on this account or any other. If it
   fails, keyrot says exactly why and what it accepts.
3. Adds it **next to** the old key.
4. Waits until the gateway's own log shows the partner's servers using it.
5. Gives the partner's notice period.
6. Removes each old key only once it is **provably unused**: unseen for `quiet_days` *and* three
   times its own rhythm, with the log covering that whole stretch. Otherwise the answer is
   `UNKNOWN`, which never removes anything.
7. Watches the partner's IP afterwards. Any failed login puts the old keys back.

A silent partner gets a reminder, then an escalation, then is flagged `STUCK` for a person. A
partner's question waits for a person, because keyrot doesn't vouch for itself.

A real run against the live Cobalt bot (`make test-campaign`; times are sim time):

```
$ keyrot campaign start --account cobalt && keyrot campaign run --every 1s --until-done
[sim 2026-12-12 Sat 10:36] our-gateway/cobalt: installed new key SHA256:nwLq2I77ZnqJ… (ed25519) next to 1 old key(s)
[sim 2026-12-12 Sat 13:03] our-gateway/cobalt: partner says: Done: we now log in with the new key.
[sim 2026-12-12 Sat 13:27] our-gateway/cobalt: new key seen in the gateway log (2026-12-12 13:15 from 172.30.0.22); removal no earlier than 2026-12-19
[sim 2026-12-20 Sun 11:24] our-gateway/cobalt: removed old key SHA256:XAJDYWFoiJek… "cobalt-mft01": last used 2026-12-12 11:13, unseen for 8.0 days (quiet window 8.0 days, fully covered)
[sim 2026-12-20 Sun 11:24] our-gateway/cobalt: all old keys removed; watching for login failures for 24h0m0s
[sim 2026-12-21 Mon 11:45] our-gateway/cobalt: done: new key in use, no failures for 24h0m0s after removal
ticket TKT-0001: request_new_key public_key key_installed switched old_key_removal_notice ack
                 old_key_removed ack close
partner transfers failed: 0    defender entries for 172.30.0.22: none    real time: 9 min 18 s
```

What the personas test (`internal/campaign/campaign_test.go`):
* **Borealis:** asks whether the request is genuine (no reminders while EDT owes the answer).
  Sends RSA-2048, which is rejected, then ed25519, and gets 14 days' notice.
* **Delta:** its key arrives split over two lines and is rejected. After the switch, its forgotten
  weekly batch server still logs in with the 2022 key. keyrot sends the evidence (IP, time), removes
  the unused shipments key, and keeps the batch key until it has been silent for 3 × its weekly
  rhythm.
* **Echo:** gets a reminder, an escalation and a `STUCK` flag, and starts moving once it answers.
* **No false alarm:** an old key that nothing has used since the switch is still inside its
  quiet window when the notice ends. keyrot waits instead of telling the partner a server still
  uses it. A live run caught keyrot doing exactly that (and the bot playing along); the test
  pins the fix.
* **No chasing a partner that just answered:** any partner comment restarts its silence clock.
  A live run caught keyrot escalating Fjord ("silent 7 days") 15 minutes after Fjord wrote
  "switched", because its key wasn't in the log yet. The test pins the fix, and the scorecard
  now flags any reminder or escalation sent within a day of the partner's own comment.
* **Crash replay:** a step run twice posts nothing twice and adds nothing twice.

### The referee's scorecard (`keyrot-world score`)

keyrot can't grade itself: it sees only what an EDT team sees. The world's referee sees the other
side. It reads each partner's own transfer log and key files, the ticket desk, and the gateway as
its admins see it (their own login, not keyrot's API key). It never opens keyrot's state.

```bash
make world-score                           # or: ./bin/keyrot-world score [--json] [--account cobalt] [--vendor atlas]
```

A real run with every partner, 11 sim days in: keyrot drove all five changes, and a person
answered Borealis's question about 9 sim hours after it asked.

```
$ make world-score
Scorecard at sim 2026-12-23 Wed 20:23 (x1440). Referee sources: the partners' own transfer logs and key files,
the ticket desk, and the gateway as its admins see it. keyrot's own records are not used.

What the partners saw
  PARTNER   TRANSFERS  FAILED  OUTAGE  DEFENDER NOW
  borealis  44         0       0       -
  cobalt    132        0       0       -
  delta     68         0       0       -
  echo      22         0       0       -
  fjord     33         0       0       -

Key changes (sim days; PLANNED = notice period + proving the old key unused + watch after removal)
  PARTNER   TICKET    STATUS              DAYS  ON PARTNER  ON US  PLANNED  BAD KEYS sent/rejected/installed  OLD KEY
  borealis  TKT-0001  waiting_on_partner  11.1  10.7        0.4    0.0      0/0/0                             still authorized
  cobalt    TKT-0004  resolved            9.2   0.1         0.1    9.0      0/0/0                             removed 8.0d after its last use
  delta     TKT-0002  waiting_on_edt      11.1  3.5         0.0    7.6      1/1/0                             still authorized (both keys for 8.5d)
  echo      TKT-0005  waiting_on_partner  11.1  9.8         0.0    1.3      0/0/0                             still authorized (both keys for 2.3d)
  fjord     TKT-0003  waiting_on_edt      11.1  8.6         0.0    2.6      0/0/0                             still authorized (both keys for 9.6d)

RESULT: PASS (no failed transfers, no Defender trouble, no bad key installed, no old key left behind)
```

Delta's key arrived wrapped over two lines and was rejected (1/1/0). Borealis is in its year-end
change freeze. Cobalt is done, its old key removed 8 days after its last real use. The desk calls
Delta and Fjord `waiting_on_edt`, because the partner spoke last, but nobody owes anything there:
that time is the notice period.

What it checks, and the traps in each:
* **Failed transfers and outage time.** These come from the partner's own log, because the
  gateway logs only successful logins. An outage on one server runs from its first failure to its
  next success, or to now if it is still failing. Two servers down at the same time count once.
* **Defender, now.** The admin API shows only current entries; an expired ban leaves nothing
  behind. So this column is a snapshot, and failed transfers are the lasting record.
* **Waiting on partner, on us, or planned.** Each ticket's life is split by the last comment that
  asks something of one side. A key request, a rejection, `key_installed` and reminders wait on
  the **partner**. A public key or a question waits on **us**. After `switched` or the removal
  notice, nobody owes anything: the notice period, the quiet window and the watch after removal
  are **planned**. The desk's own status (whoever spoke last) would charge 8 quiet days to EDT the
  moment the partner says "switched". `keyrot campaign status` has keyrot's own estimate in its
  WAITING ON column. It differs in one place: after "switched" and before the new key shows in the
  log, keyrot still counts it as waiting on the partner.
* **Bad keys.** The referee judges every key a partner sent by itself: one line, parses, RSA at
  least 3072 bits. It reports how many were bad, how many EDT rejected, and how many reached the
  gateway anyway (must be 0). "Reached" means on the gateway now, or used by a transfer that went
  through, which is lasting proof even after the key has been removed. A wrapped key is rejoined
  to learn its fingerprint, so it is checked too.
* **Chasing a partner that just spoke.** A reminder or escalation says "no reply since…", so one
  sent within a day of the partner's own comment is false. An escalation also goes to the
  partner's manager.
* **Old keys.** A change's old keys are whatever the partner's servers used when its ticket
  opened, so a second change on an account is judged against the first change's new key. It shows
  how long after its last real use (from the partner's log) the old key
  went, and how long both keys were authorized. It doesn't count a missed deadline as a failure,
  because keyrot never removes a key just because a deadline passed (see `STUCK`). A failure is a
  ticket closed with the old key still on the gateway, or "removed" on the ticket while the
  gateway still has it.

It exits 2 on FAIL, so scripts and CI can assert on it. `make test-campaign` runs it after the
Cobalt change, for Cobalt and then for every partner.

## Outbound: our key on vendors' own servers (`campaign start --endpoint`)

The other direction. We send files to vendors that run their own MFT servers. We own the private
key, but only the vendor's admins can change the keys on our account, so `keyrot rotate` refuses
these endpoints (`backend: vendor`) and a campaign asks the vendor by ticket. keyrot proves every
step with logins of its own, through the same egress IP as our scheduled jobs.

The world has three vendors, each on its own SFTPGo, each with its own support team (a bot that
answers in its office hours) and its own habits:

| Vendor | Our account | Habit |
|---|---|---|
| Corvid Logistics | `acme` | Adds the key next to ours, removes the old one when asked. |
| Atlas Payments | `acme` | **Replaces** our key instead of adding it. Our jobs on the old key start failing at once, and 5 failures ban our IP. |
| Bering Customs Brokers | `acme-edi` | Accepts only RSA of at least 4096 bits. Promises to remove the old key "in the next maintenance window" and does it only when escalated. |

Our side is the `egress` container (172.30.0.30, the only IP each vendor accepts us from). It runs
our scheduled transfers with whatever key `<vendor>.current` points at, logs each one to
`world/.state/outbound/transfers.jsonl`, and forwards 127.0.0.1:2501-2503 to the vendors for
keyrot's own logins.

```bash
./bin/keyrot -i world/inventory.yaml scan --all     # our key still logs in (we can't list the vendor's keys)
./bin/keyrot -i world/inventory.yaml audit          # our keys' age and size, from our own key store
./bin/keyrot -i world/inventory.yaml campaign start --endpoint atlas,bering,corvid --reason "audit: key too old"
./bin/keyrot -i world/inventory.yaml campaign run --every 1s
make test-outbound                                   # the same, as a test (~16 real minutes)
```

What keyrot did in a live run (abridged from `campaign run`). That run used the default vendor
timings (reminder after 3 silent days, escalation after 7). `world/inventory.yaml` now gives
vendors 2 and 4 days, so in `make test-outbound` Bering is escalated on 25 December and removes
the key the next working day, 28 December.

```
[sim 2026-12-12 Sat 22:16] vendor/corvid: our new key SHA256:ASKkTwwK… logs in and moves a file
[sim 2026-12-12 Sat 22:16] vendor/corvid: cutover: our jobs now use SHA256:ASKkTwwK…; the old key still works as a fallback
[sim 2026-12-13 Sun 22:33] vendor/corvid: new key proven in production; asked the vendor to remove the old key SHA256:ObIgciI9…
[sim 2026-12-14 Mon 00:35] vendor/corvid: the vendor now REJECTS our old key SHA256:ObIgciI9…
[sim 2026-12-14 Mon 08:15] vendor/bering: vendor accepts only RSA-4096 (our policy minimum is RSA-3072): deleting the refused key SHA256:je+HBLmz…, generating an RSA-4096 key
[sim 2026-12-14 Mon 15:14] vendor/atlas: our new key SHA256:fiN6Udn3… logs in and moves a file
[sim 2026-12-14 Mon 15:14] vendor/atlas: the vendor now REJECTS our old key SHA256:qeLocPY5…
[sim 2026-12-14 Mon 15:14] vendor/atlas: CUTOVER (old key already refused by the vendor): our jobs now use SHA256:fiN6Udn3…
[sim 2026-12-21 Mon 08:23] vendor/bering: vendor says: Noted: we will remove the old key in our next maintenance window.
[sim 2026-12-28 Mon 08:30] vendor/bering: escalated (silent 7 days)
[sim 2026-12-29 Tue 08:42] vendor/bering: the vendor now REJECTS our old key SHA256:jOWf3E14…
```

And the referee's verdict (`keyrot-world score --vendor atlas,bering,corvid`):

```
What our transfers to the vendors went through (our MFT's log; each vendor's server as its admins see it)
  VENDOR  TRANSFERS  FAILED  OUTAGE  DEFENDER (our egress IP)  KEYS ON OUR ACCOUNT
  atlas   75         0       0       -                         1
  bering  38         0       0       score 1 of 5              1
  corvid  112        0       0       -                         1

Changes of our key at vendors (sim days; PLANNED = proving the new key, the fallback period, confirming removal)
  VENDOR  TICKET    STATUS    DAYS  ON VENDOR  ON US  PLANNED  KEYS sent/refused  REMINDERS/ESCALATIONS
  atlas   TKT-0001  resolved  2.0   1.8        0.0    0.2      1/0                0/0
  bering  TKT-0002  resolved  16.6  15.5       0.0    1.0      2/1                2/1
  corvid  TKT-0003  resolved  1.2   0.2        0.0    1.0      1/0                0/0

RESULT: PASS (no failed transfers, no Defender trouble, no bad key installed, no old key left behind)
```

Not one of our transfers failed in this run, though Atlas replaced the key in use: keyrot cut over
in the same reconcile pass that read "installed". That isn't guaranteed. An Atlas job that starts
between the vendor's change and that pass (up to one `--every`, 24 sim minutes at 1 s) fails on
the old key. keyrot then cuts over from the job failure, and the referee reports the failure as
**vendor-caused**, not a FAIL. That needs an authentication failure with the key that had been
working, after the vendor said "installed", in a run of at most 2, ended by a success with another
key. Anything longer is our slowness and fails the scorecard. Bering's Defender score of 1 is the
one login keyrot spent, on purpose, to prove the old key was gone.

The rules (more in [ARCHITECTURE](docs/ARCHITECTURE.md#outbound-our-key-on-vendors-own-servers-backend-vendor-internalcampaignoutboundgo)):
* **"Installed" and "removed" are claims; logins are proof.** After "installed", keyrot logs in
  with the new key and moves a file, then checks whether the old key still logs in. If it doesn't,
  the vendor replaced it: keyrot cuts over at once and tells the vendor. "Removed" is proven by one
  refused login.
* **A probe budget.** We can't see the vendor's brute-force counter, so keyrot counts its own
  failed logins (kept per vendor across key changes) plus our jobs' failed *logins*, and won't
  probe when `failure_budget` is spent within `failure_window_days`. A job that timed out or found
  the server down never reached authentication, so it doesn't count.
* **An inconclusive login stops keyrot's logins.** A cut handshake or a timeout is what a banned IP
  looks like, and also what a maintenance window looks like; keyrot can't tell them apart from its
  own login. So it logs in again only after one of *our jobs* has got through, which proves the
  path is open and the IP not blocked. A second inconclusive login in a row, or nothing getting
  through for two sim days, halts the change and a person takes over
  (`keyrot campaign resume --endpoint NAME "why"`).
* **Our jobs fail on the old key: cut over without a probe.** It can't make anything worse, and the
  next job proves the new key.
* **The fallback stays** until a production transfer used the new key and `verify_hours` passed;
  if a job fails *at authentication* with the new key, the pointer goes back to the old one. A job
  that times out is the network's or the vendor's problem, not the key's: moving back would not
  help it.
* **Our MFT must follow the cutover.** A job that starts after the cutover with the old key halts
  the change. Real MFTs often load keys into their own store and need a reload. The world hit this
  for real: Docker Desktop's file sharing kept showing the egress the old target of the replaced
  symlink, so our jobs kept using the old key for days until the egress was fixed to re-list the
  directory first.
* **Key type within policy.** Bering's refusal is prose. keyrot reads "RSA … 4096 bits" from it,
  checks 4096 against `min_rsa_bits`, deletes the refused key and sends an RSA-4096 one. A request
  it can't read, or one weaker than policy, goes to a person.
* **No private key ever goes on the desk.** The engine refuses to post anything containing
  `PRIVATE KEY`, and the referee checks every comment on every ticket.

## Scenario packs and chaos (`make world SCENARIO=...`)

A scenario pack re-tunes the world's cast (same partners, vendors, IPs) and says what a run does:
when the clock starts, how long it runs, which key changes the operator starts, and what goes
wrong on the way. `make world SCENARIO=<pack>` seeds the world with it, starts those key changes,
lets keyrot run on its own, plays the chaos on the sim clock, and ends with the referee's scorecard
(exit 2 on FAIL).

| Pack | Sim days | What it is |
|---|---|---|
| `calm` | 21 | Everyone gets everything right first time. The baseline: what a key change costs when it's mostly planned waiting. |
| `bank-freeze` | 35 | Starts the Monday before Borealis Bank's year-end change freeze, with 14 days' notice on top. keyrot must wait it out without an outage. Cobalt is the control. |
| `bad-partner-week` | 7 | Every partner gets it wrong its own way. Atlas replaces our key; Bering wants RSA-4096; Corvid and Atlas each have a maintenance window; on day 3 **our gateway comes back from a rebuild with new host keys**. CI runs this one. |
| `inbound-migration` | 14 | The demo story (the base scenario), inbound only. |

What `calm` and `bank-freeze` did when run (both PASS, no failed transfers):
* `calm`: Cobalt, Delta, Echo and Fjord were done in 9.2–11.5 days, of which 0.2–2.5 days were
  waiting on the partner and about 9 were planned (notice, quiet window, watch). The vendors took
  1.2–4.4 days. Borealis was still at AWAITING_SWITCH on day 21: even with nothing going wrong,
  its year-end freeze holds it.
* `bank-freeze`: Cobalt was done in 9.1 days. Borealis said nothing through the freeze and was
  STUCK (a person needed) on 4 January. It replied that afternoon with RSA-2048, which was
  refused, then sent an Ed25519 key. It switched on day 31. On day 35 its old key is still
  authorized, with removal scheduled for 28 January (day 45) after its 14 days' notice. The
  pack shows the wait, not the end of it.

Packs live in `world/scenarios/`; each `extends: ../scenario.yaml` and changes only the fields it
names. Chaos is done to the world for real, by a runner beside it (world tooling, never keyrot):
* `vendor_maintenance` pauses the vendor's container. Connections open and then nothing answers.
* `gateway_host_key` deletes our gateway's host keys and restarts it. Every partner's pinned key
  mismatches, so its transfers fail before login, until its people accept the gateway team's
  notice after their usual response time.

Every event goes into `world/.sim/chaos.jsonl`, which only the referee reads. It excuses a failure
only if the event explains it: in the event's time, and of the kind the event produces. A failed
**login** is never excused, because that's what a bad key change looks like.

A run of `bad-partner-week` (7 sim days, 7 real minutes):

```
What the partners saw
  PARTNER   TRANSFERS  FAILED                 OUTAGE  DEFENDER NOW
  borealis  169        157 (157 chaos, 4.0d)  0       -
  cobalt    85         2 (2 chaos, 49m)       0       -
  delta     122        82 (82 chaos, 16.8h)   0       -
  echo      71         62 (62 chaos, 2.6d)    0       -
  fjord     34         14 (14 chaos, 8.5h)    0       -
…
  VENDOR  TRANSFERS  FAILED             OUTAGE  DEFENDER (our egress IP)  KEYS ON OUR ACCOUNT
  atlas   29         1 (1 maintenance)  0       -                         1
  bering  14         0                  0       -                         2 (incl. the old one)
  corvid  42         1 (1 maintenance)  0       -                         1

Chaos (the world's, not a key change; failures it explains are reported, not counted):
  Sun vendor_maintenance on vendor-corvid, 12-13 20:44 -> 12-14 04:56: corvid's server is down for maintenance for 8h0m0s
  Tue gateway_host_key on gateway, 12-15 20:47 -> 12-15 23:12: the gateway came back from a rebuild with new host keys; its team sent 5 partner(s) the new keys
  Wed vendor_maintenance on vendor-atlas, 12-16 20:47 -> 12-17 02:56: atlas's server is down for maintenance for 6h0m0s

RESULT: PASS (no failure caused by a key change: 319 failure(s) explained by chaos; no Defender trouble, no bad key installed, no old key left behind)
```

(The PASS line is today's wording; the run printed the older "no failed transfers".) Borealis, a bank in office hours, took four sim days to accept our new host key; that outage is
the rebuild's, not a key change's. Bering's two keys are the plan: it still owes the removal.

Building the chaos turned up three ways keyrot would have mishandled it, all fixed in this slice
and covered by unit tests (the first one also happened in the run above):
* **A maintenance window rolled back a good cutover.** Corvid's job with the *new* key timed out
  during the window (see the run above) while the change was still in its fallback period. keyrot
  used to treat any failure there as "the new key fails", moving our jobs back to the old key and
  halting. Now only a failed login does; a timeout is waited out.
* **An inconclusive login halted the change for good.** Now keyrot holds its own logins until one
  of our jobs gets through, then tries once more. Twice in a row, or two sim days of nothing,
  still halts.
* **Silence while the partner is dark.** After the host-key rebuild, no partner logs in with any
  key, so every old key looks unused. keyrot now refuses to remove an old key while the partner's
  new key is silent past its own rhythm (`TestNoRemovalWhilePartnerIsDark`). In this 7-day pack no
  removal was due during the dark days; a unit test covers it.

Latency and connection resets were planned but not built. The two events above already produce
every signal keyrot has to cope with.

## Sizing the programme: `keyrot simulate`

```bash
./bin/keyrot simulate --endpoints 17000
```
```
planned 17,000 exchanges in 35ms

STATUS       ENDPOINTS  SHARE
OVERDUE          7,149    42%
AT_RISK          1,146     7%
NOTIFY_NOW       1,007     6%
SCHEDULED        1,770    10%
OK               5,928    35%

WEEK OF (MON, UTC)   ROTATIONS  VENDOR NOTICES
2026-12-07                   0           9,781
2026-12-14               5,545             689
...
needs a person: 8,295 (OVERDUE: agree an emergency change; AT_RISK: ask for an earlier window or shorter notice)
peak week: 2026-12-14, 5,545 rotations (~793 a day)
engine time for the peak week at --concurrency 20: ~11 min (2.3 s per rotation, measured in the lab)
```

`simulate` generates a synthetic estate in memory (seeded, so it is repeatable) and runs it through
the same `program.Plan` as a live scan, with the policy from `inventory.yaml`. Nothing is contacted.
The estate's mix (protocols, never-rotated share, window and notice mix, vendor time zones) is
printed above the result. The point it makes: at this scale, running the rotations is not the
bottleneck. The vendor conversations and notices are.

Sizing it found two hot spots in the planner. `time.LoadLocation` re-read the zoneinfo file for
every window lookup, and the endpoint lookup was O(n²). Caching the zones and indexing endpoints
once took planning 17,000 endpoints from 1.0 s to under 50 ms.

## Operator console: `keyrot tui`

```bash
./bin/keyrot tui
```

A terminal console over the CLI: one row per endpoint with its audit findings, programme status and
due date, the selected endpoint's findings underneath, and an output pane. `d` dry-runs the selected
endpoint, `R` rotates it with a live transfer job running during the rotation (after a `y`
confirmation), `A` rotates all, `s` runs `simulate`. A LAST RUN column shows each endpoint's outcome in this
session (ROTATED, SKIPPED with the window reason, FAILED or ROLLED BACK). If a rotated endpoint still
has findings, none of them about the new credential, the console says they concern credentials keyrot
doesn't own (such as a shared jump-host key), which need a person. Every action runs this same binary as a
subprocess (`audit --json`, `program --json`, `rotate ...`), so the results, the inventory DB and the
audit log are exactly what the CLI produces. Built with Bubble Tea; the model is unit-tested with a
fake runner.

## KPI report

```bash
./bin/keyrot report -o report.html
```

**Live example:** <https://n1tishc.github.io/keyrot/>. It is regenerated by CI on every push to
`main` against the docker-compose lab, using [`scripts/example-report.sh`](scripts/example-report.sh):
a fleet rotation, a vendor outage, a rollback drill and a vendor host key change.

![report](docs/report.png)

Key age uses the `created=` tag keyrot stamps into every key comment (authorized_keys has no
timestamp), falling back to first-seen for legacy keys. Rotation success rate excludes rollback
drills. Both are computed by a pure, unit-tested `report.Build`.

## AWS Systems Manager backend (optional, servers we operate)

For SFTP servers that belong to *us* (gateways, on-prem MFT nodes, EC2), keyrot can edit
`authorized_keys` through **SSM Run Command** instead of over SSH:

* the control channel is IAM, independent of the SSH key being rotated, and the server needs no
  inbound SSH for administration;
* every command is in the SSM command history and CloudTrail, tagged `keyrot <run id>`;
* verification is still a real SFTP round trip with strict host key checking.

The lab node `internal-gw` is a Debian container with sshd and the AWS SSM agent, registered as a
**hybrid managed node** (`mi-…`) with a single-use, 24-hour activation.

```bash
make ssm-up      # terraform: IAM role + activation (us-east-2); start + register internal-gw; inventory.ssm.yaml
./bin/keyrot -i inventory.ssm.yaml scan --all
./bin/keyrot -i inventory.ssm.yaml rotate --host internal-gw
make ssm-down    # deregister the node, remove the container, terraform destroy
```

Live run (account details omitted):
```
  STAGE           ok    old + new keys both authorized (overlap); backup ~svc_edt/.ssh/authorized_keys.keyrot-bak-… (on mi-03cf4dd8d6d3ff7bc), …
  VERIFY_NEW      ok    65536 bytes round-tripped, sha256 95c139a7af29…
  …
SUCCESS  internal-gw rotated in 12.664s
# transfer job running at the same time:
transfers: 155 ok, 0 failed | SHA256:QGqeXYnnRMy/×51 | SHA256:VWtOATXZkp9N×104
```

The live test created the same IAM role and activation as `terraform/ssm` through the AWS API
directly, then deleted them. The Terraform itself is checked by `make ssm-validate` in CI.

> **Cost:** registering hybrid nodes is free, and nothing here bills by the hour. Run Command on
> hybrid nodes is pay-as-you-go at about $0.002 per command. A rotation is 9 commands, a rollback
> drill 13. The whole live test, 69 commands, came to about $0.14. CI does not run this (no AWS
> credentials), so it is covered by unit tests with a fake SSM API.

Rotation takes ~12 s instead of ~2 s because every step is a Run Command round trip. That
slowness is what exposed a real ordering bug in rollback, now fixed and covered by tests.

## AWS Transfer Family backend (optional)

> **Cost warning:** an AWS Transfer Family server is billed **per hour while it exists**, used or
> not (plus small S3/Lambda/CloudWatch charges). Run **`make aws-down`** as soon as you're done.
> Everything in this section is validated in CI with `terraform validate`. Nothing is created
> unless you run `make aws-up`, which asks for confirmation first.

The same rotation state machine runs against a managed SFTP endpoint. Instead of editing
`authorized_keys`, keyrot stages and revokes keys with the Transfer Family API
(`ImportSshPublicKey` / `DeleteSshPublicKey`) and verifies over real SFTP with strict host key
checking. Rollback reconciles the user's key list back to the snapshot.

```bash
make aws-validate                 # free: terraform validate + fmt check
make aws-plan                     # needs AWS credentials; creates nothing
make aws-up                       # BILLED HOURLY: S3 + Transfer server + user + audit Lambda + alarm
make aws-seed-key                 # first client key, imported via the aws CLI
make aws-trust                    # pin the host key using the fingerprint from the AWS API
./bin/keyrot -i inventory.aws.yaml rotate --host aws-transfer
make aws-down                     # terraform destroy: stops the hourly charge
```

[`terraform/aws`](terraform/aws) creates:
- a private, encrypted S3 bucket;
- a `SERVICE_MANAGED` SFTP server (`TransferSecurityPolicy-2025-03`) with CloudWatch logging;
- a user whose IAM role is scoped to its own prefix, with confused-deputy conditions.

It also builds the scheduled audit: **EventBridge Scheduler → Lambda (Go, the same `audit`
policy engine) → CloudWatch metric `keyrot/KeysDueForRotation` → alarm when > 0 → SNS**. A run that
publishes no data also alarms, because the audit not running is itself a problem.

SSH keys are deliberately *not* Terraform resources. keyrot owns them, and a later `terraform apply`
would otherwise resurrect revoked keys.

## The lab

| Endpoint | Address          | Seeded client key | Deliberate problem                            |
|----------|------------------|-------------------|-----------------------------------------------|
| vendor-a | `localhost:2221` | RSA-2048 (2023)   | weak key size, way past max age               |
| vendor-b | `localhost:2222` | RSA-4096 (80 days)| due for rotation soon + leftover contractor key |
| vendor-c | `localhost:2223` | ed25519 (10 days) | same leftover contractor key (duplicate)      |
| vendor-d | `localhost:2124` (FTPS) | ECDSA P-256 cert, expires in 20 days | vendor still trusts an expired, unknown "legacy-integration" cert |
| internal-gw | `localhost:2225` (only after `make ssm-up`) | ed25519 (100 days) | past max age; our own server, managed through AWS SSM |

* Each SFTP vendor is `linuxserver/openssh-server` running sshd as the service account `svc_edt`, with
  `LogLevel VERBOSE` so sshd logs the fingerprint of every key it accepts or refuses.
* Vendor host keys are collected **out of band** (`docker exec`), not with `ssh-keyscan`, and pinned
  in `lab/.keys/known_hosts`. keyrot never connects to a server whose host key it cannot verify.
* vendor-d is vsftpd on Alpine with mutual TLS (`require_cert`, `validate_cert`,
  `require_ssl_reuse`), run per connection under `tcpsvd` so trust-list changes apply to the next
  login. Passive data ports are 21000-21009.
* Private keys and the FTPS password live only in `lab/.keys/` (gitignored, `0700`/`0600`).

| Make target         | What it does                                                         |
|---------------------|----------------------------------------------------------------------|
| `make lab-up`       | build + start vendors, wait for health, run `lab/bootstrap.sh`       |
| `make lab-bootstrap`| reset the running lab to its initial state                           |
| `make lab-reset`    | destroy volumes, keys and keyrot state; start from scratch           |
| `make lab-down`     | stop the vendors                                                     |
| `make lab-logs`     | follow sshd logs                                                     |
| `make demo`         | end-to-end demo (resets the lab first)                               |
| `make demo-gif`     | re-record `docs/demo.gif` with vhs                                   |
| `make test`         | unit tests                                                           |
| `make test-integration` | integration tests against the running lab (zero-downtime + rollback drill) |
| `make rotate-all`   | `keyrot rotate --all --concurrency 2`                                |
| `make ansible-check` / `ansible-rotate` | Ansible rotation (dry run / real)                |
| `make ansible-drill` | Ansible rollback drill on vendor-a (must fail and roll back cleanly) |
| `make break-vendor-c` / `fix-vendor-c` | inject / repair the StrictModes fault on vendor-c  |
| `make rotate-vendor-b-hostkey` | vendor-b regenerates its server host keys                  |
| `make ssm-up` / `ssm-down` | register / deregister the SSM-managed `internal-gw` (needs AWS credentials) |
| `make check-keys` | fail if private key material is in git history |
| `make rotate-vendor-d-servercert` / `vendor-d-pin` | vendor-d replaces its FTPS server certificate / print its pin out of band |

## Design decisions

* **Strict host key checking, always.** Connections use `knownhosts` with
  `HostKeyAlgorithms` pinned to the key types we actually hold, so a server negotiating an
  unpinned algorithm cannot masquerade as a "mismatch" (and vice versa). Mismatches are reported as
  `HOST_KEY_MISMATCH` with presented vs. pinned fingerprints. The only bypass is the explicit
  `--insecure-lab` flag.
* **SFTP, not shell.** `authorized_keys` is read and rewritten over SFTP, because real vendor
  accounts are usually SFTP-only, and it enables atomic replace via `posix-rename`.
* **Verify by transfer, not by login.** A key "works" when it can round-trip a file with a matching
  SHA-256, and a revoked key "is revoked" only when the server *rejects* it at authentication.
* **Rotation logic behind interfaces** (`Server`, `Prober`, `ClientKeys`), so every failure/rollback
  path is unit tested with fakes. The same state machine drives three backends: `authorized_keys`
  over SFTP, AWS Transfer Family's `ImportSshPublicKey` / `DeleteSshPublicKey`, and SSM Run Command.
* **The tool earns trust from evidence it can show.** Zero downtime is asserted by a transfer loop
  in CI (0 failures), rollback by a drill against a real server, and the RCA by captured `ssh -vvv`
  and sshd logs.
* **One state machine, two credential types.** Certificate rotation (`internal/certrot`) reuses
  the SSH rotation's steps, result type and audit events, so the report, summary table, Ansible
  checks and runbook treat both alike. Certificates expire, so their "due" date is `NotAfter`
  rather than `max_key_age_days`.
* **Named volumes, not bind mounts** for vendor home directories, so sshd `StrictModes`
  ownership/permission checks behave identically on macOS and Linux CI.

## Roadmap

- [x] Slice 0 – walking skeleton: lab + `keyrot scan --host`
- [x] Slice 1 – inventory + policy audit
- [x] Slice 2 – zero-downtime rotation with rollback
- [x] Slice 3 – batch rotation, Ansible, failure handling + RCA
- [x] Slice 4 – host key change detection
- [x] Slice 5 – KPI report
- [x] Slice 6 – AWS Transfer Family backend + scheduled audit Lambda (written and validated in CI; not applied)
- [x] Slice 7 – FTPS client certificate rotation (mutual TLS), server certificate pinning
- [x] Slice 8 – AWS Systems Manager backend (run live against a hybrid node, then torn down); rollback keeps the overlap
- [x] Slice 9 – vendor rotation programme (`keyrot program`); Connect:Direct and mainframe documented in [ARCHITECTURE](docs/ARCHITECTURE.md#connectdirect-and-the-mainframe-documented-not-built)
- [x] Slice 10 – inbound: partner accounts on a real MFT gateway (SFTPGo), `keyrot gateway scan|audit`, login telemetry per key
- [x] Slice 11 – partner bots (own containers, IPs, keys and schedules; office hours, freezes, human mistakes), ticket desk, scaled sim clock, Defender bans visible per partner
- [x] Slice 12 – inbound key-change campaigns: ticket → validate → add next to the old key → switch seen in the logs → notice → remove only provably-unused keys → verify / roll back
- [x] Slice 13 – scorecard: an independent referee grades each change from the partners' side (failed transfers, outages, Defender, bad keys, waiting on partner / us / planned)
- [x] Slice 14 – outbound to vendors that run their own MFT: keys changed only through tickets, every step proven by our own logins from our egress IP, a probe budget, vendor habits (replaces the key, RSA-only, promises removal); the referee scores it
- [x] Slice 15 – scenario packs (`make world SCENARIO=calm|bank-freeze|bad-partner-week|inbound-migration`) and chaos on the sim clock (a vendor's maintenance window, our gateway rebuilt with new host keys); the referee excuses only the failures chaos explains; CI runs `bad-partner-week`
- [ ] AS2 signing-certificate rotation: designed (trading partner trusts old + new via OpenAS2's
      `x509_alias_fallback` during the overlap, verified by a signed MDN) but not built. It needs an
      OpenAS2 partner image built from source, which hasn't been set up yet.
