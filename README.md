# keyrot

[![ci](https://github.com/n1tishc/keyrot/actions/workflows/ci.yml/badge.svg)](https://github.com/n1tishc/keyrot/actions/workflows/ci.yml)

**SSH key lifecycle automation for enterprise secure file transfer.**

Enterprise file-transfer (EDT) platforms authenticate to dozens of external vendor SFTP endpoints
with SSH keys. Those keys sprawl. Nobody knows which keys are on which vendor, weak RSA-2048 keys
live for years, and departed contractors' keys stay authorized. The same key gets reused across vendors.
Rotation gets postponed because a botched swap breaks a nightly payment or claims feed.

`keyrot` is a Go CLI that automates the whole lifecycle against a local lab of three vendor SFTP
servers: **inventory → audit → zero-downtime rotation → verification → reporting**.

![demo](docs/demo.gif)

## 60-second demo

Requirements: Go 1.27+, Docker with Compose v2, `ssh-keygen`, `make`. For the Ansible path you also
need `ansible-core` and `ansible-galaxy collection install ansible.posix`.

```bash
make lab-up    # 3 vendor SFTP containers, deliberately messy key estate, pinned host keys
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
  isolation, summary table. Includes an **Ansible** playbook doing the same with `--check` support.
* **Host key change detection**: fails closed on `HOST_KEY_MISMATCH`. Explicit, audited
  `hostkey accept` only after out-of-band confirmation.
* **Audit trail**: every state-changing step is appended to a JSONL log (fsync per event).
* **KPI report**: one static HTML page with key age buckets, keys due, violations by type, rotation
  success rate, mean rotation time and last rotation per vendor.
* **Docs**: [ARCHITECTURE](docs/ARCHITECTURE.md) (state machine, overlap, rollback, threat model) and
  [RUNBOOK](docs/RUNBOOK.md) (procedure, vendor checklist, troubleshooting, a real RCA).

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
  subgraph vendors["Vendor SFTP endpoints"]
    A["vendor-a"]
    B["vendor-b"]
    C["vendor-c"]
  end
  K -- "SSH/SFTP, strict known_hosts" --> A & B & C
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

Any failure after PREFLIGHT rolls back automatically (restore `authorized_keys` byte-for-byte, repoint
the client, discard the new key, re-verify the old key). Rehearse it against a live server:

```bash
./bin/keyrot rotate --host vendor-b --drill-fail-at VERIFY_REVOKED
#  VERIFY_REVOKED  FAIL  injected failure (rollback drill) after VERIFY_REVOKED completed
#  ROLLBACK        ok    authorized_keys restored; client key pointer restored; new key discarded; old key verified (auth + transfer)
```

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

* Each vendor is `linuxserver/openssh-server` running sshd as the service account `svc_edt`, with
  `LogLevel VERBOSE` so sshd logs the fingerprint of every key it accepts or refuses.
* Vendor host keys are collected **out of band** (`docker exec`), not with `ssh-keyscan`, and pinned
  in `lab/.keys/known_hosts`. keyrot never connects to a server whose host key it cannot verify.
* Private keys live only in `lab/.keys/` (gitignored, `0700`/`0600`).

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
| `make break-vendor-c` / `fix-vendor-c` | inject / repair the StrictModes fault on vendor-c  |
| `make rotate-vendor-b-hostkey` | vendor-b regenerates its server host keys                  |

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
  path is unit tested with fakes. The same state machine drives both backends: `authorized_keys`
  over SFTP, and AWS Transfer Family's `ImportSshPublicKey` / `DeleteSshPublicKey`.
* **The tool earns trust from evidence it can show.** Zero downtime is asserted by a transfer loop
  in CI (0 failures), rollback by a drill against a real server, and the RCA by captured `ssh -vvv`
  and sshd logs.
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
