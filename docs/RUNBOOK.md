# keyrot runbook

Operational procedures for rotating the SSH client keys our file-transfer platform uses to
authenticate to external vendor SFTP endpoints, and for diagnosing what goes wrong.

- [Standard rotation procedure](#standard-rotation-procedure)
- [Vendor coordination checklist](#vendor-coordination-checklist)
- [Troubleshooting](#troubleshooting)
- [Vendor announces host key change](#vendor-announces-host-key-change)
- [RCA: vendor-c authentication failure (StrictModes)](#rca-vendor-c-auth-failure)

---

## Standard rotation procedure

1. **Audit first.**
   ```bash
   keyrot audit            # exit 2 = violations; read the table
   ```
   Note `ROTATION_DUE` / `KEY_TOO_OLD` endpoints and anything `SCAN_FAILED`. Fix scan failures before
   rotating (see [Troubleshooting](#troubleshooting)). keyrot will refuse to rotate a broken endpoint anyway.

2. **Dry run** (read-only: opens the control session, checks permissions, runs a baseline transfer,
   prints the plan):
   ```bash
   keyrot rotate --host vendor-a --dry-run
   ```

3. **Rotate** inside the vendor's agreed window (keyrot enforces `rotation_window`; `--force` only with
   change-management approval):
   ```bash
   keyrot rotate --host vendor-a --account svc_edt     # one endpoint
   keyrot rotate --all --concurrency 2                 # fleet; failures are isolated per endpoint
   ```
   Ansible equivalent: `make ansible-check` then `make ansible-rotate`.

4. **Read the result.**
   * `SUCCESS`: old key revoked *and verified rejected*; new key verified by an SFTP round trip.
   * `FAILED … rolled back`: the original `authorized_keys` and client key are restored and the old key
     re-verified. Production is in its pre-change state. Investigate at leisure.
   * `FAILED … no changes made`: failed in PREFLIGHT, nothing was modified.
   * `FAILED … ROLLBACK FAILED`: **page the on-call.** Restore manually from the backup path printed
     (`~/.ssh/authorized_keys.keyrot-bak-<run>` on the vendor, `.keyrot/backups/<endpoint>/<run>.authorized_keys` locally).
   * `SKIPPED`: outside the rotation window.

5. **Confirm** with `keyrot audit` (the endpoint's `ROTATION_DUE`/`WEAK_*` findings should be gone)
   and check the audit trail:
   ```bash
   jq -c 'select(.host=="vendor-a") | {ts,action,result}' .keyrot/audit.log.jsonl | tail
   ```
   Then check it without keyrot: send one file with plain OpenSSH and the new key, and have the
   vendor confirm it arrived (or watch the first scheduled job after the change):
   ```bash
   sftp -P 2221 -i lab/.keys/vendor-a.current -o IdentitiesOnly=yes -o IdentityAgent=none \
     -o UserKnownHostsFile=lab/.keys/known_hosts svc_edt@localhost <<< 'put file.csv upload/'
   ```
   In the fleet lab, `make prove-delivery FLEET_HOST=fleet-NN` does this end to end: rotate, upload
   with `sftp`, compare the SHA-256 inside the container, find the new key in the vendor's sshd log,
   and confirm the old key gets `Permission denied`.

6. **Housekeeping.** Remote backups (`authorized_keys.keyrot-bak-*`) are kept for the change's
   retention period, then removed.

### FTPS client certificates

Same commands (`keyrot rotate --host vendor-d`); the differences an operator should know:

* The vendor's trust list is changed through the endpoint's `trust_exchange` hook. If that is a
  vendor API, check its credentials *before* the window (`<hook> get` must work: `keyrot scan`
  calls it). If the vendor only accepts certificates by email or portal, agree the change window
  and have their engineer on the call: STAGE and REVOKE are the two moments they must act.
* Rotate when `CERT_EXPIRING` appears (`cert_expiry_warning_days`, default 30), not on the last
  day. An expired certificate fails the baseline check and can no longer be rotated with overlap.
* `FAILED … rolled back` restores the vendor's trust list from `.keyrot/backups/<endpoint>-trust-<run>.pem`
  through the same hook. If the hook itself is down, hand that file to the vendor.
* `UNKNOWN_KEY` / `CERT_EXPIRED` for certificates we don't own: ask the vendor to remove them.
  keyrot deliberately leaves other entries in their trust list alone.

### Rollback drill (quarterly)

```bash
keyrot rotate --host vendor-b --force --drill-fail-at VERIFY_REVOKED
```
Expected: `ROLLBACK ok … old key verified`. This proves the restore path works on a real server after
the old key has really been revoked.

---

## Running the rotation programme (weekly)

Rotation at fleet scale is mostly coordination: every vendor has a change calendar, a notice
period and a contact. `keyrot program` turns the inventory into that schedule.

```bash
keyrot program --notices notices/ --ics rotations.ics --from "EDT platform team <edt-platform@example.com>"
```
```
STATUS      ENDPOINT  VENDOR           CREDENTIAL          DUE        PLANNED (UTC)    NOTIFY BY  NOTICE
OVERDUE     vendor-a  Acme Freight     ssh key             Wed 08-30  Wed 12-09 18:00  Wed 12-02  7d
AT_RISK     vendor-b  Borealis Bank    ssh key             Sat 12-12  Sat 12-19 08:00  Sat 12-05  14d
NOTIFY_NOW  vendor-d  Delta Logistics  client certificate  Tue 12-22  Wed 12-09 18:00  Wed 12-02  7d
OK          vendor-c  Cobalt Health    ssh key             Sat 02-20  Sat 02-06 00:00  Sat 01-30  7d
```

Every Monday:
1. **OVERDUE**: past due *today*. Agree an emergency change with the vendor and run
   `keyrot rotate --host <name> --force` with the change reference. Record why it lapsed.
2. **AT_RISK**: the first window that respects the vendor's notice period falls after the due
   date. Ask the vendor for an earlier window or a shorter notice *now*, while there is still time.
   In the lab, Borealis Bank needs 14 days' notice and only allows weekend nights.
3. **NOTIFY_NOW**: send the drafted notice from `notices/<endpoint>.txt` (it holds fingerprints
   only, never key material). The draft is recorded as `PROGRAM_NOTICE_DRAFTED` in the audit log.
4. Import `rotations.ics` into the team calendar. Every rotation has a reminder at its notify-by time.
5. **UNREACHABLE**: fix the scan first (see Troubleshooting). An endpoint that can't be scanned
   can't be scheduled.

`notice_days` per endpoint overrides `policy.vendor_notice_days`. The plan targets the first
window inside the warning horizon (`rotation_due_warning_days` for keys, `cert_expiry_warning_days`
for certificates) that the notice period allows.

## Vendor coordination checklist

Most vendors don't let us edit `authorized_keys` ourselves. They want the new public key emailed or
uploaded to a portal. The overlap pattern is the same either way, with the vendor doing STAGE and REVOKE:

- [ ] **Notify** the vendor contact in `inventory.yaml` ≥ 10 business days ahead: what (SSH client key
      rotation for account `svc_edt`), why (policy: max 90 days / algorithm upgrade), when.
- [ ] **Schedule** inside their change window. Record it as `rotation_window` in the inventory.
- [ ] **Send the new PUBLIC key** (never the private key) plus its SHA256 fingerprint over the agreed
      channel. Ask them to **add** it, **not replace** the existing one.
- [ ] **Stage confirmation:** vendor confirms the key is added. Run the VERIFY_NEW equivalent:
      `keyrot transfer --host <name>` with the new key.
- [ ] **Cut over** our jobs to the new key. Watch one real scheduled transfer succeed.
- [ ] **Vendor confirms revocation** of the old key (send its fingerprint so they remove the right one).
- [ ] **Verify revocation**: old key must be *rejected* (`ssh -i old_key …` → `Permission denied`).
- [ ] **Close** the change: attach the JSONL audit entries.

---

## Troubleshooting

Start with the `error_kind` keyrot reports; it says which layer failed.

| error_kind | Layer | Meaning |
|---|---|---|
| `UNREACHABLE` / `TIMEOUT` | network | TCP never connected or handshake stalled |
| `HOST_KEY_MISMATCH` | transport | server presented a host key that doesn't match `known_hosts` |
| `HOST_KEY_UNKNOWN` | transport | no pinned host key for this endpoint |
| `AUTH_FAILED` | user auth | server rejected our client key |
| `INSECURE_PERMISSIONS` | server config | `~`, `~/.ssh` or `authorized_keys` is group/world-writable |
| `SERVER_CERT_MISMATCH` | TLS (FTPS) | server certificate's key doesn't match `tls_pins` (treat like `HOST_KEY_MISMATCH`) |
| `SERVER_CERT_UNKNOWN` | TLS (FTPS) | no pin for this endpoint |

### Connectivity / firewall (`UNREACHABLE`, `TIMEOUT`)
```bash
nc -vz <host> <port>                 # does TCP connect at all?
ssh -vvv -p <port> svc_edt@<host>    # stalls before "SSH2_MSG_KEXINIT"? -> middlebox / wrong service
```
* *Connection refused*: nothing listening (vendor service down, wrong port).
* *Timeout*: packets dropped. Usually the vendor's firewall allow-list lacks our egress IP (common after
  we change NAT/egress). Send them our egress IPs.
* Connects but no `SSH-2.0-` banner: a proxy or IPS in the path, or not an SSH service.

### Authentication failures (`AUTH_FAILED`)
The client can only see *that* the server declined the key (`receive packet: type 51`), never *why*.
The why is in the **server's** sshd log, so ask the vendor for it with the exact timestamp and our
key fingerprint. Common causes:

| sshd log line | Cause | Fix |
|---|---|---|
| `Authentication refused: bad ownership or modes for directory …` | StrictModes: `~` or `~/.ssh` group/world-writable or wrong owner | `chmod 700 ~/.ssh; chmod go-w ~` (see [RCA](#rca-vendor-c-auth-failure)) |
| `Authentication refused: bad ownership or modes for file …/authorized_keys` | same, for the file | `chmod 600 ~/.ssh/authorized_keys` |
| `Failed publickey … SHA256:X` (no "refused") | key X is not in the file sshd reads | check `AuthorizedKeysFile` (vendors often use a central `/etc/ssh/authorized_keys/%u`) |
| `userauth_pubkey: key type ssh-rsa not in PubkeyAcceptedAlgorithms` | algorithm disabled server-side | rotate to ed25519 / rsa-sha2-* |
| `User svc_edt not allowed because …` | `AllowUsers`/`DenyGroups`, account locked/expired | vendor account admin |
| `User svc_edt not allowed because account is locked` | password field starts with `!` (`passwd -l`) and sshd runs without PAM; it then refuses **key** logins too | `usermod -p '*' svc_edt` (no usable password, not locked). Hit for real while building the SSM lab node. |

Client side, confirm *which* key we offered and whether it was accepted:
```bash
ssh -vvv -i lab/.keys/vendor-c.current -o IdentitiesOnly=yes -p 2223 \
    -o UserKnownHostsFile=lab/.keys/known_hosts svc_edt@localhost true 2>&1 \
  | grep -E 'Offering|Server accepts|type 51|type 60|Authentications that can continue'
```
`Server accepts key` / `type 60` (PK_OK) = key is authorized; `type 51` right after `Offering` = rejected.

### Permission errors (`INSECURE_PERMISSIONS`, SFTP `permission denied`)
* `INSECURE_PERMISSIONS` from preflight: fix the mode shown. keyrot refuses to touch keys on such an account.
* `PREFLIGHT … baseline transfer … permission denied`: the account can log in but not write to its
  upload directory, so the endpoint is already broken for real transfers. Not a key problem. keyrot made no
  changes. Vendor must fix the upload directory permissions/quota.

### FTPS: client certificate rejected (`AUTH_FAILED`, TLS alert)
With mutual TLS the server refuses our certificate *inside the TLS handshake*, so the client sees a
TLS alert, not an FTP reply: `remote error: tls: certificate required`, `bad certificate`,
`unknown certificate authority`, or (TLS 1.2) `handshake failure`. `530 Login incorrect` instead
means the certificate passed and the **password** was refused.

```bash
./lab/vendor-ops.sh vendor-d get | openssl crl2pkcs7 -nocrl -certfile /dev/stdin | openssl pkcs7 -print_certs -noout
openssl x509 -in lab/.keys/vendor-d.current/cert.pem -noout -subject -dates -ext subjectKeyIdentifier
# what the server says it trusts (the subjects of its trust list) and any TLS alert it sends us:
openssl s_client -starttls ftp -connect localhost:2124 -cert lab/.keys/vendor-d.current/cert.pem \
        -key lab/.keys/vendor-d.current/key.pem </dev/null 2>&1 \
  | sed -n -e '/Acceptable client certificate CA names/,/Requested Signature/p' -e '/alert/p'
```
(Tested with OpenSSL 3.5 and 4.1. `Verify return code: 18` in the full `s_client` output is about
the *server's* self-signed certificate, which keyrot pins, so it's expected.)
* Our certificate not in their list → the vendor never installed it, or a previous change was
  reverted on their side (`keyrot scan --host vendor-d` shows the list).
* Expired (`notAfter` in the past): rotate, see `CERT_EXPIRING` in `keyrot audit` to never get here.
* In the list but still rejected: see the [RCA](#rca-ftps-new-certificate-rejected-during-overlap).
* Every customer of the vendor failing at once, `500 OOPS: SSL: could not load verify file`: their
  trust file is empty or unreadable. That's their outage, not ours.

### SSM backend (`backend: ssm`)
| Symptom | Cause | Fix |
|---|---|---|
| `AccessDeniedException … explicit deny in a service control policy` | an AWS Organizations SCP blocks SSM in that region (region allow-lists are common) | use an allowed region; ask the cloud platform team |
| `InvalidInstanceId` | node not registered, offline, or agent stopped | `aws ssm describe-instance-information`; check `PingStatus`; restart `amazon-ssm-agent` |
| `ssm command Failed (exit 3): no such user` | the account doesn't exist on that node | check `account` in the inventory |
| `ssm command TimedOut` / `context deadline exceeded` | agent busy or the node lost connectivity to SSM endpoints | check node egress to `ssm.*`, `ssmmessages.*`, `ec2messages.*` |
| PREFLIGHT ok, baseline transfer `AUTH_FAILED` | SSM worked (IAM path), SSH didn't: a node-side SSH problem | read the node's sshd log (e.g. the locked-account case above) |

Every command keyrot sends carries the comment `keyrot <run id>`, so the SSM console's command
history lines up with `.keyrot/audit.log.jsonl`.

### Host key mismatch (`HOST_KEY_MISMATCH`)
**Never "just accept" it.** keyrot fails closed and sends no credentials. Either the vendor rotated
their host key (planned), or something is intercepting the connection. Follow
[Vendor announces host key change](#vendor-announces-host-key-change), and treat an *unannounced*
change as a security incident until the vendor confirms it.

---

## Vendor announces host key change

A vendor's **host key** is what proves we're talking to the vendor. If it changes and we accept the new
one blindly, anyone who can intercept our traffic (DNS hijack, compromised network path, rogue
proxy) receives our files and can relay our authentication. So host key changes are accepted only
after the new fingerprint is confirmed **out of band**.

**Planned change (vendor notifies us first):**

1. Get the new fingerprint(s) from the vendor through a channel the attacker can't control: their
   portal, a signed email, or a phone call to a known number. Record the change ticket.
2. Tell the transfer schedulers which endpoint is affected. Jobs **will fail closed** from the moment the
   vendor switches until step 4. This is intended.
3. After the vendor's switch, look at what the server presents (this trusts nothing):
   ```
   $ keyrot hostkey show --host vendor-b
   SOURCE       TYPE                 FINGERPRINT                                         STATUS
   server       ssh-ed25519          SHA256:GVw80EFt7xMhhQsN1Gb/L71nFOoqnee4Pz9xLAKsMk8  CHANGED (pin differs)
   server       ecdsa-sha2-nistp256  SHA256:s5ksY+YSB+mQxAEsGE7k6hIKfo4TeNEV3KTQhm6Wo4M  CHANGED (pin differs)
   known_hosts  ssh-ed25519          SHA256:9yQNIGn3qfC83EU93Ilw9P4tlewIO4GgPJ7BcemrWd8  NOT presented by server
   …
   Host key changed. Do NOT accept until Borealis Bank confirms the new fingerprint out of band.
   ```
4. **Compare character by character** with what the vendor sent. If it matches:
   ```
   $ keyrot hostkey accept --host vendor-b --fingerprint SHA256:GVw80EFt7xMhhQsN1Gb/L71nFOoqnee4Pz9xLAKsMk8 --ticket CHG-1042
   Pinned ssh-ed25519 SHA256:GVw80EFt… for vendor-b (localhost:2222)
     replaced 3 previous pin(s); backup: lab/.keys/known_hosts.bak-20261201T205410Z
     audit: HOST_KEY_ACCEPTED by ops-oncall ticket CHG-1042
   ```
   `accept` re-fetches the keys and refuses unless the server *currently presents* exactly that
   fingerprint (`HOST_KEY_ACCEPT_REFUSED` is logged otherwise). It pins **only** the confirmed key type.
   The other types the server offers were not confirmed, so they are not trusted.
5. `keyrot scan --host vendor-b`, then watch the next scheduled transfer succeed.

**Unplanned change (`HOST_KEY_MISMATCH` with no notice):**

1. Do not accept. The endpoint stays failed closed (that's the point).
2. Check the audit log `HOST_KEY_MISMATCH` events: since when, which fingerprint presented, from
   which address. Check whether other vendors show it at the same time (pointing to *our* network path).
3. Contact the vendor through the inventory contact. Ask if they rebuilt or migrated the server.
4. Only on their confirmation, follow steps 3-5 above. If they did **not** change it, escalate to
   security as a suspected interception. Keep the evidence (`hostkey show` output, audit log, `ssh -vvv`).

**Lab exercise:** `make rotate-vendor-b-hostkey` regenerates vendor-b's host keys and prints the new
fingerprints "as the vendor would send them".

---

## Our gateway's host key changed (every partner fails at once)

The same problem, the other way round: now **we** are the server whose host key the partners pinned.
It happens when the gateway is rebuilt or restored without its host keys (a new image, a DR restore,
a new node behind the load balancer). Every partner's client refuses us before it logs in, so:
* the gateway's log shows **nothing**: no failed logins, because none were attempted, and no
  Defender score;
* partners call, mail or open tickets, and some say nothing at all;
* `keyrot campaign status` shows inbound changes holding with "the partner itself has gone quiet".
  That hold is deliberate: an old key's silence proves nothing while nothing gets through.

**Prevent it:** back up the host keys with the gateway's configuration and restore them with it.
Put a host-key check in the gateway's change checklist: compare the fingerprint it presents after
the change with the one before (`ssh-keyscan -p 2400 127.0.0.1 | ssh-keygen -lf -`).

**If it has happened:**
1. Is it ours? Compare what the gateway presents with the fingerprints in the onboarding pack we
   gave the partners. If they differ and nobody rebuilt the gateway, treat it as an incident: the
   partners' clients are right to refuse.
2. If the old host keys are in a backup, **put them back** and restart. That fixes every partner
   at once, with nothing for them to do. It is the only fix that doesn't depend on 50 partners'
   change calendars.
3. If they are lost, send every partner the new fingerprints through the channel they trust for us
   (the onboarding contact, by phone for banks), and log a ticket per partner. Expect each to take
   its usual response time, longer for a bank in a freeze. Their transfers stay down until then.
4. Don't pause the key-change campaigns: keyrot already holds removals for partners that went dark,
   and resumes on its own once they log in again. Do not resume a removal by hand while a partner
   is still dark.
5. Afterwards, compare the partners' outage times with the time each accepted the new key. That
   difference is what restoring the keys (step 2) would have saved.

**World exercise:** `make world SCENARIO=bad-partner-week` rebuilds the gateway with new host keys on
sim day 3. The referee reports the partners' failures as chaos (`gateway_host_key`) and counts any
failed *login* in that time against the key changes.

## A vendor's maintenance window

Our jobs to the vendor time out, and keyrot's verification logins are inconclusive. keyrot stops
logging in to that vendor until one of our jobs gets through again, then carries on. It halts only
if a second login is inconclusive, or nothing gets through for two sim days; then it's no longer
maintenance. Ask the vendor about the window or a block on our egress IP, and resume with
`keyrot campaign resume --endpoint NAME "why"`. A timed-out job doesn't spend the probe budget
and doesn't roll back a cutover: only a failed login says anything about our key.

---

<a id="rca-vendor-c-auth-failure"></a>
## RCA: vendor-c authentication failure (StrictModes)

> Lab exercise: fault injected with `make break-vendor-c`. All output below is real, captured from the lab.

### Summary
During a fleet rotation (`keyrot rotate --all`), vendor-c (Cobalt Health) failed at PREFLIGHT with
`AUTH_FAILED`. vendor-a rotated successfully and vendor-b was correctly skipped (outside window). No
changes were made to vendor-c. Root cause: the vendor's `~/.ssh` directory had been made
world-writable (`0777`), so OpenSSH's `StrictModes` refused **every** key for the account, both the
current one and any new one. All key-based transfers to vendor-c were failing, not just rotation.

### Impact
* Rotation of vendor-c blocked. No rollback needed (failure before any modification).
* More importantly, **every scheduled transfer to vendor-c would fail** from the moment the
  permissions changed, because sshd checks modes at each authentication. Existing authenticated
  sessions were unaffected, which can hide the problem for a while.

### Detection
```
SUMMARY
ENDPOINT  STATUS   DURATION  DETAIL
vendor-a  SUCCESS  2.22s     SHA256:JMqUMdQpzTR1… → SHA256:3ug/81iNxsQ7…
vendor-b  SKIPPED  -         outside rotation window (Sat,Sun 02:00-06:00 America/Chicago); now Tue 14:45 CST
vendor-c  FAILED   40ms      at PREFLIGHT [AUTH_FAILED], no changes made
```

### Investigation

**1. Symptom.** keyrot: `svc_edt@localhost:2223: authentication failed: server rejected the key`.
The key had worked the previous day, and its fingerprint matched the one in our inventory.

**2. Client side, `ssh -vvv`.** Was the right key offered, and how did the server respond?
```
debug1: Authenticating to localhost:2223 as 'svc_edt'
debug1: Next authentication method: publickey
debug1: Offering public key: lab/.keys/vendor-c.current ED25519 SHA256:R6RPjoBCJhIxSeF59WDGUv4w451inXThMIWVVTDRU3c explicit
debug3: receive packet: type 51
debug1: Authentications that can continue: publickey,keyboard-interactive
debug1: No more authentication methods to try.
svc_edt@localhost: Permission denied (publickey,keyboard-interactive).
```
* The host key verified against `known_hosts` (no warning), so we're talking to the real vendor-c.
* We offered the **correct** key (fingerprint matches inventory).
* The server answered with **type 51** (`SSH_MSG_USERAUTH_FAILURE`) instead of **type 60**
  (`SSH_MSG_USERAUTH_PK_OK`): it would not even consider the key.
  *The client cannot learn why.* The protocol deliberately reveals nothing, so the next step must be server-side.

**3. Server side, sshd log** (vendor shares it; in the lab: `docker logs keyrot-vendor-c`, with
`LogLevel VERBOSE`):
```
Authentication refused: bad ownership or modes for directory /config/.ssh
Failed publickey for svc_edt from 146.75.126.132 port 51152 ssh2: ED25519 SHA256:R6RPjoBCJhIxSeF59WDGUv4w451inXThMIWVVTDRU3c
Connection closed by authenticating user svc_edt 146.75.126.132 port 51152 [preauth]
```

**4. Confirm.**
```
$ stat -c '%A %a %U:%G %n' /config /config/.ssh /config/.ssh/authorized_keys
drwxr-xr-x 755 svc_edt:users /config
drwxrwxrwx 777 svc_edt:users /config/.ssh
-rw------- 600 svc_edt:users /config/.ssh/authorized_keys
```

### Root cause
With `StrictModes yes` (the OpenSSH default), before reading `authorized_keys` sshd walks the path
from the file up to the user's home directory and refuses to use it if any component is writable by
group or others (or owned by someone other than the user/root). A writable `~/.ssh` means any other
local user could have planted their own key, so sshd treats the file as untrustworthy and ignores it.
`~/.ssh` was `0777`.

*Contributing factor (typical in real incidents):* a recursive `chmod` by vendor staff fixing an
unrelated upload-folder permission problem.

### Resolution
```bash
chmod 700 /config/.ssh        # make fix-vendor-c
keyrot rotate --host vendor-c # → SUCCESS
```
No sshd restart is needed: modes are checked at every authentication.

### Preventive actions
| # | Action | Status |
|---|---|---|
| 1 | **Pre-flight permission check in `keyrot rotate`**: before touching anything, stat `~`, `~/.ssh`, `authorized_keys` over the control session and refuse with `INSECURE_PERMISSIONS` if group/world-writable. Same check in `ansible/rotate.yml`. | done |
| 2 | **`INSECURE_PERMISSIONS` finding in `keyrot audit`**, from the same stat data collected on every scan. | done |
| 3 | **`AUTH_FAILED` remediation hint** in audit/rotate output pointing at StrictModes and this RCA, so the next responder goes straight to the server log. | done |
| 4 | **Baseline transfer in PREFLIGHT**: a pre-existing fault can never be misreported as a rotation failure. | done |
| 5 | Run `keyrot audit` daily from cron/CI (exit 2 alerts): catches vendor-side auth breakage *before* the next transfer window or rotation, not during it. | recommended |
| 6 | Ask vendors to keep upload directories separate from `~/.ssh` (or use `ChrootDirectory` with a dedicated writable subdir), so fixing upload permissions never touches `~/.ssh`. | vendor action |

**Limits of the permission check (worth knowing):** while StrictModes is on, a *new* connection to a
broken account fails authentication, so audit sees `AUTH_FAILED` rather than the mode itself. The mode
check fires when keyrot already holds an authenticated session (rotation's control session, or
Ansible's ControlPersist connection, which is exactly how `make ansible-rotate` caught `0777` on
vendor-c in testing). It also fires when a vendor runs `StrictModes no`, where a writable `~/.ssh` is a
*security* hole (anyone in the group can add a key) rather than an outage.

### Lessons
* For key auth failures, the **client log tells you which key and that it was refused; only the server
  log tells you why.** Get the vendor's sshd log early, with the timestamp and key fingerprint.
* An authenticated session surviving a breaking change is both a trap (things look fine until the next
  connection) and a tool (keyrot's rollback relies on it).
* A container/host restart may "fix" this silently (the lab image re-applies `chmod 700` at start),
  hiding the root cause. Capture evidence before restarting anything.

---

## RCA: FTPS new certificate rejected during overlap

> Found while building the FTPS backend. keyrot's rollback drill caught it before it could reach a
> real vendor. All output below is real, captured from the lab.

### Summary
The **second** FTPS rotation of vendor-d failed at VERIFY_NEW: the vendor's server rejected the
brand-new certificate with TLS alert `unknown certificate authority`, although the read-back proved
it was in the vendor's trust list. keyrot rolled back automatically. The first rotation had
succeeded. Root cause: the vendor's TLS stack (OpenSSL) finds a self-signed trust anchor **by
subject name**. Both of our certificates had the same subject and no Authority Key Identifier, so
OpenSSL matched the new certificate against the *older* one and failed.

### Impact
* None in production: caught in the lab, rollback restored the trust list byte for byte and the
  old certificate was re-verified with a real transfer.
* Had it shipped: the *first* rotation of every vendor would have worked, and every later one would
  fail. A slow-burning bug like that tends to surface a year later, during an expiry-driven rotation.

### Detection
```
  STAGE           ok    partner trusts old + new (overlap); backup .keyrot/backups/vendor-d-trust-20261202T165814Z-be4b8a.pem
  VERIFY_NEW      FAIL  new certificate transfer check: authentication failed: server rejected the key:
                        client certificate rejected by server (remote error: tls: unknown certificate authority)
  ROLLBACK        ok    partner trust list restored; new certificate discarded; old certificate verified (…)
```

### Investigation
1. **Was the certificate actually installed?** Yes: STAGE's read-back passed, and `vendor-ops.sh get`
   listed it. So this was not a hook/ticket problem.
2. **What differed from the first, successful rotation?** In the first rotation the trust list held
   the *bootstrap* certificate (subject `CN=svc_edt, O=EDT platform`, made by OpenSSL) plus our
   new one (made by Go, a different subject). In the second it held **two Go-made certificates with
   the identical subject**.
3. **Reproduce outside keyrot** with the vendor's own OpenSSL, using two Go-generated
   certificates with the same subject:
   ```
   == trust [a,b], verify a
   a.crt: OK
   == trust [a,b], verify b
   O=EDT platform, CN=svc_edt
   error 18 at 0 depth lookup: self-signed certificate
   error b.crt: verification failed
   ```
   The first certificate with the subject always wins. The same experiment with OpenSSL-generated
   certificates passes, and the difference is the key identifiers: `openssl req -x509` adds Subject
   and Authority Key Identifiers, while Go's `x509.CreateCertificate` adds neither for a non-CA
   self-signed certificate. With SKI only it still fails. With SKI **and** AKI it passes:
   ```
   == SKI+AKI, same subject, verify d:
   d.crt: OK
   c.crt: OK
   ```

### Root cause
OpenSSL builds the chain for a self-signed certificate by looking up its issuer in the trust store
by **subject name**, using the AKI (when present) to choose among candidates. Our certificates had
identical subjects and no AKI, so the lookup returned the first match, a *different* certificate,
and verification failed with "self-signed certificate", which the server reports as the TLS alert
`unknown certificate authority`.

### Resolution
`tlsx.NewSelfSigned` now gives every certificate both:
* **SKI = AKI** (SHA-256 of the public key, truncated to 160 bits), which is what OpenSSL uses to
  pick the right anchor;
* a **unique subject**: `OU=keyrot <issue time> <random>`, CN unchanged, for implementations that
  ignore key identifiers.

### Preventive actions
* Unit tests: `TestSelfSignedSubjectsAreUnique`, `TestSelfSignedHasKeyIdentifiers`.
* Integration test `TestFTPSRotateZeroDowntime` now rotates **twice in a row**, the exact
  condition that triggered the bug.
* The rollback drill is part of CI for FTPS too (`TestFTPSRollbackDrill`).

### Lessons
* "It worked the first time" is not coverage. Overlap bugs live in the *second* rotation, when two
  of your own credentials coexist.
* Read-back verification (the certificate is installed) and verification by real transfer (the
  certificate actually works) catch different failures. This one passed the first and failed the
  second.

---

## RCA: rollback opened an authentication gap

> Found while running the SSM backend against a real hybrid node. All output below is real.

### Summary
A rollback drill (`--drill-fail-at VERIFY_REVOKED`) on `internal-gw` reported **rollback OK**, but a
transfer job running at the same time failed **14 times over ~2 seconds**. Rollback restored
`authorized_keys` (removing the new key) *before* repointing clients back to the old key, so for the
duration of one restore the key every job was using was not authorized. The flaw had always been in
the rollback ordering of every rotation path: SSH keys, certificates and the Ansible playbook. It only became visible when the
control channel got slow: milliseconds over SFTP, seconds through SSM Run Command.

### Impact
* A rollback, the safety net, caused failed transfers. In production these would be retried or
  alerted on, but "rollback is safe to run at any time" was not true.
* The integration drills never caught it because no job was running during them.

### Detection
```
  ROLLBACK        ok    authorized_keys restored; client key pointer restored; new key discarded; old key verified (auth + transfer)
# transfer job running at the same time:
12:16:29.250  attempt 52 ok, now using key SHA256:YR05kNhJ…
12:16:32.971  attempt 75 FAILED with key SHA256:YR05kNhJ…: svc_edt@localhost:2225: authentication failed: server rejected the key
12:16:33.120  attempt 76 FAILED with key SHA256:YR05kNhJ…: … server rejected the key
…                                                                     (14 failures, all with the NEW key)
```

### Root cause
After CUTOVER, jobs use the new key. Rollback did (1) restore the snapshot (old key only), then
(2) repoint `<endpoint>.current` to the old key. Between (1) and (2), every job connected with a
key that was no longer authorized. A forward rotation never has this gap, because STAGE adds before
CUTOVER moves and REVOKE removes only after. Rollback didn't apply the same discipline to itself.

### Resolution
Rollback now mirrors the forward rotation's overlap. If clients have cut over:
1. **bridge**: write snapshot + new key, so both keys work;
2. repoint clients to the old key;
3. write the exact snapshot (byte for byte, as before).

If the bridge itself fails, clients stay on the new key, which the server is known to accept, and
the rollback is reported as failed for manual action instead of creating an outage. The same fix
applies to certificate rotation (the partner trust list is bridged as snapshot + new certificate)
and to the Ansible playbook's `rescue` (re-authorize the old key, repoint, then restore the backup).

After the fix, same drill, same job:
```
  ROLLBACK        ok    old key re-authorized alongside the new one; client key pointer restored; authorized_keys restored; new key discarded; old key verified (auth + transfer)
transfers: 185 ok, 0 failed
```

### Preventive actions
* Unit tests `TestNoAuthGapDuringRotationOrRollback` (SSH) and
  `TestNoTrustGapDuringRotationOrRollback` (certificates) check the invariant after **every**
  server change and **every** client repoint, for a successful run and a failure at each step.
  Both fail against the old code.
* The SFTP and FTPS rollback drills in the integration suite now run a transfer job throughout and
  require 0 failures.
* The Ansible playbook gained a drill (`-e drill_fail_at=VERIFY_REVOKED`, `make ansible-drill`,
  run in CI). Against vendor-a with a job running: 248 transfers ok, 0 failed.

### Lessons
* A guarantee ("zero downtime") has to hold for the *recovery* path too, and tests must exercise
  the recovery path under load, not just check the end state.
* Fast infrastructure hides ordering bugs. A slower control channel made this one visible.
