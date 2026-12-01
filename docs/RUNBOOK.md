# keyrot runbook

Operational procedures for rotating the SSH client keys our file-transfer platform uses to
authenticate to external vendor SFTP endpoints, and for diagnosing what goes wrong.

- [Standard rotation procedure](#standard-rotation-procedure)
- [Vendor coordination checklist](#vendor-coordination-checklist)
- [Troubleshooting](#troubleshooting)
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

6. **Housekeeping.** Remote backups (`authorized_keys.keyrot-bak-*`) are kept for the change's
   retention period, then removed.

### Rollback drill (quarterly)

```bash
keyrot rotate --host vendor-b --force --drill-fail-at VERIFY_REVOKED
```
Expected: `ROLLBACK ok … old key verified`. This proves the restore path works on a real server after
the old key has really been revoked.

---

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

### Host key mismatch (`HOST_KEY_MISMATCH`)
**Never "just accept" it.** keyrot fails closed and sends no credentials. Either the vendor rotated
their host key (planned), or something is intercepting the connection. See *Vendor announces host
key change* (Slice 4).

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
