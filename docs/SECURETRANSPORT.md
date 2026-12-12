# keyrot → Axway SecureTransport: what would have to change

keyrot's world runs on SFTPGo because SecureTransport (ST) has no public image or trial. This page
lists what keyrot needs from the product and what the SFTPGo code does for each need today. It then
gives the SecureTransport equivalent, **if one is documented**.

Each row is marked:

* **Verified**: an Axway knowledge-base article says so. The link is in the row.
* **Unverified**: no public Axway source was found. Treat it as a question for an ST admin, not a fact.

The ST facts were checked against public Axway KB articles only, not against a running ST.

## What carries over unchanged

These parts don't depend on the product:
* **The campaign logic.** The `Step` state machine in `internal/campaign` covers:
  * add the new key before removing the old one;
  * the notice period, the quiet window and the watch after removal;
  * reminders, escalation and STUCK;
  * the partner-dark guard;
  * outbound proving, the fallback period and rollback.
* **The ticket desk protocol** and the per-partner policy: notice days, freezes, contacts, and the
  minimum key strength.
* **The trust boundary.** keyrot has the admin API, the login log, the desk and our own key store. It has no shell.
* **The referee's approach.** It grades from what the partners and vendors saw, never from keyrot's own state.

On our gateway, keyrot's whole dependency is a five-method interface (`internal/campaign/engine.go:41`):

```go
ListUsers(ctx) ([]sftpgo.User, error)
GetUser(ctx, name) (sftpgo.User, error)
AddKey(ctx, name, line string, rec sftpgo.KeyRecord) error
RemoveKey(ctx, name, fingerprint string) error
DefenderHosts(ctx) ([]sftpgo.DefenderHost, error)
```

The interface uses SFTPGo's types, so the first code change is to replace `sftpgo.User`, `Key`,
`KeyRecord` and `DefenderHost` with neutral types: account, key (fingerprint, type, bits, added,
ref), and blocked source. An ST adapter would then implement the same five methods. Only that change and
the adapter would be needed. Nothing in `Step` changes.

## Inbound: partners' keys on our gateway

| keyrot needs | SFTPGo today | SecureTransport | Status |
|---|---|---|---|
| **Add a partner's public key** to its account | Appends to the user's `public_keys` (`internal/sftpgo/client.go:316`) | `POST /api/v2.0/certificates`, `multipart/mixed`. The JSON part has `"type": "ssh"`, `"usage": "login"`, `"account": "<account>"` and a `name`. The second part is the key file. ([KB 181603](https://support.axway.com/kb/181603/language/en)) | **Verified.** REST API v2.0 arrived in ST 5.5 ([KB 181597](https://support.axway.com/kb/181597/language/en)) |
| **Two login keys on one account at the same time**: the whole add-before-remove method rests on this | `public_keys` is a list | KB 66147 speaks of "the account's list of keys" ([KB 66147](https://support.axway.com/kb/66147/language/en)), but no source says ST will accept logins with either of two keys | **Unverified. Load-bearing** |
| **List an account's keys** with type, size and fingerprint | `GET /api/v2/users/{name}` | KB 181597 names a bare `GET /certificates`, with no parameters ([KB 181597](https://support.axway.com/kb/181597/language/en)) | **Unverified.** Check the Swagger on the admin port |
| **Remove one key by fingerprint**, leaving the others | Rewrites `public_keys` without it (`internal/sftpgo/client.go:350`) | No source found | **Unverified** |
| **Which key each login used**: the evidence for "the partner has switched" and "the old key is unused" | The login log records the fingerprint of every key login: `"method":"publickey: SHA256:…"` (`internal/sftpgo/loginlog.go:31`) | No source found that the ST Server Log records the key behind a login. Only the Server Log can go to syslog; File Tracking (transfers) cannot ([KB 71783](https://support.axway.com/kb/71783/language/en)) | **Unverified. The biggest gap** (see below) |
| **keyrot's record of each key it added**: when it was added and which rotation added it | Kept in the user's `additional_info` (`internal/sftpgo/client.go:247`) | Would move to keyrot's own database. The certificate `name` could carry the rotation ref (`ROT-…`) | Design choice, no ST feature needed |
| **Is the partner's IP locked out?** keyrot stops and waits rather than make a ban worse | `GET /api/v2/defender/hosts` | No source found for ST's lockout or IP-ban settings, or how to read them | **Unverified** |
| **Change our gateway's host key** without surprising every partner | Not a keyrot feature: the world's chaos runner does it, and the runbook covers the human side (`docs/RUNBOOK.md`) | No source found | **Unverified** |

### If ST doesn't log which key was used

keyrot treats "no evidence" as **unknown**, never as **unused**. A target with no login log
(`LogPath == ""`, `internal/campaign/engine.go:317`) has no coverage, so keyrot never removes an
old key: every key's verdict is UNKNOWN (`internal/telemetry/telemetry.go:330`). It also never sees
the new key in use, so it doesn't schedule removal on the partner's word alone. The change stays at
AWAITING_SWITCH, reminding the partner, until a person decides (`internal/campaign/campaign.go:375`).

So on an ST that logs only "account X logged in", keyrot would still:
* add the new key next to the old one;
* run the desk conversation;
* check key strength.

It would not have proof that the old key is unused, so removal becomes a human decision. These
are the other possible sources of evidence, in order of preference:
1. An ST log setting that does record the key. Ask for it.
2. Giving each key its own alias, if ST logs the certificate alias on login.
3. A different evidence source, such as ST's own SIEM feed.

## Outbound: our key on a vendor's server

| keyrot needs | Our world today | SecureTransport | Status |
|---|---|---|---|
| **Keep our private keys** | Files, owner-only (0600), in keyrot's key store (`internal/rotate/sftp.go`) | ST has its own certificate store. KB 181603 lists the SSH key usages as `"private"`, `"local"` and `"login"` ([KB 181603](https://support.axway.com/kb/181603/language/en)) | **Lead only.** `private` is probably our client key, but this is not confirmed |
| **Switch our jobs to the new key** | Repoint `<KeysDir>/<Endpoint>.current` (`internal/rotate/sftp.go:315`) | Probably: change the key that the vendor's **transfer site** uses. No source describes how a transfer site picks its key | **Unverified** |
| **Prove the new key works** before switching (one login, one tagged upload) | `VendorProber` (`internal/campaign/outbound_engine.go:45`) | Same: keyrot dials the vendor with the new key. ST plays no part, but the egress IP must match what the vendor allows | No ST feature needed |
| **Did our jobs succeed, and with which key?** | Our MFT's outbound log (`internal/outlog`) | File Tracking has the transfers; whether it records the key used is not known. File Tracking can't go to syslog ([KB 71783](https://support.axway.com/kb/71783/language/en)) | **Unverified** |

## Not covered here

* **Change control.** keyrot honours a partner's change freeze, but it does not raise or wait for CAB
  approval. A real deployment would put each key change behind a change ticket.
* **Where the private keys live.** Today they are on disk. A real deployment would keep them in ST's
  store, a vault or an HSM.
* **PGP keys, TLS certificates and AS2 certificates.** keyrot rotates FTPS certificates
  (`internal/certrot`). It does not handle PGP or AS2.

## Questions to ask an ST admin

1. **When a partner logs in with an SSH key, what does our ST version log?** Does it give the key's
   fingerprint, its certificate alias, or only the account? Where does the log go: Server Log,
   syslog or a SIEM?
2. **Do we ever run two login keys on one account at once**, so a partner can switch on its own
   schedule? If not, how is a partner's key changed today without an outage?
3. **How does a transfer site choose our private key?** Is changing it one field, and does it go through change control?
4. **What locks a partner out?** Are failed logins counted per IP or per account, and how does an admin see the bans?
5. **Which API do we use?** v1.4 or v2.0 (ST 5.5 and later), and is there an API user with only the
   permissions this needs?
6. **When the gateway's host key last changed, how were partners told?** How long did their
   transfers fail?

The answers decide how much of keyrot would work as it is. Question 1 matters most.
