# keyrot

**SSH key lifecycle automation for enterprise secure file transfer.**

Enterprise file-transfer (EDT) platforms authenticate to dozens of external vendor SFTP endpoints
with SSH keys. Those keys sprawl: nobody knows which keys are on which vendor, weak RSA-1024/2048
keys live for years, departed contractors' keys stay authorized, and rotation is avoided because a
botched swap breaks a nightly payment or claims feed.

`keyrot` automates the full lifecycle: **inventory → audit → zero-downtime rotation → verification → reporting**,
against a local lab of three vendor SFTP servers.

> Status: built in vertical slices. See [Roadmap](#roadmap) for what is done.

## Quick start

Requirements: Go 1.27+, Docker (with Compose v2), `ssh-keygen`, `make`.

```bash
make lab-up          # 3 vendor SFTP containers + seeded keys + pinned known_hosts
make build
./bin/keyrot scan --host vendor-a
```

```
vendor-a  svc_edt@localhost:2221
  host key (verified): SHA256:JtsDjiufYKowQuf0zlDQhbw2MoBopiM/7DBNXnz+KY8
  1 authorized key(s)   (* = key keyrot currently authenticates with)

     LINE  TYPE     BITS  FINGERPRINT                                         COMMENT
  *  1     ssh-rsa  2048  SHA256:JMqUMdQpzTR1b6SM1FWxhtUpGFsu06G86extV8rHMa0  svc_edt@edt-platform created=2023-06-01 host=vendor-a
```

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
| `make test`         | unit tests                                                           |

## Design decisions

* **Strict host key checking, always.** Connections use `knownhosts` with
  `HostKeyAlgorithms` pinned to the key types we actually hold, so a server negotiating an
  unpinned algorithm cannot masquerade as a "mismatch" (and vice versa). Mismatches are reported as
  `HOST_KEY_MISMATCH` with presented vs. pinned fingerprints. The only bypass is the explicit
  `--insecure-lab` flag.
* **SFTP, not shell.** `authorized_keys` is read (and, from Slice 2, rewritten) over SFTP, because
  real vendor accounts are usually SFTP-only and it enables atomic replace via `posix-rename`.
* **Named volumes, not bind mounts** for vendor home directories, so sshd `StrictModes`
  ownership/permission checks behave identically on macOS and Linux CI.

## Roadmap

- [x] Slice 0 – walking skeleton: lab + `keyrot scan --host`
- [ ] Slice 1 – inventory + policy audit
- [ ] Slice 2 – zero-downtime rotation with rollback
- [ ] Slice 3 – batch rotation, Ansible, failure handling + RCA
- [ ] Slice 4 – host key change detection
- [ ] Slice 5 – KPI report
- [ ] Slice 6 – AWS Transfer Family (optional)
