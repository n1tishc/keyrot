#!/usr/bin/env bash
# scripts/prove-delivery.sh [fleet-NN] - rotate one fleet SFTP vendor's key, then prove with plain
# OpenSSH (not keyrot) that the NEW key delivers a real file and the OLD key is refused.
#
#   1. note the current (old) key
#   2. keyrot rotate --host fleet-NN
#   3. upload a named file with `sftp` and the new key
#   4. look at the file from inside the vendor container (docker exec): same SHA-256
#   5. the vendor's sshd log says which key logged in
#   6. `sftp` with the old key is refused
#   7. the vendor's authorized_keys now holds only the new key
#
# Default vendor: fleet-04 (an RSA-2048 key from 2023). Any of fleet-01 .. fleet-16 works, but
# fleet-03, -08 and -13 have weekend change windows, so rotate skips them on weekdays.
# The file is left in the vendor's upload/ folder. `make fleet-seed` puts the keys back and
# deletes the delivery-* files.
set -euo pipefail
cd "$(dirname "$0")/.."

name=${1:-fleet-04}
[[ $name =~ ^fleet-(0[1-9]|1[0-6])$ ]] || { echo "usage: $0 [fleet-01 .. fleet-16]" >&2; exit 2; }
n=${name#fleet-}
port=$((10#$n + 2300))
keys=lab/fleet/.keys
container=keyrot-$name
kf=(./bin/keyrot -i lab/fleet/inventory.yaml)

step() { printf '\n\033[1;36m== %s\033[0m\n' "$*"; }
ok()   { printf '\033[1;32mPASS\033[0m %s\n' "$*"; }
fail() { printf '\033[1;31mFAIL\033[0m %s\n' "$*"; exit 1; }
fp()   { ssh-keygen -lf "$1" | awk '{print $2, $4}'; }
current_key() { echo "$keys/$(readlink "$keys/$name.current")"; }

# sftp_as KEY - plain OpenSSH sftp with exactly this key: no agent, no other identities, no
# password fallback, pinned host key. Batch commands come from stdin. TZ=UTC so its `ls -l`
# times match the container's.
sftp_as() {
  TZ=UTC sftp -b - -P "$port" -i "$1" \
    -o IdentitiesOnly=yes -o IdentityAgent=none -o BatchMode=yes \
    -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no \
    -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$keys/known_hosts" \
    svc_edt@localhost
}

docker inspect -f '{{.State.Health.Status}}' "$container" 2>/dev/null | grep -q healthy \
  || fail "$container is not running - make fleet-up"
[[ -L $keys/$name.current ]] || fail "no $keys/$name.current - make fleet-seed"
make -s build

step "1/7  Key before rotation"
old=$(current_key)
echo "$old  $(fp "$old")"

step "2/7  Rotate $name"
"${kf[@]}" rotate --host "$name"
new=$(current_key)
[[ $new != "$old" ]] || fail "$name.current still points at the old key"
echo "now: $new  $(fp "$new")"

step "3/7  Upload a file with OpenSSH sftp and the NEW key"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
file="delivery-$name-$(date -u +%Y%m%dT%H%M%SZ).csv"   # UTC, like the container's clock
{
  echo "invoice,amount,currency"
  for i in $(seq 1 20); do echo "INV-$RANDOM$i,$((RANDOM % 9000 + 100)).$((RANDOM % 90 + 10)),USD"; done
} > "$work/$file"
sent=$(shasum -a 256 "$work/$file" | awk '{print $1}')
sleep 1; since=$(date +%s)   # sshd log lines from here on are this upload, not keyrot's own logins
echo "local  $file  $(wc -c < "$work/$file" | tr -d ' ') bytes  sha256 $sent"
printf 'put %s upload/%s\nls -l upload/%s\n' "$work/$file" "$file" "$file" | sftp_as "$new" \
  || fail "upload with the new key failed"

step "4/7  Inside the vendor container"
docker exec "$container" ls -l "/config/upload/$file"
docker exec "$container" head -3 "/config/upload/$file"
got=$(docker exec "$container" sha256sum "/config/upload/$file" | awk '{print $1}')
echo "remote sha256 $got"
[[ $got == "$sent" ]] && ok "file arrived intact (SHA-256 matches)" || fail "checksum mismatch"

step "5/7  Vendor's sshd log: which key logged in"
new_fp=$(ssh-keygen -lf "$new" | awk '{print $2}')
accepted=$(docker logs --since "$since" "$container" 2>&1 | grep 'Accepted publickey' || true)
echo "$accepted"
grep -qF "$new_fp" <<< "$accepted" \
  && ok "sshd accepted the new key $new_fp" \
  || fail "no 'Accepted publickey ... $new_fp' in the vendor's log"

step "6/7  The OLD key is refused"
if out=$(echo "ls upload" | sftp_as "$old" 2>&1); then
  fail "old key still logs in"
fi
echo "$out" | grep -E 'Permission denied|Connection closed' | head -1
echo "$out" | grep -q 'Permission denied' && ok "old key rejected at authentication" \
  || fail "old key failed, but not with 'Permission denied': $out"

step "7/7  Vendor's authorized_keys"
trusted=$(docker exec "$container" cat /config/.ssh/authorized_keys | ssh-keygen -lf - | awk '{print $2, $3, $4}')
echo "$trusted"
old_fp=$(ssh-keygen -lf "$old" | awk '{print $2}')
grep -qF "$new_fp" <<< "$trusted" || fail "new key not in authorized_keys"
grep -qF "$old_fp" <<< "$trusted" && fail "old key still in authorized_keys"
ok "new key trusted, old key gone ($(wc -l <<< "$trusted" | tr -d ' ') key(s) in authorized_keys)"
