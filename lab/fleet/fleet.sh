#!/usr/bin/env bash
# lab/fleet/fleet.sh - the 20-vendor fleet (16 SFTP + 4 FTPS), separate from the 4-vendor lab.
#
#   fleet.sh up      start the containers (builds the vendor image if missing), then seed
#   fleet.sh seed    reset every vendor's authorized_keys, key pointers and known_hosts
#   fleet.sh down    stop the containers (keeps volumes)
#   fleet.sh reset   destroy volumes, keys and keyrot state, then start fresh
#   fleet.sh break [fleet-NN]  fault injection: chmod 777 the vendor's ~/.ssh (default fleet-09), so
#                              sshd StrictModes rejects every key - the real failure from the RCA notes
#   fleet.sh fix [fleet-NN]    undo break (seed also undoes it)
#
# Seeded starting state (same rules as lab/bootstrap.sh):
#   4 vendors  RSA-2048 key from 2022-2024     -> WEAK_KEY_SIZE + KEY_TOO_OLD
#   3 vendors  RSA-4096 key 84-88 days old     -> ROTATION_DUE
#   9 vendors  ed25519 key 2-70 days old       -> healthy
#   fleet-07 + fleet-12 also trust a shared "ops-shared" key nobody tracks -> UNKNOWN_KEY + DUPLICATE_KEY
#   fleet-03, -08, -13 have weekend change windows, so a weekday rotate --all skips them.
#   FTPS (mutual TLS, client certificates):
#   fleet-17, -20  certificate expires in 20 / 12 days -> CERT_EXPIRING
#   fleet-18, -19  certificate expires in 200 / 150 days -> healthy
#   fleet-19 also trusts an expired "legacy-batch" certificate -> UNKNOWN_KEY + CERT_EXPIRED
#
# Host keys are read out of band with `docker exec`, never by ssh-keyscan (trust on first use).
set -euo pipefail

FLEET_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KEYS_DIR="$FLEET_DIR/.keys"
STATE_DIR="$FLEET_DIR/.state"
COMPOSE=(docker compose -f "$FLEET_DIR/docker-compose.yml")
ACCOUNT="svc_edt"

# number | key type | bits | created (YYYY-MM-DD or days ago) | shared ops key?
PROFILE="
01|rsa|2048|2022-03-14|
02|ed25519|0|12|
03|rsa|4096|84|
04|rsa|2048|2023-11-02|
05|ed25519|0|30|
06|rsa|4096|86|
07|ed25519|0|5|shared
08|rsa|2048|2024-01-20|
09|ed25519|0|45|
10|rsa|4096|88|
11|ed25519|0|60|
12|ed25519|0|20|shared
13|rsa|2048|2022-09-09|
14|ed25519|0|2|
15|ed25519|0|70|
16|ed25519|0|25|
"

# FTPS: number | client certificate expires in N days | extra expired legacy certificate?
FTPS_PROFILE="
17|20|
18|200|
19|150|legacy
20|12|
"

log() { printf '\033[1;34m[fleet]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[fleet] ERROR:\033[0m %s\n' "$*" >&2; exit 1; }

days_ago() { date -u -v-"$1"d +%F 2>/dev/null || date -u -d "$1 days ago" +%F; }

# openssl_date <+N|-N> - midnight UTC N days from today, as YYYYMMDDHHMMSSZ.
openssl_date() {
  local n=${1#+}
  if [[ $n == -* ]]; then
    date -u -v"${n}"d +%Y%m%d000000Z 2>/dev/null || date -u -d "${n#-} days ago" +%Y%m%d000000Z
  else
    date -u -v+"${n}"d +%Y%m%d000000Z 2>/dev/null || date -u -d "$n days" +%Y%m%d000000Z
  fi
}

# lab_cert <container> <out-dir> <CN> <not_before> <not_after> - self-signed ECDSA P-256 client
# certificate made with the container's OpenSSL (it can backdate; macOS LibreSSL cannot).
lab_cert() {
  local c=$1 out=$2 cn=$3 nb=$4 na=$5
  mkdir -p "$out"
  docker exec "$c" sh -c "cd /tmp && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -subj '/CN=$cn/O=EDT platform' -not_before $nb -not_after $na -keyout k.pem -out c.pem 2>/dev/null \
      && cat k.pem >&2 && cat c.pem && rm -f k.pem c.pem" 2>"$out/key.pem" >"$out/cert.pem"
  chmod 600 "$out/key.pem"
  chmod 644 "$out/cert.pem"
  grep -q 'BEGIN PRIVATE KEY' "$out/key.pem" || die "could not create certificate in $c"
}

seed_ftps() {
  local pins="$KEYS_DIR/tls_pins.tmp" n days legacy name pw pin bundle
  : > "$pins"
  while IFS='|' read -r n days legacy; do
    [[ -z $n ]] && continue
    name="fleet-$n"
    [[ "$(docker inspect -f '{{.State.Health.Status}}' "keyrot-$name" 2>/dev/null)" == healthy ]] \
      || die "container keyrot-$name is not healthy - run 'make fleet-up' first"
    pw="$KEYS_DIR/$name.password"
    [[ -s $pw ]] || { openssl rand -hex 16 > "$pw"; chmod 600 "$pw"; }
    printf 'svc_edt:%s\n' "$(cat "$pw")" | docker exec -i "keyrot-$name" chpasswd >/dev/null 2>&1

    # Fresh dates every seed: issued 365 - N days ago, expires in N days.
    rm -rf "${KEYS_DIR:?}/$name"
    lab_cert "keyrot-$name" "$KEYS_DIR/$name/initial" svc_edt "$(openssl_date -$((365 - days)))" "$(openssl_date +"$days")"
    ln -sfn "$name/initial" "$KEYS_DIR/$name.current"
    bundle="$KEYS_DIR/$name.trust.seed"
    cat "$KEYS_DIR/$name/initial/cert.pem" > "$bundle"
    if [[ $legacy == legacy ]]; then
      lab_cert "keyrot-$name" "$KEYS_DIR/rogue/$name-legacy-batch" legacy-batch "$(openssl_date -500)" "$(openssl_date -60)"
      cat "$KEYS_DIR/rogue/$name-legacy-batch/cert.pem" >> "$bundle"
    fi
    "$FLEET_DIR/fleet-ops.sh" "$name" put "$bundle"
    rm -f "$bundle"
    docker exec "keyrot-$name" sh -c 'rm -f /home/svc_edt/upload/.keyrot-* 2>/dev/null; true'

    # Server certificate pin (SPKI SHA-256), collected out of band.
    pin=$(docker exec "keyrot-$name" sh -c 'openssl x509 -in /var/lib/vendor/tls/server.crt -pubkey -noout \
          | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl base64 -A' | tr -d '=')
    echo "localhost:$((10#$n + 2300)) SHA256:$pin" >> "$pins"
  done <<< "$FTPS_PROFILE"
  mv -f "$pins" "$KEYS_DIR/tls_pins"
  chmod 644 "$KEYS_DIR/tls_pins"
}

# gen_key <path> <type> <bits> <comment> - create only if missing; refresh the comment otherwise.
gen_key() {
  local path=$1 type=$2 bits=$3 comment=$4
  if [[ -f $path ]]; then
    ssh-keygen -q -y -f "$path" | awk -v c="$comment" '{print $1, $2, c}' > "$path.pub"
    return
  fi
  mkdir -p "$(dirname "$path")"
  if [[ $type == rsa ]]; then
    ssh-keygen -q -t rsa -b "$bits" -N "" -C "$comment" -f "$path"
  else
    ssh-keygen -q -t "$type" -N "" -C "$comment" -f "$path"
  fi
  chmod 600 "$path"
  chmod 644 "$path.pub"
}

seed() {
  command -v ssh-keygen >/dev/null || die "ssh-keygen not found"
  umask 077
  mkdir -p "$KEYS_DIR"
  chmod 700 "$KEYS_DIR"
  mkdir -p "$STATE_DIR"
  gen_key "$KEYS_DIR/rogue/ops_shared_rsa2048" rsa 2048 "ops-shared@jumphost"

  local tmp
  tmp="$(mktemp "$KEYS_DIR/known_hosts.XXXXXX")"
  trap 'rm -f "$tmp"' RETURN

  local n type bits created shared name key date
  while IFS='|' read -r n type bits created shared; do
    [[ -z $n ]] && continue
    name="fleet-$n"
    [[ "$(docker inspect -f '{{.State.Health.Status}}' "keyrot-$name" 2>/dev/null)" == healthy ]] \
      || die "container keyrot-$name is not healthy - run 'make fleet-up' first"
    if [[ $created == *-*-* ]]; then date=$created; else date=$(days_ago "$created"); fi
    key="$name/initial_${type}${bits/#0/}"
    gen_key "$KEYS_DIR/$key" "$type" "$bits" "svc_edt@edt-platform created=$date host=$name"

    docker exec -u "$ACCOUNT" "keyrot-$name" sh -c 'chmod 755 /config && mkdir -p /config/.ssh /config/upload && chmod 700 /config/.ssh && chmod 755 /config/upload && rm -f /config/upload/delivery-*'
    {
      cat "$KEYS_DIR/$key.pub"
      [[ $shared == shared ]] && cat "$KEYS_DIR/rogue/ops_shared_rsa2048.pub"
      true
    } | docker exec -i -u "$ACCOUNT" "keyrot-$name" sh -c 'umask 077 && cat > /config/.ssh/authorized_keys.seed \
          && mv -f /config/.ssh/authorized_keys.seed /config/.ssh/authorized_keys \
          && chmod 600 /config/.ssh/authorized_keys \
          && rm -f /config/.ssh/authorized_keys.*-bak-* /config/.ssh/*.keyrot.tmp'
    ln -sfn "$key" "$KEYS_DIR/$name.current"
    docker exec "keyrot-$name" sh -c 'cat /config/ssh_host_keys/ssh_host_*_key.pub' \
      | awk -v h="[localhost]:$((10#$n + 2300))" 'NF>=2 {print h, $1, $2}' >> "$tmp"
  done <<< "$PROFILE"

  mv -f "$tmp" "$KEYS_DIR/known_hosts"
  trap - RETURN
  chmod 644 "$KEYS_DIR/known_hosts"
  seed_ftps
  log "seeded 20 vendors: 16 SFTP (localhost:2301-2316), 4 FTPS (localhost:2317-2320)"
  log "known_hosts: $(wc -l < "$KEYS_DIR/known_hosts" | tr -d ' ') entries, tls_pins: $(wc -l < "$KEYS_DIR/tls_pins" | tr -d ' ')"
  log "try: ./bin/keyrot -i lab/fleet/inventory.yaml audit"
}

# sftp_vendor checks that $1 is one of the SFTP vendors (fleet-01..16).
sftp_vendor() {
  [[ $1 =~ ^fleet-(0[1-9]|1[0-6])$ ]] || die "$1: break/fix needs an SFTP vendor, fleet-01..fleet-16"
}

case "${1:-}" in
  break)
    name="${2:-fleet-09}"; sftp_vendor "$name"
    docker exec -u "$ACCOUNT" "keyrot-$name" chmod 777 /config/.ssh
    log "$name: ~/.ssh is now 0777, so sshd StrictModes refuses every key (undo: make fleet-fix)"
    ;;
  fix)
    name="${2:-fleet-09}"; sftp_vendor "$name"
    docker exec -u "$ACCOUNT" "keyrot-$name" chmod 700 /config/.ssh
    log "$name: ~/.ssh is back to 0700"
    ;;
  up)
    log "starting 20 vendor containers"
    "${COMPOSE[@]}" up -d --wait
    seed
    ;;
  seed) seed ;;
  down) "${COMPOSE[@]}" down ;;
  reset)
    "${COMPOSE[@]}" down -v
    rm -rf "$KEYS_DIR" "$STATE_DIR"
    "$0" up
    ;;
  *) die "usage: $0 up|seed|down|reset|break [fleet-NN]|fix [fleet-NN]" ;;
esac
