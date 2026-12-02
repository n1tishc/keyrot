#!/usr/bin/env bash
# lab/bootstrap.sh - put the keyrot lab into its known, deliberately-imperfect starting state.
#
# Idempotent: re-running it resets every vendor's authorized_keys, the client-side ".current"
# key pointers, sshd permissions and known_hosts. Client key files are generated once and reused
# (delete lab/.keys or run `make lab-reset` for brand-new keys).
#
# Seeded starting state (each item exists so `keyrot audit` has something real to find):
#   vendor-a  RSA-2048 client key, created=2023-06-01   -> weak size + stale
#   vendor-b  RSA-4096 client key, created=<today-80d>  -> compliant, but due for rotation soon
#   vendor-c  ed25519  client key, created=<today-10d>  -> healthy
#   vendor-b + vendor-c also carry a leftover "contractor" RSA-2048 key that is not in the
#   inventory                                            -> unknown key + duplicate across vendors
#   vendor-d  FTPS client certificate issued 345 days ago, expires in 20 days -> CERT_EXPIRING;
#             the vendor's trust list also holds an expired "legacy-integration" certificate
#                                                        -> unknown + expired certificate
#
# Trust: server host keys are read *out of band* via `docker exec` (the lab's equivalent of the
# vendor sending you their fingerprints over a trusted channel) - NOT via ssh-keyscan, which would
# be trust-on-first-use over the very network we are trying not to trust.
set -euo pipefail

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KEYS_DIR="${KEYROT_KEYS_DIR:-$LAB_DIR/.keys}"
COMPOSE=(docker compose -f "$LAB_DIR/docker-compose.yml")
ACCOUNT="svc_edt"
LAB_HOST="localhost"

VENDORS=(vendor-a vendor-b vendor-c)

# Plain functions instead of associative arrays: macOS still ships bash 3.2.
port_of() {
  case $1 in vendor-a) echo 2221 ;; vendor-b) echo 2222 ;; vendor-c) echo 2223 ;; esac
}
client_key_of() {
  case $1 in
    vendor-a) echo vendor-a/initial_rsa2048 ;;
    vendor-b) echo vendor-b/initial_rsa4096 ;;
    vendor-c) echo vendor-c/initial_ed25519 ;;
  esac
}

log()  { printf '\033[1;34m[bootstrap]\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m[bootstrap] ERROR:\033[0m %s\n' "$*" >&2; exit 1; }

# Portable "N days ago" in YYYY-MM-DD (BSD date on macOS, GNU date on Linux).
days_ago() {
  date -u -v-"$1"d +%F 2>/dev/null || date -u -d "$1 days ago" +%F
}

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

# gen_key <path> <type> <bits> <comment>  - create only if missing; private key 0600.
gen_key() {
  local path=$1 type=$2 bits=$3 comment=$4
  if [[ -f $path ]]; then
    # Keep the key but refresh the comment-derived metadata in the .pub (dates are relative).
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

# vexec <vendor> <cmd...>  - run a shell command inside the vendor container as the service account.
vexec() {
  local vendor=$1; shift
  docker exec -i -u "$ACCOUNT" "keyrot-$vendor" sh -c "$*"
}

# ---------------------------------------------------------------------------------------------
command -v docker >/dev/null || die "docker not found"
command -v ssh-keygen >/dev/null || die "ssh-keygen not found"
for v in "${VENDORS[@]}"; do
  [[ "$(docker inspect -f '{{.State.Health.Status}}' "keyrot-$v" 2>/dev/null)" == healthy ]] \
    || die "container keyrot-$v is not healthy - run 'make lab-up' first"
done

umask 077
mkdir -p "$KEYS_DIR"
chmod 700 "$KEYS_DIR"

log "generating client keys in $KEYS_DIR (existing keys are reused)"
gen_key "$KEYS_DIR/vendor-a/initial_rsa2048"   rsa     2048 "svc_edt@edt-platform created=2023-06-01 host=vendor-a"
gen_key "$KEYS_DIR/vendor-b/initial_rsa4096"   rsa     4096 "svc_edt@edt-platform created=$(days_ago 80) host=vendor-b"
gen_key "$KEYS_DIR/vendor-c/initial_ed25519"   ed25519 0    "svc_edt@edt-platform created=$(days_ago 10) host=vendor-c"
gen_key "$KEYS_DIR/rogue/contractor_rsa2048"   rsa     2048 "jdoe@contractor-laptop"

KNOWN_HOSTS_TMP="$(mktemp "$KEYS_DIR/known_hosts.XXXXXX")"
trap 'rm -f "$KNOWN_HOSTS_TMP"' EXIT

for v in "${VENDORS[@]}"; do
  log "$v: resetting ~/.ssh permissions and seeding authorized_keys"

  # Undo any lab fault injection (e.g. `make break-vendor-c`) and restore sane modes.
  vexec "$v" 'chmod 755 /config && mkdir -p /config/.ssh && chmod 700 /config/.ssh'

  {
    cat "$KEYS_DIR/$(client_key_of "$v").pub"
    if [[ $v == vendor-b || $v == vendor-c ]]; then
      cat "$KEYS_DIR/rogue/contractor_rsa2048.pub"
    fi
  } | vexec "$v" 'umask 077 && cat > /config/.ssh/authorized_keys.seed \
                  && mv -f /config/.ssh/authorized_keys.seed /config/.ssh/authorized_keys \
                  && chmod 600 /config/.ssh/authorized_keys \
                  && rm -f /config/.ssh/authorized_keys.*-bak-* /config/.ssh/*.keyrot.tmp'

  # Upload area used by transfer verification.
  vexec "$v" 'mkdir -p /config/upload && chmod 755 /config/upload'

  # Client-side pointer to the key keyrot should use for this endpoint (relative symlink).
  ln -sfn "$(client_key_of "$v")" "$KEYS_DIR/$v.current"

  # Out-of-band host key collection -> known_hosts entries for [localhost]:<port>.
  docker exec "keyrot-$v" sh -c 'cat /config/ssh_host_keys/ssh_host_*_key.pub' \
    | awk -v h="[$LAB_HOST]:$(port_of "$v")" 'NF>=2 {print h, $1, $2}' >> "$KNOWN_HOSTS_TMP"
done

# internal-gw: our own SFTP gateway, managed through AWS SSM (only when `make ssm-up` started it).
if [[ "$(docker inspect -f '{{.State.Health.Status}}' keyrot-internal-gw 2>/dev/null)" == healthy ]]; then
  log "internal-gw (SSM-managed): seeding authorized_keys and known_hosts"
  gen_key "$KEYS_DIR/internal-gw/initial_ed25519" ed25519 0 "svc_edt@edt-platform created=$(days_ago 100) host=internal-gw"
  cat "$KEYS_DIR/internal-gw/initial_ed25519.pub" | docker exec -i -u svc_edt keyrot-internal-gw sh -c \
    'umask 077 && cat > ~/.ssh/authorized_keys.seed && mv -f ~/.ssh/authorized_keys.seed ~/.ssh/authorized_keys \
     && chmod 700 ~/.ssh && rm -f ~/.ssh/authorized_keys.keyrot-bak-* ~/.ssh/*.keyrot.tmp'
  ln -sfn internal-gw/initial_ed25519 "$KEYS_DIR/internal-gw.current"
  docker exec keyrot-internal-gw sh -c 'cat /etc/ssh/keys/ssh_host_*_key.pub' \
    | awk -v h="[$LAB_HOST]:2225" 'NF>=2 {print h, $1, $2}' >> "$KNOWN_HOSTS_TMP"
fi

mv -f "$KNOWN_HOSTS_TMP" "$KEYS_DIR/known_hosts"
chmod 644 "$KEYS_DIR/known_hosts"
trap - EXIT

# ---------------------------------------------------------------------------------------------
# vendor-d: FTPS with mutual TLS
if [[ "$(docker inspect -f '{{.State.Health.Status}}' keyrot-vendor-d 2>/dev/null)" == healthy ]]; then
  log "vendor-d: FTPS password, client certificate, vendor trust list and server pin"
  pw="$KEYS_DIR/vendor-d.password"
  [[ -s $pw ]] || { openssl rand -hex 16 > "$pw"; chmod 600 "$pw"; }
  printf 'svc_edt:%s\n' "$(cat "$pw")" | docker exec -i keyrot-vendor-d chpasswd >/dev/null 2>&1

  # Fresh dates every bootstrap: our certificate expires in 20 days (rotation due), and the
  # vendor still trusts a long-expired certificate nobody remembers.
  rm -rf "$KEYS_DIR/vendor-d"
  lab_cert keyrot-vendor-d "$KEYS_DIR/vendor-d/initial" svc_edt "$(openssl_date -345)" "$(openssl_date +20)"
  lab_cert keyrot-vendor-d "$KEYS_DIR/rogue/legacy-integration" legacy-integration "$(openssl_date -400)" "$(openssl_date -40)"
  ln -sfn vendor-d/initial "$KEYS_DIR/vendor-d.current"

  cat "$KEYS_DIR/vendor-d/initial/cert.pem" "$KEYS_DIR/rogue/legacy-integration/cert.pem" > "$KEYS_DIR/vendor-d.trust.seed"
  "$LAB_DIR/vendor-ops.sh" vendor-d put "$KEYS_DIR/vendor-d.trust.seed"
  rm -f "$KEYS_DIR/vendor-d.trust.seed"
  docker exec keyrot-vendor-d sh -c 'rm -f /home/svc_edt/upload/.keyrot-* 2>/dev/null; true'

  # Server certificate pin (SPKI SHA-256), collected out of band like the SSH host keys.
  pin=$(docker exec keyrot-vendor-d sh -c 'openssl x509 -in /var/lib/vendor/tls/server.crt -pubkey -noout \
        | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl base64 -A' | tr -d '=')
  echo "$LAB_HOST:2124 SHA256:$pin" > "$KEYS_DIR/tls_pins"
  chmod 644 "$KEYS_DIR/tls_pins"
else
  log "vendor-d (FTPS) not running - skipped"
fi

log "done. known_hosts: $(wc -l < "$KEYS_DIR/known_hosts" | tr -d ' ') entries"
log "try: ./bin/keyrot scan --host vendor-a"
