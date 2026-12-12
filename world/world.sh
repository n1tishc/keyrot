#!/usr/bin/env bash
# world/world.sh - the keyrot "world": a real MFT gateway (SFTPGo) that trading partners log in to.
#
#   world.sh up      generate the gateway admin password (once), start SFTPGo, then seed
#   world.sh seed    reset every partner account on the gateway to the seeded starting state
#   world.sh down    stop the gateway (keeps its database and files)
#   world.sh reset   destroy the gateway's volumes, partner keys and keyrot's world state; then up
#
# Two sides, kept apart on purpose:
#   world/.state/     OUR side: what the EDT team holds - the gateway API key, the gateway's log
#                     (SIEM feed) and keyrot's own state. keyrot reads only this.
#   world/.partners/  THE PARTNERS' side: their private keys and the gateway host keys they were
#                     given at onboarding. keyrot never reads this directory.
#
# Seeding (bin/keyrot-world seed) plays the gateway admins and the partners: it creates the
# accounts through the admin API, back-dates key registrations, and has each partner log in
# once so the gateway's log has real telemetry. See cmd/keyrot-world for the seeded state.
set -euo pipefail

WORLD_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$WORLD_DIR/.." && pwd)"
STATE_DIR="$WORLD_DIR/.state"
PARTNERS_DIR="$WORLD_DIR/.partners"
COMPOSE=(docker compose -f "$WORLD_DIR/docker-compose.yml")
API_URL="http://127.0.0.1:8400"
WORLD_BIN="$REPO_DIR/bin/keyrot-world"

ensure_secrets() {
  mkdir -p "$STATE_DIR" "$PARTNERS_DIR"
  chmod 700 "$STATE_DIR" "$PARTNERS_DIR"
  # The gateway writes its log here as uid 1000 (sftpgo). On Linux hosts that uid may not own
  # the directory, so it is opened up - lab only; the log holds no secrets.
  # The log file is pre-created too: SFTPGo's logger appends to an existing file and keeps its
  # mode, but creates a new one 0600 as uid 1000, which keyrot (the host user) could not read.
  mkdir -p "$STATE_DIR/gateway-logs"
  chmod 777 "$STATE_DIR/gateway-logs"
  touch "$STATE_DIR/gateway-logs/sftpgo.log"
  chmod 666 "$STATE_DIR/gateway-logs/sftpgo.log"
  if [ ! -s "$STATE_DIR/gateway-admin.password" ]; then
    # (not `tr </dev/urandom | head`: head closing early is a SIGPIPE under pipefail)
    (umask 077; head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' >"$STATE_DIR/gateway-admin.password")
  fi
  (umask 077; printf 'SFTPGO_DEFAULT_ADMIN_PASSWORD=%s\n' "$(cat "$STATE_DIR/gateway-admin.password")" >"$STATE_DIR/gateway.env")
}

# Some Compose versions refuse any command (even `down`) while a service's env_file is missing.
compose_safe() {
  if [ ! -e "$STATE_DIR/gateway.env" ]; then
    mkdir -p "$STATE_DIR" && chmod 700 "$STATE_DIR" && (umask 077; : >"$STATE_DIR/gateway.env")
  fi
  "${COMPOSE[@]}" "$@"
}

build_world_bin() {
  (cd "$REPO_DIR" && go build -o "$WORLD_BIN" ./cmd/keyrot-world)
}

seed() {
  build_world_bin
  # The partners were given the gateway's host key fingerprint at onboarding (trusted channel).
  # Here the gateway operators read it out of band from the container; this is world-side
  # tooling, never keyrot.
  local hostkeys
  hostkeys="$("${COMPOSE[@]}" exec -T gateway sh -c 'cat /var/lib/sftpgo/id_*.pub')"
  printf '%s\n' "$hostkeys" | sed 's/^/[127.0.0.1]:2400 /' >"$PARTNERS_DIR/known_hosts"
  chmod 600 "$PARTNERS_DIR/known_hosts"
  "$WORLD_BIN" seed --api "$API_URL" --state "$STATE_DIR" --partners "$PARTNERS_DIR" --sftp 127.0.0.1:2400
}

case "${1:-}" in
  up)
    ensure_secrets
    "${COMPOSE[@]}" up -d --wait
    seed
    ;;
  seed)
    seed
    ;;
  down)
    compose_safe down
    ;;
  reset)
    compose_safe down -v
    rm -rf "$STATE_DIR" "$PARTNERS_DIR"
    "$0" up
    ;;
  *)
    echo "usage: $0 up|seed|down|reset" >&2
    exit 2
    ;;
esac
