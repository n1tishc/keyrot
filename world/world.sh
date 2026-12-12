#!/usr/bin/env bash
# world/world.sh - the keyrot "world": a real MFT gateway (SFTPGo) that trading partners log in to.
#
#   world.sh up      generate the gateway admin password (once), start SFTPGo, then seed
#   world.sh seed    stop the partners, restart the sim clock, empty the ticket desk, reset every
#                    partner account on the gateway to its starting state, start the partners
#   world.sh down    stop the gateway (keeps its database and files)
#   world.sh reset   destroy the gateway's volumes, partner keys and keyrot's world state; then up
#   world.sh run P   run scenario pack P (world/scenarios/P.yaml): seed with it, start the key
#                    changes it names, play its chaos, drive keyrot for its run_days, then print
#                    the referee's scorecard (exit 2 on FAIL)
#
# SCENARIO=P (seed, up) seeds with pack P instead of world/scenario.yaml. Either way the scenario
# is resolved into world/.sim/scenario.yaml, which the containers and the referee read.
#
# Two sides, kept apart on purpose:
#   world/.state/     OUR side: what the EDT team holds - the gateway API key, the gateway's log
#                     (SIEM feed) and keyrot's own state. keyrot reads only this.
#   world/.partners/  THE PARTNERS' side: their private keys and the gateway host keys they were
#                     given at onboarding. keyrot never reads this directory.
#   world/.vendors/   THE VENDORS' side: each vendor's own admin password for its own server, its
#                     host keys, and its support team's state. keyrot never reads this directory.
#   world/.sim/       the world itself: the sim clock (both sides read it) and the desk's tickets.
#
# Seeding (bin/keyrot-world seed) plays the gateway admins: it creates the partner accounts through
# the admin API (each allow-listed to its partner's IP) and back-dates key registrations. Then one
# container per partner (world/scenario.yaml) starts sending files and answering tickets.
set -euo pipefail

WORLD_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$WORLD_DIR/.." && pwd)"
STATE_DIR="$WORLD_DIR/.state"
PARTNERS_DIR="$WORLD_DIR/.partners"
VENDORS_DIR="$WORLD_DIR/.vendors"
SIM_DIR="$WORLD_DIR/.sim"
COMPOSE=(docker compose -f "$WORLD_DIR/docker-compose.yml")
API_URL="http://127.0.0.1:8400"
WORLD_BIN="$REPO_DIR/bin/keyrot-world"
# The partner and desk containers run as the host user, so they can write their bind-mounted
# directories on Linux too.
export WORLD_UID="$(id -u)" WORLD_GID="$(id -g)"

# The vendors' own MFT servers (vendor-<name> services in docker-compose.yml).
vendors() { sed -n 's/^  vendor-\([a-z][a-z0-9]*\):$/\1/p' "$WORLD_DIR/docker-compose.yml"; }
vendor_svcs() { vendors | sed 's/^/vendor-/' | tr '\n' ' '; }

ensure_secrets() {
  mkdir -p "$STATE_DIR" "$PARTNERS_DIR" "$VENDORS_DIR" "$STATE_DIR/keys" "$STATE_DIR/outbound"
  chmod 700 "$STATE_DIR" "$PARTNERS_DIR" "$VENDORS_DIR" "$STATE_DIR/keys"
  touch "$STATE_DIR/known_hosts"
  # Each vendor's admins have their own password for their own server; we never see it.
  local v
  for v in $(vendors); do
    mkdir -p "$VENDORS_DIR/$v" && chmod 700 "$VENDORS_DIR/$v"
    if [ ! -s "$VENDORS_DIR/$v/admin.password" ]; then
      (umask 077; head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' >"$VENDORS_DIR/$v/admin.password")
    fi
    (umask 077; printf 'SFTPGO_DEFAULT_ADMIN_PASSWORD=%s\n' "$(cat "$VENDORS_DIR/$v/admin.password")" >"$VENDORS_DIR/$v.env")
  done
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
  local v
  for v in $(vendors); do
    [ -e "$VENDORS_DIR/$v.env" ] || { mkdir -p "$VENDORS_DIR" && (umask 077; : >"$VENDORS_DIR/$v.env"); }
  done
  "${COMPOSE[@]}" "$@"
}

build_world_bin() {
  (cd "$REPO_DIR" && go build -o "$WORLD_BIN" ./cmd/keyrot-world)
}

# Everything except the MFT servers (ours and the vendors'): the desk, the partners, the vendors'
# support teams and our egress.
others() { "${COMPOSE[@]}" config --services | grep -v '^gateway$' | grep -v '^vendor-'; }

# The scenario this seed uses: a pack (SCENARIO=name) or the base.
scenario_in() {
  if [ -n "${SCENARIO:-}" ]; then
    [ -f "$WORLD_DIR/scenarios/$SCENARIO.yaml" ] || { echo "no scenario pack '$SCENARIO' in world/scenarios/" >&2; exit 2; }
    echo "$WORLD_DIR/scenarios/$SCENARIO.yaml"
  else
    echo "$WORLD_DIR/scenario.yaml"
  fi
}

seed() {
  ensure_secrets # idempotent: passwords are made once
  build_world_bin
  mkdir -p "$SIM_DIR" && chmod 755 "$SIM_DIR"
  "$WORLD_BIN" scenario --in "$(scenario_in)" --out "$SIM_DIR/scenario.yaml"
  rm -f "$SIM_DIR/chaos.jsonl"
  # A run that was stopped hard can leave a vendor paused (chaos: maintenance).
  # shellcheck disable=SC2046
  "${COMPOSE[@]}" unpause $(vendor_svcs) >/dev/null 2>&1 || true
  local svcs
  svcs="$(others | tr '\n' ' ')"
  # shellcheck disable=SC2086
  "${COMPOSE[@]}" stop $svcs >/dev/null 2>&1 || true
  # Build before the clock starts: at x1440 a 90 s image build would cost the world 1.5 sim days.
  # shellcheck disable=SC2086
  "${COMPOSE[@]}" build --quiet $svcs
  # The partners were given the gateway's host keys at onboarding (a trusted channel). Here the
  # gateway operators read them out of band from the container; this is world-side tooling,
  # never keyrot. Partners connect as gateway:2022 inside the world, tests as 127.0.0.1:2400.
  local hostkeys
  hostkeys="$("${COMPOSE[@]}" exec -T gateway sh -c 'cat /var/lib/sftpgo/id_*.pub')"
  { printf '%s\n' "$hostkeys" | sed 's/^/[gateway]:2022 /'
    printf '%s\n' "$hostkeys" | sed 's/^/[127.0.0.1]:2400 /'; } >"$PARTNERS_DIR/known_hosts"
  chmod 644 "$PARTNERS_DIR/known_hosts"
  # The same exchange outbound: each vendor gave us its host keys when we onboarded. Seeding
  # turns them into OUR known_hosts (keyrot's and our jobs').
  local v
  # shellcheck disable=SC2046
  "${COMPOSE[@]}" up -d --wait $(vendor_svcs) >/dev/null
  for v in $(vendors); do
    "${COMPOSE[@]}" exec -T "vendor-$v" sh -c 'cat /var/lib/sftpgo/id_*.pub' >"$VENDORS_DIR/$v/host_keys.pub"
  done
  rm -f "$SIM_DIR/desk.json"
  # A new run forgets the old one on OUR side too: old log lines would map to sim times weeks
  # before the new start (fake telemetry coverage), and keyrot's state would refer to tickets and
  # keys of a world that no longer exists. Empty the log only with the gateway stopped: SFTPGo
  # does not open it with O_APPEND, so emptied under a live gateway it goes on writing at its old
  # offset and the file restarts with a hole of NULs (what `logrotate copytruncate` does; keyrot
  # copes, but the world should not do it). Truncating keeps the file and its 0666 mode.
  "${COMPOSE[@]}" stop gateway >/dev/null
  : >"$STATE_DIR/gateway-logs/sftpgo.log"
  "${COMPOSE[@]}" up -d --wait gateway >/dev/null
  rm -rf "$STATE_DIR/keyrot"
  "$WORLD_BIN" clock --scenario "$SIM_DIR/scenario.yaml" --out "$SIM_DIR/clock.json" ${SIM_START:+--sim-start "$SIM_START"}
  "$WORLD_BIN" seed --api "$API_URL" --state "$STATE_DIR" --partners "$PARTNERS_DIR" \
    --scenario "$SIM_DIR/scenario.yaml" --clock "$SIM_DIR/clock.json" \
    --vendors "$VENDORS_DIR" --keys "$STATE_DIR/keys" --known-hosts "$STATE_DIR/known_hosts" \
    --outbound-log "$STATE_DIR/outbound/transfers.jsonl"
  # shellcheck disable=SC2086
  "${COMPOSE[@]}" up -d $svcs
  echo "  partners online: $(others | grep -c '^partner-') (docker compose -f world/docker-compose.yml logs -f partner-delta)"
  echo "  vendors online: $(vendors | wc -l | tr -d ' ') (logs: vendorops, egress)"
}

# run: one scenario pack, start to scorecard. The EDT operator's part (which key changes to
# start) comes from the pack; keyrot then runs on its own; the chaos runner plays the pack's
# chaos list beside it; the referee grades the result.
run_pack() {
  export SCENARIO="$1"
  scenario_in >/dev/null
  ensure_secrets
  # shellcheck disable=SC2046
  "${COMPOSE[@]}" up -d --wait gateway $(vendor_svcs) >/dev/null
  seed
  local k v RUN_REAL="" INBOUND="" OUTBOUND="" CHAOS=0 RUN_DAYS=""
  while IFS='=' read -r k v; do
    case "$k" in
      RUN_REAL) RUN_REAL="$v" ;; RUN_DAYS) RUN_DAYS="$v" ;; INBOUND) INBOUND="$v" ;;
      OUTBOUND) OUTBOUND="$v" ;; CHAOS) CHAOS="$v" ;;
    esac
  done < <("$WORLD_BIN" scenario --in "$SIM_DIR/scenario.yaml" --run-env)
  cd "$REPO_DIR"
  local keyrot=("$REPO_DIR/bin/keyrot" -i "$WORLD_DIR/inventory.yaml")
  local accounts="" a
  for a in ${INBOUND//,/ }; do
    if [ "$a" = due ]; then "${keyrot[@]}" campaign start; else accounts="${accounts:+$accounts,}$a"; fi
  done
  [ -z "$accounts" ] || "${keyrot[@]}" campaign start --account "$accounts"
  [ -z "$OUTBOUND" ] || "${keyrot[@]}" campaign start --endpoint "$OUTBOUND" --reason "scheduled key change (scenario $SCENARIO)"
  CHAOS_PID=""
  if [ "$CHAOS" != 0 ]; then
    "$WORLD_BIN" chaos --scenario "$SIM_DIR/scenario.yaml" --clock "$SIM_DIR/clock.json" --log "$SIM_DIR/chaos.jsonl" \
      --partners "$PARTNERS_DIR" --compose-file "$WORLD_DIR/docker-compose.yml" &
    CHAOS_PID=$!
    # Never leave a vendor paused: the runner ends what it started when told to stop.
    trap '[ -z "$CHAOS_PID" ] || kill -INT "$CHAOS_PID" 2>/dev/null || true' EXIT
  fi
  echo "  scenario $SCENARIO: $RUN_DAYS sim days ($RUN_REAL real), $CHAOS chaos event(s); keyrot runs on its own"
  "${keyrot[@]}" campaign run --every 1s --for "$RUN_REAL"
  if [ -n "$CHAOS_PID" ]; then
    kill -INT "$CHAOS_PID" 2>/dev/null || true
    wait "$CHAOS_PID" || true
    CHAOS_PID=""
  fi
  "${keyrot[@]}" campaign status || true
  echo
  "$WORLD_BIN" score --scenario "$SIM_DIR/scenario.yaml" --chaos "$SIM_DIR/chaos.jsonl"
}

case "${1:-}" in
  run)
    run_pack "${2:?usage: world.sh run SCENARIO (a name in world/scenarios/)}"
    ;;
  up)
    ensure_secrets
    # shellcheck disable=SC2046
    "${COMPOSE[@]}" up -d --wait gateway $(vendor_svcs)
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
    rm -rf "$STATE_DIR" "$PARTNERS_DIR" "$VENDORS_DIR" "$SIM_DIR"
    "$0" up
    ;;
  *)
    echo "usage: $0 up|seed|down|reset|run SCENARIO" >&2
    exit 2
    ;;
esac
