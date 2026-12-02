#!/usr/bin/env bash
# scripts/demo.sh - the 60-second keyrot demo: scan -> audit -> rotate-all (with a live transfer
# job running) -> audit again -> HTML report. Requires the lab to be up (make lab-up).
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
KEYROT=./bin/keyrot
PAUSE="${DEMO_PAUSE:-1}"

step() { printf '\n\033[1;36m━━ %s\033[0m\n' "$*"; sleep "$PAUSE"; }
run()  { printf '\033[2m$ %s\033[0m\n' "$*"; "$@"; }

step "0/5  Reset the lab to its seeded (deliberately messy) state"
./lab/bootstrap.sh >/dev/null && echo "lab reset: 3 SFTP + 1 FTPS vendor, mixed-quality keys and certificates, pinned host keys"

step "1/5  Inventory: what keys and certificates does each vendor trust?"
run $KEYROT scan --all

step "2/5  Audit against policy (exit 2 = violations)"
run $KEYROT audit
echo "exit code: $?"

step "3/5  Rotate every vendor, while a transfer job hits vendor-a every 50ms"
$KEYROT transfer --host vendor-a --duration 8s --interval 50ms > .keyrot/demo-transfer.log 2>&1 &
JOB=$!
sleep 1
run $KEYROT rotate --all --concurrency 2
wait $JOB
echo
echo "transfer job during rotation:"
tail -1 .keyrot/demo-transfer.log

step "4/5  Audit again"
run $KEYROT audit
echo "exit code: $?"

step "5/5  KPI report"
run $KEYROT report -o report.html
echo "open report.html"
