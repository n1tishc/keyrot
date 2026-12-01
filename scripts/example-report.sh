#!/usr/bin/env bash
# scripts/example-report.sh <out-dir> - build the public example report (GitHub Pages).
#
# Runs a realistic history against the lab so every KPI on the page is backed by real events:
#   fleet rotation (2 rotated, 1 outside its window) -> vendor-c StrictModes outage (failed,
#   no changes) -> rollback drill -> vendor-b host key change (fail closed, audited acceptance)
#
# Intended for CI or a fresh clone: it uses the normal .keyrot state dir and refuses to mix its
# history into an existing one.  Requires: make lab-up && make build.
set -euo pipefail

OUT="${1:?usage: $0 <out-dir>}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
K=./bin/keyrot

if [[ -s .keyrot/audit.log.jsonl && "${FORCE:-}" != 1 ]]; then
  echo "refusing: .keyrot/ already has history (run on a fresh clone/CI, or 'make lab-reset' first, or FORCE=1)" >&2
  exit 1
fi

say() { printf '\n== %s\n' "$*"; }

say "reset lab"
./lab/bootstrap.sh >/dev/null

say "inventory + audit"
$K scan --all >/dev/null
$K audit >/dev/null || true # exit 2 = violations, expected

say "fleet rotation"
$K rotate --all --concurrency 2 --grace 1s | tail -6

say "vendor-c outage: ~/.ssh made world-writable (StrictModes)"
make -s break-vendor-c >/dev/null
$K rotate --host vendor-c | tail -4 || true
make -s fix-vendor-c

say "quarterly rollback drill on vendor-a"
$K rotate --host vendor-a --grace 0 --drill-fail-at VERIFY_REVOKED | tail -3 || true

say "vendor-b rebuilds its server: host key change"
make -s rotate-vendor-b-hostkey >/dev/null
$K scan --host vendor-b >/dev/null 2>&1 || true # HOST_KEY_MISMATCH, fails closed
fp=$(docker exec keyrot-vendor-b ssh-keygen -lf /config/ssh_host_keys/ssh_host_ed25519_key.pub | awk '{print $2}')
$K hostkey accept --host vendor-b --fingerprint "$fp" --ticket CHG-1042

say "report"
mkdir -p "$OUT"
sha="${GITHUB_SHA:-$(git rev-parse HEAD)}"
$K report -o "$OUT/index.html" \
  --note "Example report, generated automatically by GitHub Actions against the docker-compose vendor lab (commit ${sha:0:7}, $(date -u +'%Y-%m-%d %H:%M UTC'))"
touch "$OUT/.nojekyll"
