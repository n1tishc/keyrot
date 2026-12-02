#!/usr/bin/env bash
# lab/ssm/down.sh - deregister internal-gw from Systems Manager and remove the container and its
# volumes. Run before `terraform destroy` (make ssm-down does both). Safe to re-run.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

mi="" region=""
if docker inspect keyrot-internal-gw >/dev/null 2>&1; then
  reg=$(docker exec keyrot-internal-gw cat /var/lib/amazon/ssm/registration 2>/dev/null || true)
  mi=$(sed -n 's/.*"ManagedInstanceID":"\([^"]*\)".*/\1/p' <<<"$reg")
  region=$(sed -n 's/.*"Region":"\([^"]*\)".*/\1/p' <<<"$reg")
fi
if [[ -n $mi ]]; then
  aws ssm deregister-managed-instance --region "$region" --instance-id "$mi"
  echo "deregistered $mi"
else
  echo "no registered internal-gw container found (already deregistered?)"
fi
docker compose -f lab/docker-compose.yml --profile ssm rm -sfv internal-gw >/dev/null 2>&1 || true
docker volume rm -f lab_internal-gw-ssm lab_internal-gw-hostkeys >/dev/null 2>&1 || true
rm -f lab/.keys/ssm.env inventory.ssm.yaml
