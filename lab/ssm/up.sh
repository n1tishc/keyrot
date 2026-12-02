#!/usr/bin/env bash
# lab/ssm/up.sh - start internal-gw and register it as an SSM hybrid node, then seed it and write
# inventory.ssm.yaml. Activation id/code come from the environment (SSM_ACTIVATION_ID,
# SSM_ACTIVATION_CODE, SSM_REGION) or from `terraform -chdir=terraform/ssm output`.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
TF="terraform -chdir=terraform/ssm"

id=${SSM_ACTIVATION_ID:-$($TF output -raw activation_id)}
code=${SSM_ACTIVATION_CODE:-$($TF output -raw activation_code)}
region=${SSM_REGION:-$($TF output -raw region)}

umask 077
mkdir -p lab/.keys
printf 'SSM_ACTIVATION_ID=%s\nSSM_ACTIVATION_CODE=%s\nSSM_REGION=%s\n' "$id" "$code" "$region" > lab/.keys/ssm.env

docker compose -f lab/docker-compose.yml --profile ssm up -d --build --wait internal-gw
mi=$(docker exec keyrot-internal-gw cat /var/lib/amazon/ssm/registration | sed -n 's/.*"ManagedInstanceID":"\([^"]*\)".*/\1/p')
[[ $mi == mi-* ]] || { echo "registration failed (see: docker logs keyrot-internal-gw)" >&2; exit 1; }
echo "internal-gw registered as $mi in $region"

./lab/bootstrap.sh
./lab/ssm/render-inventory.sh "$mi" "$region" > inventory.ssm.yaml
echo "wrote inventory.ssm.yaml. Try: ./bin/keyrot -i inventory.ssm.yaml scan --all"
