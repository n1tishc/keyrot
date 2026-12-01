#!/usr/bin/env bash
# Seed the first SSH client key for the Transfer Family user (keyrot rotates it from then on).
# Keys are owned by keyrot, not Terraform - see the note in main.tf.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TF="terraform -chdir=$ROOT/terraform/aws"
KEYS="$ROOT/lab/.keys"
NAME=aws-transfer

server_id=$($TF output -raw server_id)
user=$($TF output -raw user_name)
region=$($TF console <<<'var.region' | tr -d '"')

umask 077
mkdir -p "$KEYS/$NAME"
key="$KEYS/$NAME/initial_ed25519"
if [[ ! -f $key ]]; then
  ssh-keygen -q -t ed25519 -N "" -C "keyrot created=$(date -u +%F) host=$NAME" -f "$key"
fi

aws transfer import-ssh-public-key --region "$region" \
  --server-id "$server_id" --user-name "$user" \
  --ssh-public-key-body "$(cat "$key.pub")" >/dev/null
ln -sfn "$NAME/initial_ed25519" "$KEYS/$NAME.current"
echo "imported $(ssh-keygen -lf "$key.pub" | awk '{print $2}') for $user on $server_id"
