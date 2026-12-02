#!/bin/sh
set -eu
# Host keys live in a volume so the pin survives container restarts.
mkdir -p /etc/ssh/keys
[ -s /etc/ssh/keys/ssh_host_ed25519_key ] || ssh-keygen -q -t ed25519 -N "" -f /etc/ssh/keys/ssh_host_ed25519_key
[ -s /etc/ssh/keys/ssh_host_ecdsa_key ] || ssh-keygen -q -t ecdsa -N "" -f /etc/ssh/keys/ssh_host_ecdsa_key

# Register with Systems Manager once (the registration lives in a volume). The activation code
# and id come from `make ssm-up` via lab/.keys/ssm.env; they are single-use and expire in 24h.
if [ ! -s /var/lib/amazon/ssm/registration ]; then
  : "${SSM_ACTIVATION_CODE:?set SSM_ACTIVATION_CODE}" "${SSM_ACTIVATION_ID:?set SSM_ACTIVATION_ID}" "${SSM_REGION:?set SSM_REGION}"
  amazon-ssm-agent -register -y -code "$SSM_ACTIVATION_CODE" -id "$SSM_ACTIVATION_ID" -region "$SSM_REGION"
fi
/usr/sbin/sshd -D -e &
exec /usr/bin/amazon-ssm-agent
