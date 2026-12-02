# keyrot lab: "internal-gw", an SFTP gateway WE operate, managed through AWS Systems Manager as a
# hybrid (non-EC2) node. keyrot edits its authorized_keys with Run Command, not over SSH.
FROM debian:bookworm-slim
ARG SSM_REGION=us-east-2
# svc_edt gets password '*' (no usable password) rather than `passwd -l`: OpenSSH without PAM
# refuses even key logins for a locked ('!') account ("User svc_edt not allowed because account
# is locked") - a real-world cause of AUTH_FAILED (see docs/RUNBOOK.md, AUTH_FAILED table).
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-server ca-certificates curl \
 && arch="$(dpkg --print-architecture)" \
 && curl -fsSLo /tmp/ssm.deb "https://s3.${SSM_REGION}.amazonaws.com/amazon-ssm-${SSM_REGION}/latest/debian_${arch}/amazon-ssm-agent.deb" \
 && dpkg -i /tmp/ssm.deb && rm -f /tmp/ssm.deb \
 && apt-get purge -y curl && apt-get autoremove -y && rm -rf /var/lib/apt/lists/* \
 && useradd -m -s /bin/bash svc_edt \
 && usermod -p '*' svc_edt \
 && install -d -o svc_edt -g svc_edt -m 700 /home/svc_edt/.ssh \
 && install -d -o svc_edt -g svc_edt -m 755 /home/svc_edt/upload \
 && touch /home/svc_edt/.ssh/authorized_keys && chown svc_edt:svc_edt /home/svc_edt/.ssh/authorized_keys \
 && chmod 600 /home/svc_edt/.ssh/authorized_keys && mkdir -p /run/sshd
COPY sshd_config /etc/ssh/sshd_config
COPY entrypoint.sh /entrypoint.sh
EXPOSE 2222
ENTRYPOINT ["/entrypoint.sh"]
