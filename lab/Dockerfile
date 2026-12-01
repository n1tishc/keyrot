# Vendor SFTP endpoint for the keyrot lab.
#
# Base: linuxserver/openssh-server (Alpine, OpenSSH 10.x, multi-arch).
# Additions:
#   * python3        - so Ansible modules (ansible.posix.authorized_key) can run on the "vendor"
#   * LogLevel VERBOSE - sshd logs the fingerprint of every accepted/rejected key, which is
#                        what you want in an RCA ("which key did the client actually offer?")
#
# NOTE: the image's init copies /etc/ssh/sshd_config to /config/sshd/sshd_config only when the
# latter does not exist yet, so this change applies to fresh volumes (make lab-reset).
FROM lscr.io/linuxserver/openssh-server:10.3_p1-r2-ls245

RUN apk add --no-cache python3 \
 && sed -i 's/^#\?LogLevel .*/LogLevel VERBOSE/' /etc/ssh/sshd_config \
 && grep -q '^LogLevel VERBOSE' /etc/ssh/sshd_config
