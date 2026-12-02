#!/bin/sh
set -eu
mkdir -p /var/lib/vendor/tls /var/lib/vendor/trust
# The server certificate is the vendor's identity; created once per volume, pinned by keyrot.
if [ ! -s /var/lib/vendor/tls/server.key ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 397 \
    -subj "/CN=ftps.delta-logistics.example/O=Delta Logistics" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
    -keyout /var/lib/vendor/tls/server.key -out /var/lib/vendor/tls/server.crt 2>/dev/null
  chmod 600 /var/lib/vendor/tls/server.key
fi
touch /var/lib/vendor/trust/clients.pem
exec tcpsvd -vE 0.0.0.0 21 /usr/sbin/vsftpd /etc/vsftpd/vsftpd.conf
