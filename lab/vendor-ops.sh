#!/usr/bin/env bash
# lab/vendor-ops.sh <vendor> get | put <bundle.pem>
#
# keyrot's `trust_exchange` hook for the lab's certificate vendors. It stands in for the vendor's
# side of a certificate change - their operations team, MFT admin portal or API:
#
#   get         print the PEM bundle of client certificates the vendor trusts for our account
#   put FILE    replace that list with FILE, atomically (write temp + rename on the vendor side)
#
# keyrot decides WHAT the list should be and verifies the result by reading it back; this
# script only stores bytes. In production the same two verbs would wrap the vendor's API, or
# open a change ticket and wait for the vendor to confirm.
set -euo pipefail

vendor=${1:?usage: $0 <vendor> get|put FILE}
op=${2:?usage: $0 <vendor> get|put FILE}
c="keyrot-$vendor"

case $vendor in
  vendor-d) # vsftpd: ca_certs_file holding each client's self-signed certificate
    trust=/var/lib/vendor/trust/clients.pem
    case $op in
      get) docker exec "$c" cat "$trust" ;;
      put)
        file=${3:?put needs a file}
        grep -q 'BEGIN CERTIFICATE' "$file" || { echo "refusing to install an empty trust list" >&2; exit 2; }
        docker exec -i "$c" sh -c "cat > $trust.new && chmod 644 $trust.new && mv -f $trust.new $trust" < "$file"
        ;;
      *) echo "unknown operation: $op" >&2; exit 2 ;;
    esac
    ;;
  *) echo "no certificate trust list for $vendor" >&2; exit 2 ;;
esac
