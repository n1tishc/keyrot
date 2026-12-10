#!/usr/bin/env bash
# lab/fleet/fleet-ops.sh <fleet-NN> get | put <bundle.pem>
#
# keyrot's trust_exchange hook for the fleet's FTPS vendors (fleet-17 .. fleet-20). Same contract
# as lab/vendor-ops.sh: it plays the vendor's operations team / MFT admin API.
#   get         print the PEM bundle of client certificates the vendor trusts for our account
#   put FILE    replace that list with FILE, atomically on the vendor side
set -euo pipefail

vendor=${1:?usage: $0 <fleet-NN> get|put FILE}
op=${2:?usage: $0 <fleet-NN> get|put FILE}
case $vendor in
  fleet-17|fleet-18|fleet-19|fleet-20) ;;
  *) echo "no certificate trust list for $vendor" >&2; exit 2 ;;
esac
c="keyrot-$vendor"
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
