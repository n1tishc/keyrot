#!/usr/bin/env bash
# scripts/check-no-keys.sh [file] - fail if private key material is in git history (or in [file],
# for testing this script), or if key files are tracked.
#
# A leak is a private-key PEM/OpenSSH header followed by a key body: a base64 line or a legacy
# encrypted-PEM "Proc-Type: 4,ENCRYPTED" header on the next line (a key file or pasted key in a
# diff), or base64 right after an escaped newline on the same line (a key inside a JSON/YAML/Go
# string). A bare header string with no real body, e.g. a test building
# a deliberately malformed block, is not a key.
set -euo pipefail

scan() {
  awk '
    /-----BEGIN ([A-Z]+ )?PRIVATE KEY-----/ {
      if ($0 ~ /PRIVATE KEY-----(\\r)?\\n[A-Za-z0-9+\/=]{40,}/) { print FILENAME ": " $0; found=1 }
      hdr=NR; line=$0; next
    }
    hdr && NR==hdr+1 {
      body=$0; sub(/^[-+ ]/, "", body)
      # base64 key body, or a legacy encrypted PEM key (RFC 1421 headers come first)
      if (body ~ /^[A-Za-z0-9+\/=]{40,}$/ || body ~ /^Proc-Type: 4,ENCRYPTED/) { print line; found=1 }
      hdr=0
    }
    END { exit found ? 1 : 0 }
  ' "$@"
}

if [[ $# -gt 0 ]]; then
  scan "$1" && exit 0
  echo "private key material found in $1" >&2
  exit 1
fi

if ! git log --all -p | scan -; then
  echo "::error::private key material found in git history"
  exit 1
fi
if git ls-files | grep -E '(^|/)lab/\.keys/|\.pem$|(^|/)id_(rsa|ed25519|ecdsa)'; then
  echo "::error::key files are tracked by git"
  exit 1
fi
echo "no private key material in git history or tracked files"
