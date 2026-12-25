#!/bin/sh
# Restores a backup into an empty database and verifies the audit trail against
# the digest recorded at backup time. Usage: restore.sh <dump> <digest.json>
set -eu

dump="${1:?usage: restore.sh <dump> <digest.json>}"
digest_file="${2:?usage: restore.sh <dump> <digest.json>}"
: "${TRIAD_DATABASE_URL:?set TRIAD_DATABASE_URL}"

pg_restore --clean --if-exists --no-owner --dbname "${TRIAD_DATABASE_URL}" "${dump}"
expected="$(sed -n 's/.*"digest":"\([^"]*\)".*/\1/p' "${digest_file}")"
actual="$(triad-governance audit-digest | sed -n 's/.*"digest":"\([^"]*\)".*/\1/p')"
if [ "${expected}" != "${actual}" ]; then
    echo "audit digest mismatch: expected ${expected}, got ${actual}" >&2
    exit 1
fi
echo "restore verified: audit digest ${actual}"
