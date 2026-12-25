#!/bin/sh
# Backs up the platform database and records the audit digest from the same
# exported snapshot, so a restore can be verified without a write-window race.
# Usage: backup.sh <output-directory>
set -eu

out="${1:?usage: backup.sh <output-directory>}"
: "${TRIAD_DATABASE_URL:?set TRIAD_DATABASE_URL}"

triad-governance backup "${out}"
