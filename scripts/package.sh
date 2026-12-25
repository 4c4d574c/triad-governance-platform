#!/bin/sh
# Builds the offline delivery archive: binary, migrations, contract, operations
# notes, a file manifest and SHA-256 sums. Run from the repository root.
set -eu

version="$(awk -F'"' '/^version/ {print $2; exit}' Cargo.toml)"
dist="dist/triad-governance-${version}"
rm -rf "${dist}"
mkdir -p "${dist}/bin" "${dist}/migrations" "${dist}/docs"

cargo build --release --locked
cp target/release/triad-governance "${dist}/bin/"
cp migrations/*.sql "${dist}/migrations/"
cp openapi.yaml README.md "${dist}/docs/"
cp scripts/backup.sh scripts/restore.sh "${dist}/" 2>/dev/null || true

cat > "${dist}/MANIFEST.txt" <<EOF
triad-governance ${version}
built_at_utc $(date -u +%Y-%m-%dT%H:%M:%SZ)
rustc $(rustc --version)
EOF

(cd "${dist}" && find . -type f ! -name SHA256SUMS | sort | while read -r file; do
    sha256sum "${file#./}"
done > SHA256SUMS)

echo "package ready: ${dist}"
echo "verify with: (cd ${dist} && sha256sum -c SHA256SUMS)"
