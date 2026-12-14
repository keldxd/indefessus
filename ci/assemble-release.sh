#!/usr/bin/env bash
# Checks the files handed over by the build and sbom jobs and writes SHA256SUMS (v0.4.0 M7, F6).
#
# Usage: bash ci/assemble-release.sh DIST VERSION EXPECTED_SBOM_SHA256
# DIST must hold exactly the five binaries, their five .sha256 files and
# indefessus-VERSION.spdx.json. On success it writes DIST/SHA256SUMS (one line per binary)
# and prints that file's own SHA-256, and nothing else, on standard output.
# Anything unexpected fails with a message naming the file.
set -euo pipefail
export LC_ALL=C
BINS=(indefessus-linux-x86_64 indefessus-linux-arm64 indefessus-macos-arm64 indefessus-macos-x86_64 indefessus-windows-x86_64.exe)
fail() { echo "assemble: FAIL: $*" >&2; exit 1; }
[ $# -eq 3 ] || { echo "usage: bash ci/assemble-release.sh DIST VERSION EXPECTED_SBOM_SHA256" >&2; exit 2; }
DIST=$1 VERSION=$2 EXPECTED_SBOM=$3
[[ "$VERSION" =~ ^[0-9A-Za-z.+-]+$ ]] || fail "unexpected version string '$VERSION'"
[[ "$EXPECTED_SBOM" =~ ^[0-9a-f]{64}$ ]] || fail "expected SBOM digest is not 64 hex characters"
[ -d "$DIST" ] || fail "$DIST is not a folder"
SBOM="indefessus-$VERSION.spdx.json"
sha() { sha256sum "$1" | cut -c1-64; }

# 1. Exactly the 11 expected files, nothing else (SHA256SUMS must not exist yet)
want=$( { printf '%s\n' "${BINS[@]}"; for b in "${BINS[@]}"; do echo "$b.sha256"; done; echo "$SBOM"; } | sort)
got=$(cd "$DIST" && find . -mindepth 1 -maxdepth 1 -printf '%f\n' | sort)
if [ "$got" != "$want" ]; then
  echo "assemble: expected, then found:" >&2
  diff <(echo "$want") <(echo "$got") >&2 || true
  fail "$DIST does not hold exactly the 11 expected files"
fi
for f in $want; do [ -f "$DIST/$f" ] && [ ! -L "$DIST/$f" ] || fail "$f is not a regular file"; done

# 2 and 3. Each .sha256 is one well-formed LF line naming its own binary, and matches it
for b in "${BINS[@]}"; do
  s="$DIST/$b.sha256"
  [ "$(wc -l < "$s")" -eq 1 ] && [ "$(tail -c 1 "$s" | od -An -c | tr -d ' ')" = '\n' ] || fail "$b.sha256 is not exactly one line ending in LF"
  ! grep -q $'\r' "$s" || fail "$b.sha256 contains a carriage return"
  line=$(cat "$s")
  [[ "$line" =~ ^([0-9a-f]{64})\ [\ *](.+)$ ]] || fail "$b.sha256 is not '<64 hex> <space or *><name>'"
  [ "${BASH_REMATCH[2]}" = "$b" ] || fail "$b.sha256 names '${BASH_REMATCH[2]}', not $b"
  [ "${BASH_REMATCH[1]}" = "$(sha "$DIST/$b")" ] || fail "$b does not match its .sha256"
done

# 4. The SBOM is the one the sbom job attested
[ "$(sha "$DIST/$SBOM")" = "$EXPECTED_SBOM" ] || fail "$SBOM does not match the sbom job's digest"

# 5. SHA256SUMS: exactly the five binaries, sorted, two-space format, LF endings
tmp="$DIST/.SHA256SUMS.tmp"
for b in "${BINS[@]}"; do printf '%s  %s\n' "$(sha "$DIST/$b")" "$b"; done | sort -k2 > "$tmp"
mv -f "$tmp" "$DIST/SHA256SUMS"
[ "$(wc -l < "$DIST/SHA256SUMS")" -eq 5 ] || fail "SHA256SUMS does not have exactly five lines"

# 6. Self-check: five OK lines and nothing else
out=$(cd "$DIST" && sha256sum -c SHA256SUMS)
[ "$(echo "$out" | grep -c ': OK$')" -eq 5 ] && [ "$(echo "$out" | wc -l)" -eq 5 ] || fail "sha256sum -c SHA256SUMS did not give exactly five OK lines"

# 7. The manifest's own digest, for the job output sums_sha256
sha "$DIST/SHA256SUMS"
