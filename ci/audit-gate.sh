#!/usr/bin/env bash
# Release and CI audit gate: any vulnerability advisory for Cargo.lock fails it.
# Policy: the repository's own .cargo/audit.toml if one is ever reviewed in (none today). Nothing else.
# Usage, from anywhere: bash ci/audit-gate.sh [--install-only]
# Warnings (unmaintained, unsound, yanked) are printed and do not fail. Set CARGO_INSTALL_ROOT to
# install the tool outside ~/.cargo; the local checks use /tmp/m7-tools. (v0.4.0 M7, F6)
set -euo pipefail
CARGO_AUDIT_VERSION=0.23.0
# 1. Arguments first: nothing is installed or fetched for a bad call
case "$#:${1:-}" in
  0:)               MODE=audit ;;
  1:--install-only) MODE=install ;;
  *) echo "usage: bash ci/audit-gate.sh [--install-only]" >&2; exit 2 ;;
esac
ROOT=$(cd "$(dirname "$0")/.." && pwd)
# 2. Policy check before installing: only a reviewed repository config may set the policy
if [ "$MODE" = audit ]; then
  HOME_CFG="${CARGO_HOME:-$HOME/.cargo}/audit.toml"
  if [ ! -f "$ROOT/.cargo/audit.toml" ] && [ -f "$HOME_CFG" ]; then
    echo "audit gate: refusing to run: $HOME_CFG would set the audit policy" >&2; exit 2
  fi
fi
# 3. Install exactly the pinned version, then require exactly that version
BIN_DIR="${CARGO_INSTALL_ROOT:-${CARGO_HOME:-$HOME/.cargo}}/bin"
cargo install cargo-audit --version "=$CARGO_AUDIT_VERSION" --locked
AUDIT="$BIN_DIR/cargo-audit"
OUT=$("$AUDIT" audit --version) || { echo "audit gate: $AUDIT audit --version failed" >&2; exit 2; }
# Exactly one line: a program name, one space, one version token, nothing else
if [ "$(printf '%s\n' "$OUT" | wc -l)" -ne 1 ] || ! [[ "$OUT" =~ ^[A-Za-z][A-Za-z-]*\ ([^[:space:]]+)$ ]]; then
  echo "audit gate: unexpected version output from $AUDIT: $OUT" >&2; exit 2
fi
if [ "${BASH_REMATCH[1]}" != "$CARGO_AUDIT_VERSION" ]; then
  echo "audit gate: $AUDIT is version ${BASH_REMATCH[1]}, not exactly $CARGO_AUDIT_VERSION" >&2; exit 2
fi
if [ "$MODE" = install ]; then echo "$AUDIT"; exit 0; fi
# 4. Audit the real lock file from the repository root
cd "$ROOT"
[ ! -f .cargo/audit.toml ] || { echo "audit gate: policy from .cargo/audit.toml:"; cat .cargo/audit.toml; }
exec "$AUDIT" audit --file "$ROOT/Cargo.lock"
