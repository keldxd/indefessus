#!/usr/bin/env bash
# Local commands need no network (v0.4.0 M6, F7a).
#
# Runs `selftest`, `scenarios`, `report --html` and `report --json` inside a Linux network
# namespace, after checking that the namespace really has no network. Every check prints its own
# line. The script ends with exactly one of:
#   NO-NETWORK: PASSED   (exit 0) every check passed
#   NO-NETWORK: FAILED   (exit 1) a check failed, or the positive control could not be made
#   NO-NETWORK: NOT RUN  (exit 2) no namespace could be made here; this is never a pass
#
# The controls contact nothing outside this machine: no DNS, no web request. 192.0.2.1 is
# reserved for documentation (TEST-NET-1, RFC 5737) and never routed. Outside the namespace the
# script only asks the routing table for it (no packet is sent); inside, there must be no route
# and a connection attempt must fail at once.
#
# sudo is used only in GitHub Actions (GITHUB_ACTIONS=true), on the throwaway runner, to lift
# Ubuntu's restriction on unprivileged user namespaces, or else to make the namespace as root and
# drop back to the runner user with setpriv. Locally it never uses sudo. Indefessus itself never
# runs as root, and never as uid 0 inside a namespace either.
#
# Usage, from anywhere in the repository, after `cargo build --release --locked`:
#   bash ci/no-network.sh
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
BIN="${INDEFESSUS_BIN:-$PWD/target/release/indefessus}"
GOLDEN="$PWD/tests/fixtures/selftest-summary.txt"
ADDR=192.0.2.1

line() { printf '  %-18s %s\n' "$1" "$2"; }
finish() { echo "NO-NETWORK: $1"; exit "$2"; }
failed() { line "$1" "FAILED: $2"; finish FAILED 1; }

echo "No-network check: selftest, scenarios and report run with no network"
[ "$(id -u)" != 0 ] || failed setup "run this as your normal user, never as root"
for tool in unshare ip timeout python3 cargo; do
    command -v "$tool" >/dev/null 2>&1 || failed setup "$tool is not installed"
done
[ -x "$BIN" ] || failed setup "no release binary at $BIN (build it with: cargo build --release --locked)"
[ -f "$GOLDEN" ] || failed setup "no golden summary at $GOLDEN"
WORK=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/indefessus-no-network.XXXXXX") || failed setup "could not make a temporary folder"
chmod 755 "$WORK"
trap 'rm -rf "$WORK"' EXIT

# 1. A stored run for `report`, written outside the namespace with the scripted network
FIXTURE="$WORK/fixture"
if INDEFESSUS_OFFLINE_FIXTURE="$FIXTURE" cargo test --locked --bin indefessus -- --ignored --exact tests::write_offline_fixture > "$WORK/fixture.log" 2>&1 \
    && grep -q "^test tests::write_offline_fixture ... ok$" "$WORK/fixture.log" && [ -f "$FIXTURE/indefessus.toml" ]; then
    line fixture "a checked run was stored (scripted network, no password read)"
else
    tail -20 "$WORK/fixture.log"
    failed fixture "could not write the stored run"
fi

# 2. The namespace
MODE=""
HOW=""
if unshare -rn true 2>/dev/null; then
    MODE=user
    HOW="unprivileged user namespace"
elif [ "${GITHUB_ACTIONS:-}" = true ]; then
    if sudo -n sysctl -q -w kernel.apparmor_restrict_unprivileged_userns=0 >/dev/null 2>&1 && unshare -rn true 2>/dev/null; then
        MODE=user
        HOW="unprivileged user namespace, after lifting the runner's AppArmor restriction"
    elif command -v setpriv >/dev/null 2>&1 && sudo -n unshare --net true 2>/dev/null; then
        MODE=root
        HOW="made as root; Indefessus runs as uid $(id -u) through setpriv"
    fi
fi
if [ -z "$MODE" ]; then
    line namespace "NOT RUN: no network namespace can be made here without sudo"
    finish "NOT RUN" 2
fi
line namespace "created ($HOW)"

# 3. The positive control: outside, the routing table has a route to the reserved address
if OUT=$(ip route get "$ADDR" 2>&1); then
    line "outside route" "found (positive control): $(printf '%s' "$OUT" | head -1)"
else
    line "outside route" "CONTROL INVALID: no route to $ADDR even outside ($OUT), so no route inside would prove nothing"
    finish FAILED 1
fi

# 4. Everything else runs inside the namespace
cat > "$WORK/inside.sh" << 'INSIDE_EOF'
#!/usr/bin/env bash
set -uo pipefail
MODE=$1 BIN=$2 GOLDEN=$3 FIXTURE=$4 WORK=$5 OUTER_UID=$6 OUTER_GID=$7
ADDR=192.0.2.1
line() { printf '  %-18s %s\n' "$1" "$2"; }
bad() { line "$1" "FAILED: $2"; exit 1; }

# How Indefessus is started: as the caller's own user, never as uid 0. In the unprivileged mode
# this shell is uid 0 of a user namespace whose only mapping is that uid to the caller's own uid
# (`unshare -r`). A nested user namespace made with `--map-user=<uid> --map-group=<gid>` maps the
# current uid and gid (0 here) to the caller's numbers, so inside it the process is the caller's
# uid and gid again, and the kernel resolves both maps back to the same uid and gid outside.
if [ "$MODE" = root ]; then
    as_user() { setpriv --reuid="$OUTER_UID" --regid="$OUTER_GID" --init-groups -- "$@"; }
else
    if ! unshare --help 2>&1 | grep -q -- '--map-user'; then
        line "indefessus user" "NOT RUN: this unshare cannot map back to your own user (util-linux 2.38 or newer is needed), and Indefessus is never run as uid 0"
        exit 2
    fi
    as_user() { unshare --user --map-user="$OUTER_UID" --map-group="$OUTER_GID" -- "$@"; }
fi

ip link set lo up || bad loopback "could not bring up lo (the self-test's listener needs 127.0.0.1)"
IFACES=$(ip -o link show | awk -F': ' '{print $2}' | sed 's/@.*//' | sort | tr '\n' ' ' | sed 's/ $//')
[ "$IFACES" = lo ] || bad "inside interfaces" "expected only lo, found: $IFACES"
line "inside interfaces" "only lo"

if ROUTE=$(ip route get "$ADDR" 2>&1); then
    bad "inside route" "a route to $ADDR exists: $ROUTE"
fi
case "$ROUTE" in
    *nreachable*) line "inside route" "none ($ROUTE)" ;;
    *) bad "inside route" "no route, but not for the expected reason: $ROUTE" ;;
esac

OUT=$(as_user timeout 5 bash -c "exec 3<>/dev/tcp/$ADDR/80" 2>&1)
RC=$?
[ "$RC" != 0 ] || bad "inside connect" "connected to $ADDR:80"
[ "$RC" != 124 ] || bad "inside connect" "no answer within 5 seconds, so a route existed"
case "$OUT" in
    *nreachable*) line "inside connect" "refused at once (exit $RC)" ;;
    *) bad "inside connect" "failed, but not as unreachable (exit $RC): $OUT" ;;
esac

# Indefessus must run as the caller's own uid and gid, and what it writes must be owned by them
U=$(as_user sh -c 'echo "$(id -u):$(id -g)"') || bad "indefessus user" "could not start a process as your user"
[ "$U" = "$OUTER_UID:$OUTER_GID" ] || bad "indefessus user" "it would run as $U, not as $OUTER_UID:$OUTER_GID"
as_user touch "$WORK/owner-check" || bad "indefessus user" "could not write in $WORK as your user"
OWNER=$(as_user stat -c %u:%g "$WORK/owner-check")
[ "$OWNER" = "$OUTER_UID:$OUTER_GID" ] || bad "indefessus user" "a file it writes is owned by $OWNER, not $OUTER_UID:$OUTER_GID"
line "indefessus user" "uid $OUTER_UID, gid $OUTER_GID (your own user, not root); its files are yours"

cd "$WORK" || bad setup "cannot enter $WORK"
as_user "$BIN" selftest > "$WORK/selftest.out" 2>&1
RC=$?
[ "$RC" = 0 ] || { tail -20 "$WORK/selftest.out"; bad selftest "exit $RC"; }
sed -n '/^==== self-test summary ====$/{n;p;n;p;n;p;n;p;q}' "$WORK/selftest.out" > "$WORK/summary.txt"
if ! diff "$GOLDEN" "$WORK/summary.txt" > "$WORK/summary.diff"; then
    cat "$WORK/summary.diff"
    bad selftest "its summary differs from tests/fixtures/selftest-summary.txt"
fi
line selftest "passed; its summary equals the golden file"

as_user "$BIN" scenarios > "$WORK/scenarios.out" 2>&1
RC=$?
[ "$RC" = 0 ] || { tail -20 "$WORK/scenarios.out"; bad scenarios "exit $RC"; }
[ "$(wc -l < "$WORK/scenarios.out")" -ge 20 ] || bad scenarios "listed fewer than 20 tests"
line scenarios "passed ($(wc -l < "$WORK/scenarios.out") tests listed)"

touch "$WORK/before-report"
as_user "$BIN" -c "$FIXTURE/indefessus.toml" report --html > "$WORK/report.out" 2>&1
RC=$?
[ "$RC" = 0 ] || { tail -20 "$WORK/report.out"; bad "report --html" "exit $RC"; }
[ -n "$(find "$FIXTURE/data/reports" -name '*.html' -newer "$WORK/before-report" 2>/dev/null)" ] || bad "report --html" "no HTML report was written"
line "report --html" "passed; the HTML report was written again"

as_user "$BIN" -c "$FIXTURE/indefessus.toml" report --json > "$WORK/record.json" 2> "$WORK/report-json.err"
RC=$?
[ "$RC" = 0 ] || { tail -20 "$WORK/report-json.err"; bad "report --json" "exit $RC"; }
python3 -I -c 'import json, sys; r = json.load(open(sys.argv[1])); assert r["schema"] == "indefessus.evidence-record/v1", r.get("schema")' "$WORK/record.json" \
    || bad "report --json" "the output is not an EvidenceRecord"
line "report --json" "passed; the output is an EvidenceRecord v1"
exit 0
INSIDE_EOF

if [ "$MODE" = user ]; then
    unshare -rn bash "$WORK/inside.sh" user "$BIN" "$GOLDEN" "$FIXTURE" "$WORK" "$(id -u)" "$(id -g)"
    RC=$?
else
    sudo -n unshare --net -- bash "$WORK/inside.sh" root "$BIN" "$GOLDEN" "$FIXTURE" "$WORK" "$(id -u)" "$(id -g)"
    RC=$?
fi
case $RC in
    0) finish PASSED 0 ;;
    2) finish "NOT RUN" 2 ;;
    *) finish FAILED 1 ;;
esac
