#!/usr/bin/env bash
# Draft-first publication of a release (v0.4.0 M7, F6).
#
# Usage: bash ci/publish-release.sh TAG EXPECTED_COMMIT DIST
# Env:   GH_TOKEN (the job's token), GITHUB_REPOSITORY (must be keldxd/indefessus),
#        SUMS_SHA256 (the assemble job's output) and SBOM_SHA256 (the sbom job's output)
#
# It works on one release only, identified by its ID once checked (RID). Membership of an asset
# in that release is taken only from GET /repos/keldxd/indefessus/releases/RID/assets: an asset's
# own URL does not name its release. Uploads go to RID's own upload_url. It never deletes a
# release or a tag, never modifies a published release, and deletes an asset only by an ID it has
# just seen in RID's listing under an expected name. It publishes only after all 12 files have
# been uploaded, listed, downloaded again and matched.
#
# Limitation, stated plainly: the final PATCH that publishes is unconditional (GitHub offers no
# compare-and-set). A change made by someone with write access after the final re-read and before
# that PATCH would become public; the check after publication reports it but cannot undo it.
#
# The release list may not show a draft to the job's token: on the first real run (v0.4.0-rc.1)
# a draft created a moment earlier was missing from it. So the draft's ID is taken from the reply
# that created it, never from the list, and the list is used only to look for other releases with
# this tag. If it never shows the draft, the run says so and carries on by ID. In that case a run
# that resumes after a failure cannot see the earlier draft and makes a new one; the earlier draft
# stays a draft and is never published.
set -euo pipefail
export LC_ALL=C
REPO=keldxd/indefessus
R="repos/$REPO"
BINS=(indefessus-linux-x86_64 indefessus-linux-arm64 indefessus-macos-arm64 indefessus-macos-x86_64 indefessus-windows-x86_64.exe)

fail() { echo "publish: FAIL: $*" >&2; exit 1; }
say() { echo "publish: $*"; }

[ $# -eq 3 ] || { echo "usage: bash ci/publish-release.sh TAG EXPECTED_COMMIT DIST (env GH_TOKEN, GITHUB_REPOSITORY, SUMS_SHA256, SBOM_SHA256)" >&2; exit 2; }
TAG=$1 EXPECTED_COMMIT=$2 DIST=$3
SUMS_SHA=${SUMS_SHA256:-} SBOM_SHA=${SBOM_SHA256:-}

# Step 0. Environment, before any network call
[ "${GITHUB_REPOSITORY:-}" = "$REPO" ] || fail "step 0: GITHUB_REPOSITORY is '${GITHUB_REPOSITORY:-}', not $REPO"
for t in gh curl jq sha256sum; do
  command -v "$t" >/dev/null 2>&1 || fail "step 0: $t is not installed"
done
[ -n "${GH_TOKEN:-}" ] || fail "step 0: GH_TOKEN is not set"
[[ "$TAG" =~ ^v[0-9A-Za-z.+-]+$ ]] || fail "step 0: unexpected tag '$TAG'"
[[ "$EXPECTED_COMMIT" =~ ^[0-9a-f]{40}$ ]] || fail "step 0: EXPECTED_COMMIT is not a full commit SHA"
[[ "$SUMS_SHA" =~ ^[0-9a-f]{64}$ ]] || fail "step 0: SUMS_SHA256 is not 64 hex characters"
[[ "$SBOM_SHA" =~ ^[0-9a-f]{64}$ ]] || fail "step 0: SBOM_SHA256 is not 64 hex characters"
VERSION=${TAG#v}
SBOM="indefessus-$VERSION.spdx.json"
EXPECTED=("${BINS[@]}")
for b in "${BINS[@]}"; do EXPECTED+=("$b.sha256"); done
EXPECTED+=(SHA256SUMS "$SBOM")
for n in "${EXPECTED[@]}"; do [[ "$n" =~ ^[A-Za-z0-9._-]+$ ]] || fail "step 0: unsafe asset name '$n'"; done
EXPECTED_PRE=false
case "$TAG" in *-*) EXPECTED_PRE=true ;; esac
LIST_TRIES=6
LIST_DELAY=${PUBLISH_LIST_DELAY:-5}  # seconds between reads of the release list; local tests set 0
[[ "$LIST_DELAY" =~ ^[0-9]+$ ]] || fail "step 0: PUBLISH_LIST_DELAY is not a whole number of seconds"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

sha() { sha256sum "$1" | cut -c1-64; }
is_expected() { local n; for n in "${EXPECTED[@]}"; do [ "$n" = "$1" ] && return 0; done; return 1; }

# Step 1. Local files
got=$(cd "$DIST" && find . -mindepth 1 -maxdepth 1 -printf '%f\n' | sort)
want=$(printf '%s\n' "${EXPECTED[@]}" | sort)
[ "$got" = "$want" ] || fail "step 1: $DIST does not hold exactly the 12 release files: $(diff <(echo "$want") <(echo "$got") | tr '\n' ' ')"
[ "$(sha "$DIST/SHA256SUMS")" = "$SUMS_SHA" ] || fail "step 1: SHA256SUMS does not match the assemble job's digest"
[ "$(sha "$DIST/$SBOM")" = "$SBOM_SHA" ] || fail "step 1: $SBOM does not match the sbom job's digest"
(cd "$DIST" && sha256sum --quiet -c SHA256SUMS) || fail "step 1: sha256sum -c SHA256SUMS failed"
for b in "${BINS[@]}"; do (cd "$DIST" && sha256sum --quiet -c "$b.sha256") || fail "step 1: $b.sha256 failed"; done
MANIFEST="$WORK/manifest"
for n in "${EXPECTED[@]}"; do printf '%s %s\n' "$n" "$(sha "$DIST/$n")"; done | sort > "$MANIFEST"
want_sha() { awk -v n="$1" '$1==n {print $2}' "$MANIFEST"; }
say "step 1: the 12 local files match both job digests and every checksum"

# Step 2. The tag must point to the commit this run built
ref=$(gh api "$R/git/ref/tags/$TAG") || fail "step 2: tag $TAG not found"
[ "$(jq -r .ref <<<"$ref")" = "refs/tags/$TAG" ] || fail "step 2: the ref returned is not refs/tags/$TAG"
type=$(jq -r .object.type <<<"$ref")
obj=$(jq -r .object.sha <<<"$ref")
for _ in 1 2 3 4 5; do
  [ "$type" = tag ] || break
  t=$(gh api "$R/git/tags/$obj") || fail "step 2: could not read tag object $obj"
  type=$(jq -r .object.type <<<"$t")
  obj=$(jq -r .object.sha <<<"$t")
done
[ "$type" = commit ] || fail "step 2: tag $TAG does not resolve to a commit"
[ "$obj" = "$EXPECTED_COMMIT" ] || fail "step 2: tag $TAG now points to $obj, but this run built $EXPECTED_COMMIT; nothing was changed"
say "step 2: tag $TAG points to $EXPECTED_COMMIT"

releases_for_tag() {
  gh api --paginate --slurp "$R/releases?per_page=100" | jq -c --arg t "$TAG" '[(add // [])[] | select(.tag_name == $t)]'
}
list_assets() {  # the only source of membership: RID's own asset listing
  gh api --paginate --slurp "$R/releases/$RID/assets?per_page=100" | jq -c '(add // []) | sort_by(.name, .id)'
}
download() {  # asset ID, output file
  gh api -H 'Accept: application/octet-stream' "$R/releases/assets/$1" > "$2"
}
# Step 10. Verify a published release, never modifying it
verify_published() {
  local assets names dir id name state
  assets=$(list_assets) || fail "step 10: could not list the published release's assets"
  names=$(jq -r '.[].name' <<<"$assets" | sort)
  if [ "$names" != "$want" ]; then
    echo "publish: published release $RID assets differ: $(diff <(echo "$want") <(echo "$names") | tr '\n' ' ')" >&2
    exit 1
  fi
  dir="$WORK/published"; mkdir -p "$dir"
  while IFS=$'\t' read -r id name state; do
    [ "$state" = uploaded ] || { echo "publish: published asset $name is in state $state" >&2; exit 1; }
    download "$id" "$dir/$name" || fail "step 10: could not download $name"
    [ "$(sha "$dir/$name")" = "$(want_sha "$name")" ] || { echo "publish: published asset $name differs from the verified file" >&2; exit 1; }
  done < <(jq -r '.[] | [.id, .name, .state] | @tsv' <<<"$assets")
  say "already published, identical (release $RID, $TAG); nothing was changed"
  exit 0
}

# Step 3. Releases for this tag
rel=$(releases_for_tag) || fail "step 3: could not list releases"
count=$(jq length <<<"$rel")
if [ "$count" -gt 1 ]; then
  fail "step 3: $count releases have tag $TAG (IDs $(jq -r '[.[].id] | join(", ")' <<<"$rel")); nothing was changed"
fi
if [ "$count" -eq 1 ] && [ "$(jq -r '.[0].draft' <<<"$rel")" = false ]; then
  RID=$(jq -r '.[0].id' <<<"$rel")
  say "step 3: release $RID for $TAG is already published; verifying only"
  verify_published
fi

# Step 4. Create the draft if there is none; its ID comes from the reply, not from the list
if [ "$count" -eq 0 ]; then
  # target_commitish is the commit this run built: step 2 has just checked that the tag exists
  # and points to it, so GitHub uses the tag as it is (a missing tag could only appear at that commit)
  created=$(gh api -X POST "$R/releases" -f tag_name="$TAG" -f target_commitish="$EXPECTED_COMMIT" \
    -f name="$TAG" -f body="" -F draft=true -F prerelease="$EXPECTED_PRE") || fail "step 4: could not create the draft"
  RID=$(jq -r .id <<<"$created")
  [[ "$RID" =~ ^[0-9]+$ ]] || fail "step 4: the reply to creating the draft has no release ID"
  [ "$(jq -r .tag_name <<<"$created")" = "$TAG" ] && [ "$(jq -r .draft <<<"$created")" = true ] \
    || fail "step 4: the reply to creating draft $RID does not show tag $TAG as a draft"
  say "step 4: draft $RID created"
  listed=no
  for try in $(seq 1 "$LIST_TRIES"); do
    rel=$(releases_for_tag) || fail "step 4: could not list releases"
    others=$(jq -c --argjson i "$RID" '[.[] | select(.id != $i) | .id]' <<<"$rel")
    [ "$others" = "[]" ] || fail "step 4: other releases also have tag $TAG (IDs $(jq -r 'join(", ")' <<<"$others")); not continuing with draft $RID"
    if [ "$(jq length <<<"$rel")" = 1 ]; then listed=yes; break; fi
    if [ "$try" -lt "$LIST_TRIES" ]; then sleep "$LIST_DELAY"; fi
  done
  if [ "$listed" = yes ]; then
    say "step 4: the release list shows draft $RID (read $try of $LIST_TRIES)"
  else
    say "step 4: WARNING: after $LIST_TRIES reads the release list still does not show draft $RID to this token; continuing by its ID"
  fi
else
  RID=$(jq -r '.[0].id' <<<"$rel")
fi
[[ "$RID" =~ ^[0-9]+$ ]] || fail "step 4: unexpected release ID '$RID'"

# Step 4a. Metadata check by ID, before anything is reused or changed
r=$(gh api "$R/releases/$RID") || fail "step 4a: could not read release $RID"
[ "$(jq -r .id <<<"$r")" = "$RID" ] || fail "step 4a: release $RID reports another id"
[ "$(jq -r .tag_name <<<"$r")" = "$TAG" ] || fail "step 4a: release $RID has tag_name $(jq -r .tag_name <<<"$r"), not $TAG; nothing was changed"
[ "$(jq -r .draft <<<"$r")" = true ] || fail "step 4a: release $RID is not a draft; nothing was changed"
[ "$(jq -r .prerelease <<<"$r")" = "$EXPECTED_PRE" ] || fail "step 4a: release $RID has prerelease $(jq -r .prerelease <<<"$r"), but tag $TAG needs $EXPECTED_PRE; nothing was changed"
[ "$(jq -r .url <<<"$r")" = "https://api.github.com/$R/releases/$RID" ] || fail "step 4a: release $RID url is $(jq -r .url <<<"$r"); nothing was changed"
[ "$(jq -r .upload_url <<<"$r")" = "https://uploads.github.com/$R/releases/$RID/assets{?name,label}" ] \
  || fail "step 4a: release $RID upload_url is $(jq -r .upload_url <<<"$r"); nothing was changed"
UPLOAD_BASE="https://uploads.github.com/$R/releases/$RID/assets"
say "step 4a: draft $RID checked (tag, draft, prerelease $EXPECTED_PRE, repository, upload URL)"

# Step 5. Inspect RID's assets
assets=$(list_assets) || fail "step 5: could not list assets of release $RID"
dups=$(jq -r '[.[].name] | group_by(.) | map(select(length > 1) | .[0]) | .[]' <<<"$assets")
[ -z "$dups" ] || fail "step 5: release $RID lists more than one asset named $dups; nothing was changed"
while read -r n; do
  [ -z "$n" ] || is_expected "$n" || fail "step 5: release $RID has an unexpected asset '$n'; nothing was changed"
done < <(jq -r '.[].name' <<<"$assets")
declare -A NOTE_ID=()
KEEP_IDS=()
mkdir -p "$WORK/existing"
for n in "${EXPECTED[@]}"; do
  line=$(jq -r --arg n "$n" '.[] | select(.name == $n) | [.id, .state] | @tsv' <<<"$assets")
  if [ -z "$line" ]; then NOTE_ID[$n]=""; continue; fi
  id=${line%%$'\t'*}; state=${line#*$'\t'}
  if [ "$state" != uploaded ]; then NOTE_ID[$n]=$id; continue; fi
  download "$id" "$WORK/existing/$n" || fail "step 5: could not download existing asset $n ($id)"
  if [ "$(sha "$WORK/existing/$n")" = "$(want_sha "$n")" ]; then KEEP_IDS+=("$id"); else NOTE_ID[$n]=$id; fi
done
say "step 5: ${#KEEP_IDS[@]} assets already correct, ${#NOTE_ID[@]} to upload or replace"

# Step 6. Replace and upload, one noted name at a time
NEW_IDS=()
for n in "${EXPECTED[@]}"; do
  [ "${NOTE_ID[$n]+set}" = set ] || continue
  id=${NOTE_ID[$n]}
  if [ -n "$id" ]; then
    cur=$(list_assets) || fail "step 6.1: could not list assets"
    [ "$(jq --arg n "$n" --argjson i "$id" '[.[] | select(.id == $i and .name == $n)] | length' <<<"$cur")" = 1 ] \
      || fail "step 6.1: asset $id ($n) is no longer listed for release $RID; nothing deleted"
    others=$(jq -c --argjson i "$id" '[.[] | select(.id != $i) | {id, name, state, size}]' <<<"$cur")
    gh api -X DELETE "$R/releases/assets/$id" >/dev/null || fail "step 6.1: deleting asset $id ($n) failed"
    after=$(list_assets) || fail "step 6.1: could not list assets"
    [ "$(jq --argjson i "$id" '[.[] | select(.id == $i)] | length' <<<"$after")" = 0 ] || fail "step 6.1: asset $id is still listed"
    [ "$(jq -c '[.[] | {id, name, state, size}]' <<<"$after")" = "$others" ] || fail "step 6.1: other assets changed during the delete"
    say "step 6.1: deleted asset $id ($n) from release $RID"
  fi
  code=$(printf 'header = "Authorization: Bearer %s"\n' "$GH_TOKEN" | curl --fail-with-body -sS -K - -X POST \
    -H 'Accept: application/vnd.github+json' -H 'X-GitHub-Api-Version: 2022-11-28' \
    -H 'Content-Type: application/octet-stream' --data-binary "@$DIST/$n" \
    -o "$WORK/upload.json" -w '%{http_code}' "$UPLOAD_BASE?name=$n") || true
  case "$code" in
    201) ;;
    422) fail "step 6.2: upload of $n refused with 422 (an asset with that name exists again); no further delete" ;;
    502) fail "step 6.2: upload of $n failed with 502; it may have left a starter asset, which the next run removes by its ID" ;;
    *) fail "step 6.2: upload of $n failed (HTTP ${code:-none})" ;;
  esac
  [ "$(jq -r .name "$WORK/upload.json")" = "$n" ] && [ "$(jq -r .state "$WORK/upload.json")" = uploaded ] \
    || fail "step 6.3: upload response for $n does not show name $n in state uploaded"
  NEW_IDS+=("$(jq -r .id "$WORK/upload.json")")
  say "step 6.2: uploaded $n to release $RID"
done

# Step 7. Verify by RID: names, states, IDs, then content
assets=$(list_assets) || fail "step 7: could not list assets"
names=$(jq -r '.[].name' <<<"$assets" | sort)
[ "$names" = "$want" ] || fail "step 7: release $RID does not list exactly the 12 expected names"
[ "$(jq '[.[] | select(.state != "uploaded")] | length' <<<"$assets")" = 0 ] || fail "step 7: an asset is not in state uploaded"
ids_listed=$(jq -r '.[].id' <<<"$assets" | sort)
ids_expected=$(printf '%s\n' ${KEEP_IDS[@]+"${KEEP_IDS[@]}"} ${NEW_IDS[@]+"${NEW_IDS[@]}"} | sed '/^$/d' | sort)
[ "$ids_listed" = "$ids_expected" ] || fail "step 7: the listed asset IDs are not the kept and newly uploaded ones"
mkdir -p "$WORK/verify"
while IFS=$'\t' read -r id name digest; do
  download "$id" "$WORK/verify/$name" || fail "step 7: could not download $name"
  h=$(sha "$WORK/verify/$name")
  [ "$h" = "$(want_sha "$name")" ] || fail "step 7: $name downloaded from release $RID differs from the verified file"
  [ "$digest" = null ] || [ "$digest" = "sha256:$h" ] || fail "step 7: the API digest of $name does not match its content"
done < <(jq -r '.[] | [.id, .name, (.digest // "null")] | @tsv' <<<"$assets")
VERIFIED=$(jq -c '[.[] | {id, name, label, size, state, updated_at, digest}]' <<<"$assets")
say "step 7: release $RID holds exactly the 12 files, all downloaded and matched"

# Step 8. Final re-read and decision, immediately before publishing
r=$(gh api "$R/releases/$RID") || fail "step 8: could not read release $RID"
cur=$(list_assets) || fail "step 8: could not list assets"
rel=$(releases_for_tag) || fail "step 8: could not list releases"
if [ "$(jq -r .draft <<<"$r")" = false ]; then
  say "step 8: release $RID was published by someone else during this run; not publishing, verifying only"
  verify_published
fi
[ "$(jq -c --argjson i "$RID" '[.[] | select(.id != $i)]' <<<"$rel")" = "[]" ] \
  || fail "step 8: release $RID is no longer the only release for $TAG (IDs now: $(jq -r '[.[].id] | join(", ")' <<<"$rel")); not publishing"
[ "$(jq -r .tag_name <<<"$r")" = "$TAG" ] && [ "$(jq -r .prerelease <<<"$r")" = "$EXPECTED_PRE" ] \
  || fail "step 8: release $RID tag or prerelease changed; not publishing"
[ "$(jq -c '[.[] | {id, name, label, size, state, updated_at, digest}]' <<<"$cur")" = "$VERIFIED" ] \
  || fail "step 8: release $RID assets changed after verification; not publishing"
say "step 8: release $RID unchanged since verification"

# Step 9. Publish by ID, then check what became public
gh api -X PATCH "$R/releases/$RID" -F draft=false >/dev/null || fail "step 9: publishing release $RID failed"
r=$(gh api "$R/releases/$RID") || fail "step 9: could not read release $RID after publishing"
cur=$(list_assets) || fail "step 9: could not list assets after publishing"
problems=""
[ "$(jq -r .draft <<<"$r")" = false ] || problems+="still a draft; "
[ "$(jq -r .tag_name <<<"$r")" = "$TAG" ] || problems+="tag_name changed; "
[ "$(jq -r .prerelease <<<"$r")" = "$EXPECTED_PRE" ] || problems+="prerelease changed; "
[ "$(jq -c '[.[] | {id, name, label, size, state, updated_at, digest}]' <<<"$cur")" = "$VERIFIED" ] || problems+="asset listing differs from the verified set; "
# Published releases are listed for everyone: this one must now be the only release for the tag
rel=$(releases_for_tag) || rel=null
[ "$(jq -c '[.[].id]' <<<"$rel" 2>/dev/null)" = "[$RID]" ] || problems+="the release list does not show $RID as the only release for $TAG; "
mkdir -p "$WORK/public"
while IFS=$'\t' read -r id name; do
  if ! download "$id" "$WORK/public/$name" || [ "$(sha "$WORK/public/$name")" != "$(want_sha "$name")" ]; then
    problems+="$name content differs or could not be downloaded; "
  fi
done < <(jq -r '.[] | [.id, .name] | @tsv' <<<"$cur")
if [ -n "$problems" ]; then
  echo "publish: PUBLIC RELEASE DIFFERS FROM VERIFIED SET (release $RID, $TAG): $problems" >&2
  echo "publish: the release is public; this script does not undo publication. A person must act now." >&2
  exit 1
fi
say "step 9: published release $RID ($TAG); the public release equals the verified set"
