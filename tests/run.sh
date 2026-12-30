#!/usr/bin/env bash
# Tests of `release-manifest.py verify` and of the README's plain openssl steps, against test
# Releases made here. TEST ONLY: every key is generated for this run in a temporary folder and
# deleted with it, so every fingerprint printed here is throwaway, never the Release root.
#
# Needs OpenSSL 3.5 or later, Python 3.8 or later, bash and GNU coreutils. Exit 0 when every case passes.
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fails=0
day() { date -u -d "$1 days" +%F; }
today=$(day 0)
# months_after <date> <n>: n months later, clamped to the month's last day, as the verifier does (GNU date overflows instead).
months_after() {
  python3 -c 'import sys, calendar, datetime as d
t = d.date.fromisoformat(sys.argv[1]); m = t.month - 1 + int(sys.argv[2]); y = t.year + m // 12; m = m % 12 + 1
print(d.date(y, m, min(t.day, calendar.monthrange(y, m)[1])))' "$1" "$2"
}
py() { python3 "$repo/release-manifest.py" "$@" > /dev/null; }

# The README's openssl block, run as written.
steps_block=$(sed -n '/^<!-- openssl-steps:start -->$/,/^<!-- openssl-steps:end -->$/p' "$repo/README.md" \
  | sed '/^<!--/d; /^```/d')
[ -n "$steps_block" ] || { echo "README.md has no openssl-steps block"; exit 1; }

# expect <exit code> <case> <text> <command...>: the command must exit with exactly that code,
# never print a Python traceback, and, when <text> is not empty, print <text>: the reason this case
# exists, so that a refusal for some other reason (or a crash) does not pass.
expect() {
  local want=$1 name=$2 text=$3 got=0 why=""
  shift 3
  "$@" > "$tmp/out" 2>&1 || got=$?
  if [ "$got" != "$want" ]; then why="exit $got, expected $want"
  elif grep -q Traceback "$tmp/out"; then why="a Python traceback"
  elif [ -n "$text" ] && ! grep -qF -- "$text" "$tmp/out"; then why="no '$text' in the output"
  fi
  if [ -z "$why" ]; then
    echo "ok   $name"
  else
    echo "FAIL $name: $why"
    sed 's/^/     /' "$tmp/out"
    fails=$((fails + 1))
  fi
}

# --- throwaway keys ---------------------------------------------------------------------------
k="$tmp/keys"
mkdir "$k"
openssl genpkey -algorithm SLH-DSA-SHA2-256s -out "$k/root.pem"
openssl genpkey -algorithm SLH-DSA-SHA2-256s -out "$k/standby.pem"
openssl genpkey -algorithm SLH-DSA-SHA2-256s -out "$k/other.pem"
openssl genpkey -algorithm SLH-DSA-SHA2-256s -out "$k/root2.pem"
openssl genpkey -algorithm SLH-DSA-SHA2-256s -out "$k/standby2.pem"
openssl genpkey -algorithm ML-DSA-87 -out "$k/signing.pem"
openssl genpkey -algorithm ML-DSA-87 -out "$k/signing2.pem"
openssl genpkey -algorithm ML-DSA-65 -out "$k/mldsa65.pem"
openssl pkey -in "$k/signing.pem" -aes256 -passout pass:test-only -out "$k/signing-encrypted.pem"
root_fp=$(python3 "$repo/release-manifest.py" fingerprint "$k/root.pem" | cut -d' ' -f2)
standby_fp=$(python3 "$repo/release-manifest.py" fingerprint "$k/standby.pem" | cut -d' ' -f2)
signing_fp=$(python3 "$repo/release-manifest.py" fingerprint "$k/signing.pem" | cut -d' ' -f2)
zero_fp="sha384:$(printf '0%.0s' {1..96})"

# signed <file> <key> <context>: <file>.sig, made with openssl alone, without the tool's checks, so
# that a test can sign what the tool would refuse to make.
signed() {
  openssl pkeyutl -sign -inkey "$2" -rawin -in "$1" -pkeyopt "context-string:ucslabs-release-$3-v1" \
    -out "$1.sig"
}

# --- trust states -----------------------------------------------------------------------------
# trust <dir> <list version> <issued> [--revoke "<line>"]
trust() {
  local dir=$1 version=$2 issued=$3
  shift 3
  mkdir -p "$dir"
  py anchors --root-public "$k/root.pem" --standby-public "$k/standby.pem" --out "$dir/anchors.txt"
  py revocations --root-key "$k/root.pem" --version "$version" --generation 1 --issued "$issued" \
    --out "$dir/revocations.txt" "$@"
}
trust "$tmp/t-good" 1 "$(day -1)"
trust "$tmp/t-v2" 2 "$(day -1)"
trust "$tmp/t-revoked-serial" 2 "$(day -1)" --revoke "1 $zero_fp $(day -1) test: serial withdrawn"
trust "$tmp/t-revoked-fp" 2 "$(day -1)" --revoke "7 $signing_fp $(day -1) test: key withdrawn"
trust "$tmp/t-45" 1 "$(day -45)"
trust "$tmp/t-stale" 1 "$(day -46)"
trust "$tmp/t-future" 1 "$(day 1)"
# relist <dir> <sed script> [key]: t-good's list edited and re-signed (by the root by default).
relist() {
  cp -r "$tmp/t-good" "$1"
  sed -i "$2" "$1/revocations.txt"
  signed "$1/revocations.txt" "${3:-$k/root.pem}" revocation
}
relist "$tmp/t-issued-word" 's/^issued: .*/issued: today/'
relist "$tmp/t-list-by-standby" '' "$k/standby.pem"
cp -r "$tmp/t-good" "$tmp/t-handover"
mkdir "$tmp/t-handover/handovers"
# The real root fingerprint next to another key: what a tampered clone would hold.
cp -r "$tmp/t-good" "$tmp/t-key-swap"
py anchors --root-public "$k/other.pem" --standby-public "$k/standby.pem" --out "$tmp/t-key-swap/anchors.txt"
sed -i "s/^root-fingerprint: .*/root-fingerprint: $root_fp/" "$tmp/t-key-swap/anchors.txt"

# gen2 <dir> <generation 1's last list: revoke line or ""> <generation 2's list: revoke line or "">:
# a trust state after the handover to generation 2. Generation 1's last list is kept as
# revocations-1.txt, and the handover pins it by its SHA-384. The generation-2 list is made with
# --previous of an empty generation-1 list, so that the tool lets it drop what revocations-1.txt
# revokes: the verifier must still refuse that.
gen2() {
  local dir=$1 old=() new=()
  [ -z "$2" ] || old=(--revoke "$2")
  [ -z "$3" ] || new=(--revoke "$3")
  trust "$dir" 1 "$(day -3)" "${old[@]}"
  mv "$dir/revocations.txt" "$dir/revocations-1.txt"
  mv "$dir/revocations.txt.sig" "$dir/revocations-1.txt.sig"
  mkdir "$dir/handovers"
  py handover --standby-key "$k/standby.pem" --generation 2 --date "$(day -2)" --root-public "$k/root2.pem" \
    --standby-public "$k/standby2.pem" --previous-list "$dir/revocations-1.txt" --out "$dir/handovers/2.txt"
  py revocations --root-key "$k/root.pem" --version 1 --generation 1 --issued "$(day -3)" --out "$tmp/empty-1.txt"
  py revocations --root-key "$k/root2.pem" --version 1 --generation 2 --issued "$(day -1)" \
    --previous "$tmp/empty-1.txt" --out "$dir/revocations.txt" "${new[@]}"
}
old_line="5 $zero_fp $(day -3) test: generation 1 withdrew it"
gen2 "$tmp/t-gen2" "$old_line" "$old_line"
gen2 "$tmp/t-gen2-dropped" "$old_line" ""
# Generation 1's last list swapped for another that root signed: the handover pins the one it named.
cp -r "$tmp/t-gen2" "$tmp/t-gen2-swapped"
py revocations --root-key "$k/root.pem" --version 2 --generation 1 --issued "$(day -3)" \
  --out "$tmp/t-gen2-swapped/revocations-1.txt" --revoke "$old_line"

# --- Releases of a test project, `demo` ---------------------------------------------------------
py cert --root-key "$k/root.pem" --signing-public "$k/signing.pem" --serial 1 --generation 1 \
  --not-before "$(day -30)" --not-after "$(day 300)" --out "$tmp/good.cert"
py cert --root-key "$k/root.pem" --signing-public "$k/signing.pem" --serial 2 --generation 1 \
  --not-before "$(day -400)" --not-after "$(day -10)" --out "$tmp/expired.cert"
py cert --root-key "$k/root2.pem" --signing-public "$k/signing.pem" --serial 3 --generation 2 \
  --not-before "$(day -2)" --not-after "$(day 300)" --out "$tmp/gen2.cert"

subject() { printf '{"name": "%s", "digest": {"sha384": "%s"}}' "$2" "$(sha384sum < "$1/$2" | cut -d' ' -f1)"; }
# release <dir> <cert> <date to sign at> [subjects]: subjects is "both" (default) or "package":
# the provenance then does not cover the SBOM.
release() {
  local dir=$1 subjects
  mkdir -p "$dir"
  head -c 4096 /dev/urandom > "$dir/demo-1.0.0.rpm"
  echo '{"bomFormat": "CycloneDX"}' > "$dir/sbom-demo-1.0.0.cdx.json"
  (cd "$dir" && sha384sum demo-1.0.0.rpm > BINARIES-demo) # stands in for the list of its programs
  subjects="$(subject "$dir" demo-1.0.0.rpm), $(subject "$dir" BINARIES-demo)"
  [ "${4:-both}" = package ] || subjects="$subjects, $(subject "$dir" sbom-demo-1.0.0.cdx.json)"
  printf '{"_type": "https://in-toto.io/Statement/v1", "predicateType": "https://slsa.dev/provenance/v1", "subject": [%s]}\n' \
    "$subjects" > "$dir/provenance-demo.intoto.json"
  py make "$dir" --project demo
  py sign "$dir" --project demo --key "$k/signing.pem" --cert "$2" --cert-sig "$2.sig" --at-date "$3"
}
release "$tmp/r-good" "$tmp/good.cert" "$today"
release "$tmp/r-expired" "$tmp/expired.cert" "$(day -20)"
release "$tmp/r-provenance-short" "$tmp/good.cert" "$today" package
release "$tmp/r-gen2" "$tmp/gen2.cert" "$today"
cp -r "$tmp/r-good" "$tmp/r-tampered"
echo tampered >> "$tmp/r-tampered/demo-1.0.0.rpm"
cp -r "$tmp/r-good" "$tmp/r-stray"
echo extra > "$tmp/r-stray/extra.rpm"
# Files a desktop adds to a folder on its own.
cp -r "$tmp/r-good" "$tmp/r-ds-store"
touch "$tmp/r-ds-store/.DS_Store"
cp -r "$tmp/r-good" "$tmp/r-desktop-ini"
touch "$tmp/r-desktop-ini/desktop.ini"
# A manifest without the SBOM, signed with openssl alone (`make` and `sign` refuse it).
cp -r "$tmp/r-good" "$tmp/r-no-sbom"
rm "$tmp/r-no-sbom/sbom-demo-1.0.0.cdx.json"
(cd "$tmp/r-no-sbom" && sha384sum BINARIES-demo demo-1.0.0.rpm provenance-demo.intoto.json > SHA384SUMS-demo)
signed "$tmp/r-no-sbom/SHA384SUMS-demo" "$k/signing.pem" manifest
# One without the list of programs, made the same way.
cp -r "$tmp/r-good" "$tmp/r-no-binaries"
rm "$tmp/r-no-binaries/BINARIES-demo"
(cd "$tmp/r-no-binaries" && sha384sum demo-1.0.0.rpm provenance-demo.intoto.json sbom-demo-1.0.0.cdx.json > SHA384SUMS-demo)
signed "$tmp/r-no-binaries/SHA384SUMS-demo" "$k/signing.pem" manifest
# The manifest signed by an ML-DSA-87 key the certificate does not name.
cp -r "$tmp/r-good" "$tmp/r-other-signer"
signed "$tmp/r-other-signer/SHA384SUMS-demo" "$k/signing2.pem" manifest
# recert <name> <sed script> [root key]: r-good with its certificate edited and re-signed.
recert() {
  local dir="$tmp/r-$1"
  cp -r "$tmp/r-good" "$dir"
  sed -i "$2" "$dir/SHA384SUMS-demo.cert"
  signed "$dir/SHA384SUMS-demo.cert" "${3:-$k/root.pem}" cert
}
recert cert-by-standby '' "$k/standby.pem"
recert cert-gen2 's/^root-generation: .*/root-generation: 2/'
recert cert-alg-line 's/^algorithm: .*/algorithm: ML-DSA-65/'
recert cert-fp-line "s/^fingerprint: .*/fingerprint: $zero_fp/"
recert cert-tomorrow "s/^not-before: .*/not-before: $(day 1)/"
recert cert-14-months "s/^not-after: .*/not-after: $(months_after "$(day -30)" 14)/"
recert cert-no-not-before '/^not-before: /d'
recert cert-no-not-after '/^not-after: /d'
# An ML-DSA-65 key whose certificate says ML-DSA-87, and a manifest that key signed.
openssl pkey -in "$k/mldsa65.pem" -pubout -outform DER -out "$k/mldsa65.der"
recert cert-key-65 "s|^public-key: .*|public-key: $(base64 -w0 "$k/mldsa65.der")|; s/^fingerprint: .*/fingerprint: sha384:$(sha384sum < "$k/mldsa65.der" | cut -d' ' -f1)/"
signed "$tmp/r-cert-key-65/SHA384SUMS-demo" "$k/mldsa65.pem" manifest
# Signed with an encrypted copy of the signing key, its passphrase in the environment.
cp -r "$tmp/r-good" "$tmp/r-encrypted"
rm "$tmp/r-encrypted"/SHA384SUMS-demo.*
sign_encrypted() {
  python3 "$repo/release-manifest.py" sign "$tmp/r-encrypted" --project demo \
    --key "$k/signing-encrypted.pem" --cert "$tmp/good.cert" --cert-sig "$tmp/good.cert.sig" \
    --passin-env KEYPASS < /dev/null
}

# verify_now <release> <trust> [more arguments]: as of today, for --state
verify_now() {
  python3 "$repo/release-manifest.py" verify "$1" --project demo --trust-state "$2" \
    --root-fingerprint "$root_fp" --standby-fingerprint "$standby_fp" "${@:3}"
}
# verify <release> <trust> [more arguments]: as of $today, whenever the run ends
verify() { verify_now "$@" --at-date "$today"; }
# patched <python statement> <script arguments...>: the verifier with the statement run first, to
# stand in for a platform or a failure the test cannot make otherwise.
patched() {
  local code=$1
  shift
  python3 -c "import runpy, sys; $code; sys.argv = sys.argv[1:]; runpy.run_path(sys.argv[0], run_name='__main__')" \
    "$repo/release-manifest.py" "$@"
}
# steps <release> <trust> [root fingerprint]: the README's openssl block
steps() { rel=$1 trust=$2 root_fp=${3:-$root_fp} p=demo bash -c "$steps_block"; }
# both <case> <release> <trust> <verifier text> <openssl text>: both must refuse, each for its reason.
both() {
  expect 1 "verifier: $1" "$4" verify "$2" "$3"
  expect 1 "openssl:  $1" "$5" steps "$2" "$3"
}
# limit <case> <release> <trust> <verifier text>: a stated limit of the openssl steps; only the
# verifier refuses.
limit() {
  expect 1 "verifier: $1" "$4" verify "$2" "$3"
  expect 0 "openssl:  $1 (a stated limit)" "" steps "$2" "$3"
}

# --- cases ------------------------------------------------------------------------------------
expect 0 "verifier: good Release" "verified" verify "$tmp/r-good" "$tmp/t-good"
expect 0 "openssl:  good Release" "all checks passed" steps "$tmp/r-good" "$tmp/t-good"
expect 0 "verifier: Revocation list 45 days old" "verified" verify "$tmp/r-good" "$tmp/t-45"
expect 0 "openssl:  Revocation list 45 days old" "all checks passed" steps "$tmp/r-good" "$tmp/t-45"

# Step 1, the root key.
expect 1 "verifier: pinned root fingerprint differs" "pinned fingerprints differ" \
  python3 "$repo/release-manifest.py" verify "$tmp/r-good" --project demo --trust-state "$tmp/t-good" \
  --root-fingerprint "$standby_fp" --standby-fingerprint "$standby_fp" --at-date "$today"
expect 1 "openssl:  pinned root fingerprint differs" "step 1: anchors.txt's root fingerprint is not" \
  steps "$tmp/r-good" "$tmp/t-good" "$standby_fp"
expect 1 "verifier: pinned standby fingerprint differs" "pinned fingerprints differ" \
  verify "$tmp/r-good" "$tmp/t-good" --standby-fingerprint "$signing_fp"
both "anchors.txt root key is not its fingerprint's" "$tmp/r-good" "$tmp/t-key-swap" \
  "root-public-key does not match its root-fingerprint" "step 1: anchors.txt's root key does not match"
expect 1 "openssl:  a handovers folder" "step 1: a root handover exists" steps "$tmp/r-good" "$tmp/t-handover"

# Step 2, the certificate.
both "certificate not signed by the root" "$tmp/r-cert-by-standby" "$tmp/t-good" \
  "the certificate is not signed by the generation 1 root" "step 2: the certificate is not signed"
both "certificate algorithm line not ML-DSA-87" "$tmp/r-cert-alg-line" "$tmp/t-good" \
  "the certificate is for ML-DSA-65" "step 2: the certificate is not for ML-DSA-87"
both "certified key is ML-DSA-65" "$tmp/r-cert-key-65" "$tmp/t-good" \
  "is not ML-DSA-87 or SLH-DSA-SHA2-256s" "step 2: the certified key is not ML-DSA-87"
both "certificate fingerprint line is not its key's" "$tmp/r-cert-fp-line" "$tmp/t-good" \
  "public-key does not match its fingerprint" "step 2: the certificate's key does not match"
both "expired certificate" "$tmp/r-expired" "$tmp/t-good" "is outside the certificate" "step 2: today is outside"
both "certificate starts tomorrow" "$tmp/r-cert-tomorrow" "$tmp/t-good" "is outside the certificate" \
  "step 2: today is outside"
both "certificate without not-before" "$tmp/r-cert-no-not-before" "$tmp/t-good" "expected 'not-before'" \
  "step 2: the certificate's not-before is not YYYY-MM-DD"
both "certificate without not-after" "$tmp/r-cert-no-not-after" "$tmp/t-good" "missing 'not-after'" \
  "step 2: the certificate's not-after is not YYYY-MM-DD"
limit "certificate for root generation 2" "$tmp/r-cert-gen2" "$tmp/t-good" "names root generation 2"
limit "certificate of 14 months" "$tmp/r-cert-14-months" "$tmp/t-good" "not 0 to 13 months apart"

# Step 3, the Revocation list.
both "Revocation list not signed by the root" "$tmp/r-good" "$tmp/t-list-by-standby" \
  "the Revocation list is not signed" "step 3: the Revocation list is not signed"
both "Revocation list 46 days old" "$tmp/r-good" "$tmp/t-stale" "46 days old" "step 3: the Revocation list is 46 days old"
both "Revocation list issued tomorrow" "$tmp/r-good" "$tmp/t-future" "issued in the future" \
  "step 3: the Revocation list is -1 days old"
both "Revocation list issued 'today'" "$tmp/r-good" "$tmp/t-issued-word" "'today' is not a YYYY-MM-DD date" \
  "step 3: the Revocation list's issued date is not YYYY-MM-DD"
both "serial revoked" "$tmp/r-good" "$tmp/t-revoked-serial" "is on the Revocation list" "step 3: the certificate's key is on"
both "fingerprint revoked under another serial" "$tmp/r-good" "$tmp/t-revoked-fp" "is on the Revocation list" \
  "step 3: the certificate's key is on"

# Step 4, the manifest and the files.
both "manifest signed by another key" "$tmp/r-other-signer" "$tmp/t-good" \
  "the manifest signature does not verify" "step 4: the manifest is not signed"
both "tampered package" "$tmp/r-tampered" "$tmp/t-good" "does not match the manifest" "step 4: a listed file"
# The limits the README states: the openssl steps pass these; only the verifier refuses them.
limit "unlisted file in the folder" "$tmp/r-stray" "$tmp/t-good" \
  "extra.rpm is in no set that verifies (unapproved): remove it from the folder"
expect 1 "verifier: .DS_Store in the folder" "'.DS_Store' has an unsafe name: remove it from the folder" \
  verify "$tmp/r-ds-store" "$tmp/t-good"
expect 1 "verifier: desktop.ini in the folder" "desktop.ini is in no set that verifies (unapproved): remove it" \
  verify "$tmp/r-desktop-ini" "$tmp/t-good"
expect 1 "verifier: --all, desktop.ini in the folder" "desktop.ini belongs to no project's set: remove it" \
  python3 "$repo/release-manifest.py" verify "$tmp/r-desktop-ini" --all --trust-state "$tmp/t-good" \
  --root-fingerprint "$root_fp" --standby-fingerprint "$standby_fp" --at-date "$today"
limit "manifest without an SBOM" "$tmp/r-no-sbom" "$tmp/t-good" "the manifest does not list an SBOM"
limit "manifest without the list of programs" "$tmp/r-no-binaries" "$tmp/t-good" "the manifest does not list BINARIES-demo"
limit "provenance does not cover the SBOM" "$tmp/r-provenance-short" "$tmp/t-good" \
  "sbom-demo-1.0.0.cdx.json is in the manifest but provenance-demo.intoto.json does not cover it"

# A root handover, and the revocations generation 1 made: a new root's list carries them forward.
expect 0 "verifier: generation 2 through a handover" "verified" verify "$tmp/r-gen2" "$tmp/t-gen2"
expect 1 "verifier: generation 2 with a certificate of generation 1" "names root generation 1" \
  verify "$tmp/r-good" "$tmp/t-gen2"
expect 1 "verifier: generation 2's list drops a generation-1 revocation" "revoked by an older root (serial 5" \
  verify "$tmp/r-gen2" "$tmp/t-gen2-dropped"
expect 1 "verifier: generation 1's last list is not the one the handover pins" "is not the list handover 2 names" \
  verify "$tmp/r-gen2" "$tmp/t-gen2-swapped"
for role in root standby; do
  if [ "$role" = root ]; then new=("$k/standby.pem" "$k/standby2.pem"); else new=("$k/root2.pem" "$k/standby.pem"); fi
  expect 2 "handover: the spent standby as the new $role" "--standby-key is spent by this handover" \
    python3 "$repo/release-manifest.py" handover --standby-key "$k/standby.pem" --generation 2 --date "$today" \
    --root-public "${new[0]}" --standby-public "${new[1]}" --previous-list "$tmp/t-gen2/revocations-1.txt" --out "$tmp/spent.txt"
done
expect 2 "revocations: generation 2 without --previous" "--previous (the last Revocation list before this one) is required" \
  python3 "$repo/release-manifest.py" revocations --root-key "$k/root2.pem" --version 2 --generation 2 \
  --issued "$today" --out "$tmp/no-previous.txt"
expect 2 "revocations: a list that drops what --previous revokes" "carry every revoked line forward" \
  python3 "$repo/release-manifest.py" revocations --root-key "$k/root2.pem" --version 2 --generation 2 \
  --issued "$today" --previous "$tmp/t-gen2/revocations-1.txt" --out "$tmp/dropped.txt"

# --state.
expect 0 "verifier: --state records list version 2" "verified" \
  verify_now "$tmp/r-good" "$tmp/t-v2" --state "$tmp/state.json"
expect 1 "verifier: --state refuses list rolled back to version 1" "older than version 2 already seen" \
  verify_now "$tmp/r-good" "$tmp/t-good" --state "$tmp/state.json"
expect 0 "openssl:  list rolled back to version 1 (a stated limit)" "" steps "$tmp/r-good" "$tmp/t-good"
expect 2 "verifier: --state with --at-date" "--state goes with today's date, not --at-date" \
  verify "$tmp/r-good" "$tmp/t-v2" --state "$tmp/state-at-date.json"
expect 2 "verifier: --state that cannot be locked" "state file's lock" \
  verify_now "$tmp/r-good" "$tmp/t-v2" --state "$tmp/r-good/demo-1.0.0.rpm/state.json"
expect 2 "verifier: --state that cannot be written" "cannot be written: no space (test)" \
  patched 'import tempfile; tempfile.mkstemp = lambda **_: (_ for _ in ()).throw(OSError(28, "no space (test)"))' \
  verify "$tmp/r-good" --project demo --trust-state "$tmp/t-v2" --root-fingerprint "$root_fp" \
  --standby-fingerprint "$standby_fp" --state "$tmp/state-unwritable.json"
# Without fcntl (Windows), --state is refused as a usage error, not a crash.
expect 2 "verifier: --state without fcntl" "--state needs Linux or macOS" \
  patched 'sys.modules["fcntl"] = None' verify "$tmp/r-good" --project demo --trust-state "$tmp/t-v2" \
  --root-fingerprint "$root_fp" --standby-fingerprint "$standby_fp" --state "$tmp/state-nofcntl.json"

# sign --passin-env with an encrypted key.
expect 2 "sign: --passin-env names an unset variable" "does not name a set environment variable" \
  env -u KEYPASS "repo=$repo" "tmp=$tmp" "k=$k" bash -c "$(declare -f sign_encrypted); sign_encrypted"
expect 2 "sign: --passin-env with the wrong passphrase" "or the passphrase is wrong" \
  env KEYPASS=wrong "repo=$repo" "tmp=$tmp" "k=$k" bash -c "$(declare -f sign_encrypted); sign_encrypted"
expect 0 "sign: encrypted key with --passin-env" "signed SHA384SUMS-demo" \
  env KEYPASS=test-only "repo=$repo" "tmp=$tmp" "k=$k" bash -c "$(declare -f sign_encrypted); sign_encrypted"
expect 0 "verifier: Release signed with the encrypted key" "verified" verify "$tmp/r-encrypted" "$tmp/t-good"

# An encrypted key's passphrase is asked for once per command. Piped, a second prompt would read
# end of file and fail. With no terminal and nothing on stdin, it is a usage error.
openssl pkey -in "$k/standby.pem" -aes256 -passout pass:root-only -out "$k/standby-encrypted.pem"
# setsid drops the controlling terminal: getpass reads /dev/tty first, so under a terminal the pipe
# and /dev/null would never be read.
once() { local pw=$1; shift; echo "$pw" | setsid -w python3 "$repo/release-manifest.py" "$@"; }
noinput() { setsid -w python3 "$repo/release-manifest.py" "$@" < /dev/null; }
cert_args=(--root-key "$k/standby-encrypted.pem" --signing-public "$k/signing.pem" --serial 9 --generation 1
  --not-before "$(day 0)" --not-after "$(day 30)")
expect 0 "cert: an encrypted key's passphrase is asked once" "wrote" \
  once root-only cert "${cert_args[@]}" --out "$tmp/cert-once"
expect 0 "revocations: an encrypted key's passphrase is asked once" "wrote" \
  once root-only revocations --root-key "$k/standby-encrypted.pem" --version 1 --generation 1 \
  --issued "$(day 0)" --out "$tmp/list-once"
expect 0 "handover: an encrypted key's passphrase is asked once" "wrote" \
  once root-only handover --standby-key "$k/standby-encrypted.pem" --generation 2 --date "$(day 0)" \
  --root-public "$k/root2.pem" --standby-public "$k/standby2.pem" --previous-list "$tmp/list-once" \
  --out "$tmp/handover-once"
expect 2 "handover: an encrypted standby reused as the new root is refused" "spent by this handover" \
  once root-only handover --standby-key "$k/standby-encrypted.pem" --generation 2 --date "$(day 0)" \
  --root-public "$k/standby.pem" --standby-public "$k/standby2.pem" --previous-list "$tmp/list-once" \
  --out "$tmp/handover-reused"
expect 2 "handover: a bad --previous-list is refused before the passphrase is asked" "is not a Revocation list" \
  noinput handover --standby-key "$k/standby-encrypted.pem" --generation 2 --date "$(day 0)" \
  --root-public "$k/root2.pem" --standby-public "$k/standby2.pem" --previous-list "$tmp/missing" \
  --out "$tmp/handover-missing"
mkfifo "$tmp/key-fifo"
expect 2 "cert: a FIFO as the key is refused, not opened" "is not a file" \
  noinput cert --root-key "$tmp/key-fifo" --signing-public "$k/signing.pem" --serial 9 --generation 1 \
  --not-before "$(day 0)" --not-after "$(day 30)" --out "$tmp/cert-fifo"
# The passphrase never reaches an OpenSSL command line: a spy openssl first on PATH logs its argv.
mkdir "$tmp/spy"
printf '#!/bin/sh\necho "$*" >> "%s"\nexec "%s" "$@"\n' "$tmp/spy.log" "$(command -v openssl)" > "$tmp/spy/openssl"
chmod +x "$tmp/spy/openssl"
expect 0 "cert: through a spy openssl" "wrote" \
  env PATH="$tmp/spy:$PATH" bash -c "$(declare -f once); repo=\$1; shift; once \"\$@\"" _ "$repo" \
  root-only cert "${cert_args[@]}" --out "$tmp/cert-spy"
expect 0 "cert: the spy saw OpenSSL read the passphrase from the environment" "" \
  grep -q "env:RELEASE_MANIFEST_PASSPHRASE" "$tmp/spy.log"
expect 1 "cert: the passphrase is on no OpenSSL command line" "" grep -q root-only "$tmp/spy.log"
expect 2 "cert: a wrong passphrase is refused" "or the passphrase is wrong" \
  once wrong cert "${cert_args[@]}" --out "$tmp/cert-wrong"
expect 2 "cert: no terminal and nothing on stdin is a usage error" "no passphrase for" \
  noinput cert "${cert_args[@]}" --out "$tmp/cert-eof"
cp -r "$tmp/r-encrypted" "$tmp/r-prompt"
rm -f "$tmp/r-prompt"/SHA384SUMS-demo.sig "$tmp/r-prompt"/SHA384SUMS-demo.cert "$tmp/r-prompt"/SHA384SUMS-demo.cert.sig
expect 0 "sign: without --passin-env, an encrypted key's passphrase is asked once" "signed SHA384SUMS-demo" \
  once test-only sign "$tmp/r-prompt" --project demo --key "$k/signing-encrypted.pem" \
  --cert "$tmp/good.cert" --cert-sig "$tmp/good.cert.sig"

# Usage errors.
expect 2 "verifier: no --trust-state" "--trust-state" python3 "$repo/release-manifest.py" verify "$tmp/r-good" \
  --project demo --root-fingerprint "$root_fp" --standby-fingerprint "$standby_fp"
expect 2 "verifier: malformed fingerprint" "--root-fingerprint must be" \
  verify "$tmp/r-good" "$tmp/t-good" --root-fingerprint sha384:00

# --- the checks the cases above leave out ------------------------------------------------------
# provset <name> <provenance JSON or "none">: r-good with another provenance (or none), its manifest
# listing what is there and signed with openssl alone, as `make` and `sign` would not.
provset() {
  local dir="$tmp/r-$1"
  cp -r "$tmp/r-good" "$dir"
  rm "$dir/provenance-demo.intoto.json"
  [ "$2" = none ] || printf '%s\n' "$2" > "$dir/provenance-demo.intoto.json"
  (cd "$dir" && sha384sum BINARIES-demo demo-1.0.0.rpm provenance-demo.intoto.json sbom-demo-1.0.0.cdx.json 2> /dev/null \
    > SHA384SUMS-demo || true)
  signed "$dir/SHA384SUMS-demo" "$k/signing.pem" manifest
}
rpm_d=$(sha384sum < "$tmp/r-good/demo-1.0.0.rpm" | cut -d' ' -f1)
sbom_d=$(sha384sum < "$tmp/r-good/sbom-demo-1.0.0.cdx.json" | cut -d' ' -f1)
st='"_type": "https://in-toto.io/Statement/v1"'
pred='"predicateType": "https://slsa.dev/provenance/v1"'
subj() { printf '{"name": "%s", "digest": {"sha384": "%s"}}' "$1" "$2"; }
provset no-provenance none
provset prov-wrong-predicate "{$st, \"predicateType\": \"https://example.com/other\", \"subject\": [$(subj demo-1.0.0.rpm "$rpm_d"), $(subj sbom-demo-1.0.0.cdx.json "$sbom_d")]}"
provset prov-wrong-digest "{$st, $pred, \"subject\": [$(subj demo-1.0.0.rpm "${zero_fp#sha384:}"), $(subj sbom-demo-1.0.0.cdx.json "$sbom_d")]}"
provset prov-no-subjects "{$st, $pred, \"subject\": []}"
provset prov-unlisted-subject "{$st, $pred, \"subject\": [$(subj demo-1.0.0.rpm "$rpm_d"), $(subj sbom-demo-1.0.0.cdx.json "$sbom_d"), $(subj other.rpm "$rpm_d")]}"
limit "manifest without a provenance" "$tmp/r-no-provenance" "$tmp/t-good" "the manifest does not list provenance-demo.intoto.json"
limit "provenance of another predicate type" "$tmp/r-prov-wrong-predicate" "$tmp/t-good" "the predicate is not SLSA provenance v1"
limit "provenance with a wrong digest" "$tmp/r-prov-wrong-digest" "$tmp/t-good" "the digest of demo-1.0.0.rpm differs from the manifest"
limit "provenance without subjects" "$tmp/r-prov-no-subjects" "$tmp/t-good" "provenance-demo.intoto.json has no subjects"
limit "provenance subject not in the manifest" "$tmp/r-prov-unlisted-subject" "$tmp/t-good" "subject other.rpm is not in the manifest"

# A certificate of exactly 13 months is accepted; a date only `date -d` refuses is refused by both.
recert cert-13-months "s/^not-after: .*/not-after: $(months_after "$(day -30)" 13)/"
expect 0 "verifier: certificate of 13 months" "verified" verify "$tmp/r-cert-13-months" "$tmp/t-good"
recert cert-feb-31 's/^not-after: .*/not-after: 2099-02-31/'
both "certificate not-after 2099-02-31" "$tmp/r-cert-feb-31" "$tmp/t-good" "not-after '2099-02-31' is not a date" \
  "step 2: the certificate's not-after is not YYYY-MM-DD"

# --all: a good folder verifies, a tampered package is refused.
all() { python3 "$repo/release-manifest.py" verify "$1" --all --trust-state "$2" --root-fingerprint "$root_fp" \
  --standby-fingerprint "$standby_fp" --at-date "$today" "${@:3}"; }
expect 0 "verifier: --all, good Release" "verified" all "$tmp/r-good" "$tmp/t-good"
expect 1 "verifier: --all, tampered package" "does not match the manifest" all "$tmp/r-tampered" "$tmp/t-good"

# --only: a partial check says what it did not check, and needs a package.
expect 0 "verifier: --only a package" "listed files not checked" verify "$tmp/r-good" "$tmp/t-good" \
  --only demo-1.0.0.rpm
expect 1 "verifier: --only the SBOM and the provenance" "--only names no package" verify "$tmp/r-good" \
  "$tmp/t-good" --only sbom-demo-1.0.0.cdx.json provenance-demo.intoto.json
expect 1 "verifier: --only the list of programs" "--only names no package" verify "$tmp/r-good" \
  "$tmp/t-good" --only BINARIES-demo
expect 2 "verifier: --only with --all" "--only goes with --project" all "$tmp/r-good" "$tmp/t-good" --only x

# Handover chain: a handover signed by the wrong key, and one stripped from the trust state.
cp -r "$tmp/t-gen2" "$tmp/t-gen2-wrong-signer"
signed "$tmp/t-gen2-wrong-signer/handovers/2.txt" "$k/other.pem" root-handover
expect 1 "verifier: handover signed by another key" "handover 2 is not signed by generation 1's Standby root key" verify "$tmp/r-gen2" "$tmp/t-gen2-wrong-signer"
cp -r "$tmp/t-gen2" "$tmp/t-gen2-stripped"
rm -r "$tmp/t-gen2-stripped/handovers"
expect 1 "verifier: handover stripped from generation 2's trust state" "the Revocation list is not signed by the generation 1 root" verify "$tmp/r-gen2" "$tmp/t-gen2-stripped"

# --state keeps what generation 1 revoked, even when a later list drops it.
expect 0 "verifier: --state records a generation-1 revocation" "verified" \
  verify_now "$tmp/r-gen2" "$tmp/t-gen2" --state "$tmp/state-gen2.json"
expect 1 "verifier: --state refuses a list that drops a recorded revocation" "drops revoked keys seen before" \
  verify_now "$tmp/r-gen2" "$tmp/t-gen2-dropped" --state "$tmp/state-gen2.json"
trust "$tmp/t-other-revoked" 2 "$(day -1)" --revoke "9 $zero_fp $(day -1) test: another key withdrawn"
trust "$tmp/t-v3" 3 "$(day -1)"
expect 0 "verifier: --state records a generation 1 revocation of another key" "verified" \
  verify_now "$tmp/r-good" "$tmp/t-other-revoked" --state "$tmp/state-gen1.json"
expect 1 "verifier: --state refuses a newer list that drops it" "drops revoked keys seen before" \
  verify_now "$tmp/r-good" "$tmp/t-v3" --state "$tmp/state-gen1.json"

# main's handlers: an OSError is exit 1, a bug is exit 3 and never a verdict, and a lock that cannot
# be taken is exit 2.
vargs=(verify "$tmp/r-good" --project demo --trust-state "$tmp/t-good" --root-fingerprint "$root_fp"
  --standby-fingerprint "$standby_fp" --at-date "$today")
expect 1 "verifier: an OSError is exit 1" "io error (test)" \
  patched 'import hashlib; hashlib.sha384 = lambda *a, **b: (_ for _ in ()).throw(OSError(5, "io error (test)"))' "${vargs[@]}"
internal=0
patched 'import hashlib; hashlib.sha384 = lambda *a, **b: 1 / 0' "${vargs[@]}" > "$tmp/out" 2>&1 || internal=$?
if [ "$internal" = 3 ] && grep -qF "internal error, not a verdict" "$tmp/out"; then
  echo "ok   verifier: a bug is exit 3"
else
  echo "FAIL verifier: a bug is exit 3: exit $internal"; fails=$((fails + 1))
fi
expect 2 "verifier: --state whose lock cannot be taken" "cannot be locked: no locks (test)" \
  patched 'import fcntl; fcntl.flock = lambda *a: (_ for _ in ()).throw(OSError(37, "no locks (test)"))' \
  verify "$tmp/r-good" --project demo --trust-state "$tmp/t-v2" --root-fingerprint "$root_fp" \
  --standby-fingerprint "$standby_fp" --state "$tmp/state-nolock.json"

if [ "$fails" -ne 0 ]; then
  echo "$fails case(s) failed"
  exit 1
fi
echo "all cases passed"
