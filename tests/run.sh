#!/usr/bin/env bash
# Tests of `release-manifest.py verify` and of the README's plain openssl steps, against test
# Releases made here. TEST ONLY: every key is generated for this run in a temporary folder and
# deleted with it, so every fingerprint printed here is throwaway, never the Release root.
#
# Needs OpenSSL 3.5 or later, Python 3, bash and GNU coreutils. Exit 0 when every case passes.
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fails=0
day() { date -u -d "$1 days" +%F; }
today=$(day 0)
py() { python3 "$repo/release-manifest.py" "$@" > /dev/null; }

# The README's openssl block, run as written.
steps_block=$(sed -n '/^<!-- openssl-steps:start -->$/,/^<!-- openssl-steps:end -->$/p' "$repo/README.md" \
  | sed '/^<!--/d; /^```/d')
[ -n "$steps_block" ] || { echo "README.md has no openssl-steps block"; exit 1; }

# expect <exit code> <case> <command...>: the command must exit with exactly that code.
expect() {
  local want=$1 name=$2 got=0
  shift 2
  "$@" > "$tmp/out" 2>&1 || got=$?
  if [ "$got" = "$want" ]; then
    echo "ok   $name"
  else
    echo "FAIL $name: exit $got, expected $want"
    sed 's/^/     /' "$tmp/out"
    fails=$((fails + 1))
  fi
}

# --- throwaway keys ---------------------------------------------------------------------------
k="$tmp/keys"
mkdir "$k"
openssl genpkey -algorithm SLH-DSA-SHA2-256s -out "$k/root.pem"
openssl genpkey -algorithm SLH-DSA-SHA2-256s -out "$k/standby.pem"
openssl genpkey -algorithm ML-DSA-87 -out "$k/signing.pem"
root_fp=$(python3 "$repo/release-manifest.py" fingerprint "$k/root.pem" | cut -d' ' -f2)
standby_fp=$(python3 "$repo/release-manifest.py" fingerprint "$k/standby.pem" | cut -d' ' -f2)
signing_fp=$(python3 "$repo/release-manifest.py" fingerprint "$k/signing.pem" | cut -d' ' -f2)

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
trust "$tmp/t-revoked" 2 "$(day -1)" --revoke "1 $signing_fp $(day -1) test: key withdrawn"
trust "$tmp/t-stale" 1 "$(day -46)"

# --- Releases of a test project, `demo` ---------------------------------------------------------
py cert --root-key "$k/root.pem" --signing-public "$k/signing.pem" --serial 1 --generation 1 \
  --not-before "$(day -30)" --not-after "$(day 300)" --out "$tmp/good.cert"
py cert --root-key "$k/root.pem" --signing-public "$k/signing.pem" --serial 2 --generation 1 \
  --not-before "$(day -400)" --not-after "$(day -10)" --out "$tmp/expired.cert"

subject() { printf '{"name": "%s", "digest": {"sha384": "%s"}}' "$2" "$(sha384sum < "$1/$2" | cut -d' ' -f1)"; }
# release <dir> <cert> <date to sign at>
release() {
  local dir=$1
  mkdir -p "$dir"
  head -c 4096 /dev/urandom > "$dir/demo-1.0.0.rpm"
  echo '{"bomFormat": "CycloneDX"}' > "$dir/sbom-demo-1.0.0.cdx.json"
  printf '{"_type": "https://in-toto.io/Statement/v1", "predicateType": "https://slsa.dev/provenance/v1", "subject": [%s, %s]}\n' \
    "$(subject "$dir" demo-1.0.0.rpm)" "$(subject "$dir" sbom-demo-1.0.0.cdx.json)" > "$dir/provenance-demo.intoto.json"
  py make "$dir" --project demo
  py sign "$dir" --project demo --key "$k/signing.pem" --cert "$2" --cert-sig "$2.sig" --at-date "$3"
}
release "$tmp/r-good" "$tmp/good.cert" "$today"
release "$tmp/r-expired" "$tmp/expired.cert" "$(day -20)"
cp -r "$tmp/r-good" "$tmp/r-tampered"
echo tampered >> "$tmp/r-tampered/demo-1.0.0.rpm"
cp -r "$tmp/r-good" "$tmp/r-stray"
echo extra > "$tmp/r-stray/extra.rpm"

# verify <release> <trust> [more arguments]
verify() {
  python3 "$repo/release-manifest.py" verify "$1" --project demo --trust-state "$2" \
    --root-fingerprint "$root_fp" --standby-fingerprint "$standby_fp" --at-date "$today" "${@:3}"
}
# steps <release> <trust> [root fingerprint]: the README's openssl block
steps() { rel=$1 trust=$2 root_fp=${3:-$root_fp} p=demo bash -c "$steps_block"; }

# --- cases ------------------------------------------------------------------------------------
expect 0 "verifier: good Release" verify "$tmp/r-good" "$tmp/t-good"
expect 0 "openssl:  good Release" steps "$tmp/r-good" "$tmp/t-good"
expect 1 "verifier: revoked key" verify "$tmp/r-good" "$tmp/t-revoked"
expect 1 "openssl:  revoked key" steps "$tmp/r-good" "$tmp/t-revoked"
expect 1 "verifier: expired certificate" verify "$tmp/r-expired" "$tmp/t-good"
expect 1 "openssl:  expired certificate" steps "$tmp/r-expired" "$tmp/t-good"
expect 1 "verifier: tampered package" verify "$tmp/r-tampered" "$tmp/t-good"
expect 1 "openssl:  tampered package" steps "$tmp/r-tampered" "$tmp/t-good"
expect 1 "verifier: Revocation list 46 days old" verify "$tmp/r-good" "$tmp/t-stale"
expect 1 "openssl:  Revocation list 46 days old" steps "$tmp/r-good" "$tmp/t-stale"
expect 1 "verifier: pinned root fingerprint differs" \
  python3 "$repo/release-manifest.py" verify "$tmp/r-good" --project demo --trust-state "$tmp/t-good" \
  --root-fingerprint "$standby_fp" --standby-fingerprint "$standby_fp" --at-date "$today"
expect 1 "openssl:  pinned root fingerprint differs" steps "$tmp/r-good" "$tmp/t-good" "$standby_fp"
# The limits the README states: the openssl steps pass these; only the verifier refuses them.
expect 1 "verifier: unlisted file in the folder" verify "$tmp/r-stray" "$tmp/t-good"
expect 0 "openssl:  unlisted file in the folder (a stated limit)" steps "$tmp/r-stray" "$tmp/t-good"
expect 0 "verifier: --state records list version 2" verify "$tmp/r-good" "$tmp/t-v2" --state "$tmp/state.json"
expect 1 "verifier: --state refuses list rolled back to version 1" \
  verify "$tmp/r-good" "$tmp/t-good" --state "$tmp/state.json"
expect 0 "openssl:  list rolled back to version 1 (a stated limit)" steps "$tmp/r-good" "$tmp/t-good"
# Usage errors.
expect 2 "verifier: no --trust-state" python3 "$repo/release-manifest.py" verify "$tmp/r-good" \
  --project demo --root-fingerprint "$root_fp" --standby-fingerprint "$standby_fp"
expect 2 "verifier: malformed fingerprint" verify "$tmp/r-good" "$tmp/t-good" --root-fingerprint sha384:00

if [ "$fails" -ne 0 ]; then
  echo "$fails case(s) failed"
  exit 1
fi
echo "all cases passed"
