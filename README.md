# release-verify

Verifies UCS Labs Releases: each project's `SHA384SUMS-<project>` manifest, signed with an
ML-DSA-87 Release signing key that an offline SLH-DSA-SHA2-256s root certifies.

**Not usable yet.** The trust state (below) is added to this repository after the key ceremony.
Until then there is no root to check against, and nothing verifies. Every key and fingerprint in
`tests/` is generated for one test run and thrown away: none of them is the Release root.

MIT licence.

## What a Release holds

Each project's set in a Release is flat and named after the project:

| File | What |
|---|---|
| `SHA384SUMS-<project>` | `<sha384>  <name>` per file, sorted, `sha384sum` format. Lists every package, the SBOM (`sbom-<project>-*.cdx.json`) and the provenance (`provenance-<project>.intoto.json`), and nothing else |
| `SHA384SUMS-<project>.sig` | ML-DSA-87 signature over the manifest, context `ucslabs-release-manifest-v1` |
| `SHA384SUMS-<project>.cert` | Certificate of the Release signing key: serial, root generation, algorithm, key, fingerprint, `not-before` and `not-after` (at most 13 months apart) |
| `SHA384SUMS-<project>.cert.sig` | SLH-DSA-SHA2-256s signature over the certificate by the Release root key, context `ucslabs-release-cert-v1` |

The context strings are fixed protocol values. A Release never carries a Revocation list or a
root handover: those come from the trust state.

## Trust state

Published in this repository's `release-trust/` folder after the key ceremony, never inside a
Release:

- `anchors.txt`: the generation-1 Release root key and Standby root key, each with its
  `sha384:` fingerprint.
- `handovers/<n>.txt` and `.sig`: one per root change, generation 2 onward, signed by the
  previous generation's Standby root key.
- `revocations.txt` and `.sig`: the Revocation list, signed by the newest root and re-issued
  every month. A certificate whose serial or fingerprint it lists is refused.

The generation-1 root and standby fingerprints also travel outside GitHub. Take them from there,
never from this repository or from a Release: they are what makes this trust state trustworthy.

## Verify with the verifier

Needs Python 3 (standard library only) and the OpenSSL 3.5 or later command line on `PATH`.
`--state` needs Linux or macOS.

Download the Release's files into an empty folder, clone this repository, then:

```sh
python3 release-manifest.py verify <release folder> --project <project> \
  --trust-state release-trust \
  --root-fingerprint sha384:<root fingerprint> \
  --standby-fingerprint sha384:<standby fingerprint> \
  --state ~/.local/state/release-verify.json
```

- `--project <p>` checks one project's set; `--all` checks every set in the folder (an aggregate
  Release). With `--project`, `--only <file>...` checks only the files you downloaded; at least
  one must be a package.
- `--state <file>` is strongly recommended. It records the Revocation list version, the root
  generation and the root handovers seen, so a later run refuses a rolled-back list or a stripped
  handover. Without it a rollback inside 45 days cannot be seen, and the verifier warns. Give
  each machine or runner its own file, and do not run two checks on one file at once.
- `--at-date YYYY-MM-DD` checks as of another day (UTC) instead of today, for tests and audits.

It prints the date it used, the root generation, the Revocation list's version and issue date,
and each set it checked. It warns when the list is more than 35 days old and refuses it after 45.

| Exit | Meaning |
|---|---|
| 0 | Verified |
| 1 | Refused: one `::error` line per reason |
| 2 | Usage or input error, including a state file that cannot be read, parsed or written |

A Release verifies only while its certificate is valid. It says the files are ours and their key
is not withdrawn, not that they are the newest: choosing the version is your installer's job.

The other subcommands (`make`, `sign`, `cert`, `revocations`, `handover`, `anchors`,
`fingerprint`) are the release pipeline's and the offline key ceremony's tools; the tests use them
with throwaway keys. The file's header describes them all.

## Verify by hand with `openssl`

For one project's set, with OpenSSL 3.5 or later, bash and GNU coreutils (Linux). These steps
check:

- the root key in `anchors.txt` against the root fingerprint you obtained outside GitHub;
- the certificate's signature against that root key, its algorithm, and its dates against today;
- the Revocation list's signature against the root key, that it is at most 45 days old, and that
  neither the certificate's serial nor its fingerprint is on it;
- the manifest's signature against the certified key;
- each listed file's SHA-384.

They do **not** check, and only the verifier does:

- **Root handovers.** The steps work only while the root is generation 1 and refuse when
  `handovers/` exists. After a handover the second channel still holds only generation 1's
  fingerprints, so use the verifier.
- **Rollback.** They keep no state, so an older but still-fresh Revocation list (up to 45 days)
  passes.
- **Unlisted files.** A file in the folder that the manifest does not list is not noticed: check
  only files the manifest lists, and install nothing else.
- **The SBOM and provenance.** They do not check that the manifest lists them, or that the
  provenance covers the manifest.
- **Strict formats.** They read fields with `sed` and do not refuse unknown, repeated or
  out-of-order fields, a certificate longer than 13 months, or a malformed `revoked:` line.
- **The standby key**, the 35-day warning, and the algorithm of the root key in `anchors.txt`
  (the pinned fingerprint fixes the root key itself).

Set `rel` (the Release folder), `p` (the project), `trust` (the trust state folder), both folders
as absolute paths, and `root_fp` (`sha384:<hex>`, from outside GitHub). Then start `bash` and
paste the block. `set -e` ends that shell at the first failed check; the last line prints `all
checks passed`. CI runs this exact block against test Releases.

<!-- openssl-steps:start -->
```bash
set -euo pipefail
cd "$(mktemp -d)"
today=$(date -u +%F)
field() { sed -n "s/^$1: //p" "$2"; }
context() { echo "context-string:ucslabs-release-$1-v1"; }

# 1. The root key: generation 1 only, matching the fingerprint you obtained outside GitHub.
if [ -e "$trust/handovers" ]; then echo "a root handover exists: use the verifier"; exit 1; fi
[ "$(field root-fingerprint "$trust/anchors.txt")" = "$root_fp" ]
field root-public-key "$trust/anchors.txt" | base64 -d > root.der
[ "sha384:$(openssl dgst -sha384 -r root.der | cut -d' ' -f1)" = "$root_fp" ]

# 2. The certificate: signed by the root, for ML-DSA-87, valid today.
cert="$rel/SHA384SUMS-$p.cert"
openssl pkeyutl -verify -pubin -keyform DER -inkey root.der -rawin -in "$cert" \
  -sigfile "$cert.sig" -pkeyopt "$(context cert)"
[ "$(field algorithm "$cert")" = ML-DSA-87 ]
[[ ! $today < $(field not-before "$cert") && ! $today > $(field not-after "$cert") ]]

# 3. The Revocation list: signed by the root, 0 to 45 days old, not listing this key.
list="$trust/revocations.txt"
openssl pkeyutl -verify -pubin -keyform DER -inkey root.der -rawin -in "$list" \
  -sigfile "$list.sig" -pkeyopt "$(context revocation)"
age=$(( ($(date -u -d "$today" +%s) - $(date -u -d "$(field issued "$list")" +%s)) / 86400 ))
(( age >= 0 && age <= 45 ))
awk -v s="$(field serial "$cert")" -v f="$(field fingerprint "$cert")" \
  '$1 == "revoked:" && ($2 == s || $3 == f) { print "revoked: " $0; bad = 1 } END { exit bad }' "$list"

# 4. The manifest: signed by the certified key, and every listed file matches it.
field public-key "$cert" | base64 -d > signing.der
openssl pkeyutl -verify -pubin -keyform DER -inkey signing.der -rawin -in "$rel/SHA384SUMS-$p" \
  -sigfile "$rel/SHA384SUMS-$p.sig" -pkeyopt "$(context manifest)"
(cd "$rel" && sha384sum --strict -c "SHA384SUMS-$p")
echo "all checks passed"
```
<!-- openssl-steps:end -->

## Tests

`bash tests/run.sh` makes test Releases with throwaway keys and checks, for each, the verifier's
exit code and the result of the block above. CI runs it on every pull request and push to `main`,
in a container pinned by digest whose OpenSSL 3.5 command line `tests/install-openssl.sh`
installs.
