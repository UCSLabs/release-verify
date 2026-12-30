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
| `SHA384SUMS-<project>` | `<sha384>  <name>` per file, sorted, `sha384sum` format. Lists every package, the SBOM (`sbom-<project>-*.cdx.json`), the provenance (`provenance-<project>.intoto.json`) and, in a set with a package, the list of its programs (`BINARIES-<project>`), and nothing else. Three sets signed before that list existed have none: the verifier knows them by the digest of their package |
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
  previous generation's Standby root key. Its `previous-list:` field is the SHA-384 of the
  previous generation's last Revocation list.
- `revocations.txt` and `.sig`: the Revocation list, signed by the newest root and re-issued
  every month. A certificate whose serial or fingerprint it lists is refused. A new root's list
  carries forward every serial and fingerprint the older roots revoked: a revocation is never
  withdrawn.
- `revocations-<g>.txt` and `.sig`: for each older generation `g`, its last Revocation list,
  signed by root `g` and pinned by `previous-list:` in handover `g+1`. The verifier refuses a
  current list that drops anything they revoke.

The generation-1 root and standby fingerprints also travel outside GitHub. Take them from there,
never from this repository or from a Release: they are what makes this trust state trustworthy.

## Verify with the verifier

Needs Python 3.8 or later (standard library only; CI uses AlmaLinux 10's Python 3.12) and the
OpenSSL 3.5 or later command line on `PATH`. `--state` needs Linux or macOS; on Windows the
verifier refuses it with exit 2.

Download the Release's files into an empty folder, clone this repository, then:

> The verifier is only as trustworthy as the copy you run: a modified `release-manifest.py` can
> print `verified` for anything. Run it from a clean clone at a reviewed commit, or use the
> `openssl` steps below as the independent check, taken from the same reviewed source.


```sh
python3 release-manifest.py verify <release folder> --project <project> \
  --trust-state release-trust \
  --root-fingerprint sha384:<root fingerprint> \
  --standby-fingerprint sha384:<standby fingerprint> \
  --state ~/.local/state/release-verify.json   # mkdir -p ~/.local/state first
```

- `--project <p>` checks one project's set; `--all` checks every set in the folder (an aggregate
  Release). With `--project`, `--only <file>...` checks only the files you downloaded; at least
  one must be a package.
- `--state <file>` is strongly recommended. It records the Revocation list version, the revoked keys,
  the root generation and the root handovers seen, so a later run refuses a rolled-back list, a list
  that drops a revocation or a stripped handover.
  Without it a rollback inside 45 days cannot be seen, and the verifier warns. Give
  each machine or runner its own file. Runs that share one file wait for each other: each holds
  a lock on `<state>.lock`, a file the verifier creates next to it.
- `--at-date YYYY-MM-DD` checks as of another day (UTC) instead of today, for tests and audits.
  It cannot go with `--state` (exit 2), so an audit never records what it judged as of another
  day.
- The folder must hold only the Release. Any other file, including one your system adds, such
  as macOS Finder's `.DS_Store` or Windows' `desktop.ini`, is refused by name: remove it and
  verify again.

It prints the date it used, the root generation, the Revocation list's version and issue date,
and each set it checked. It warns when the list is more than 35 days old and refuses it after 45.

| Exit | Meaning |
|---|---|
| 0 | Verified |
| 1 | Refused: one `::error` line per reason |
| 2 | Usage or input error, including a state file that cannot be read, parsed, locked or written |
| 3 | Internal error: a bug in the verifier, never a verdict. Report it |

A Release verifies only while its certificate is valid. It says the files are ours and their key
is not withdrawn, not that they are the newest: choosing the version is your installer's job.

The other subcommands (`make`, `sign`, `resign`, `cert`, `revocations`, `handover`, `anchors`,
`fingerprint`) are the release pipeline's and the offline key ceremony's tools; the tests use them
with throwaway keys, except `resign`, which they do not run. The file's header describes them all. From generation 2, `revocations` needs
`--previous` (the last list before the new one) and refuses a list that drops what it revokes;
`handover` needs `--previous-list` (the old generation's last list), whose SHA-384 it writes as
`previous-list:`.

`release-manifest.py` is a copy of the release pipeline's own, with internal references taken
out and nothing else changed. The pipeline's check compares only `release-manifest.py` (not this
README or the tests), and only at the commit it pins: a later commit here is not seen until the
pin moves.

## Verify by hand with `openssl`

For one project's set, with OpenSSL 3.5 or later, bash and GNU coreutils (Linux). These steps
check:

- the root key in `anchors.txt` against the root fingerprint you obtained outside GitHub;
- the certificate's signature against that root key, its algorithm and fingerprint against the
  key it holds, and its dates (strict `YYYY-MM-DD`) against today;
- the Revocation list's signature against the root key, that its issue date is strict
  `YYYY-MM-DD` and at most 45 days old, and that neither the certificate's serial nor its
  fingerprint is on it;
- the manifest's signature against the certified key;
- each listed file's SHA-384.

They do **not** check, and only the verifier does:

- **Root handovers.** The steps work only while the root is generation 1 and refuse when
  `handovers/` exists. After a handover the second channel still holds only generation 1's
  fingerprints, so use the verifier.
- **Rollback.** They keep no state, so an older but still-fresh Revocation list (up to 45 days)
  passes, and so does an older trust state, including one whose `handovers/` folder was removed.
  Only `--state` sees either.
- **Unlisted files.** A file in the folder that the manifest does not list is not noticed: check
  only files the manifest lists, and install nothing else.
- **The SBOM, the provenance and the list of programs.** They do not check that the manifest lists
  them, or that the provenance covers the manifest.
- **Strict formats.** They read fields with `sed` and do not refuse unknown or out-of-order
  fields, a certificate longer than 13 months, the root generation a certificate or list names,
  or a malformed `revoked:` line.
- **Which project the set belongs to.** A set renamed for another project passes: use the
  verifier with `--project`.
- **The standby key**, the 35-day warning, and the algorithm of the root key in `anchors.txt`
  (the pinned fingerprint fixes the root key itself).

Set `rel` (the Release folder), `p` (the project), `trust` (the trust state folder), both folders
as absolute paths, and `root_fp` (`sha384:<hex>`, from outside GitHub), in the `bash` you will paste
the block into (start it first, or `export` them before it). Then paste the block. The first failed check prints `refused: <step>: <reason>` and ends that shell.
The Release passes only if the last line printed is `all checks passed`: anything else, a
message or none, means refused. CI runs this exact block against test Releases, each refusal
case checked for its step's message.

<!-- openssl-steps:start -->
```bash
set -euo pipefail
cd "$(mktemp -d)"
today=$(date -u +%F)
field() { sed -n "s/^$1: //p" "$2"; }
context() { echo "context-string:ucslabs-release-$1-v1"; }
refuse() { echo "refused: $*" >&2; exit 1; }
# A strict YYYY-MM-DD date: `date -d` alone would take "", "today" or "1 day ago".
a_date() { [[ $1 =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] && date -u -d "$1" +%s > /dev/null; }
fp_of() { echo "sha384:$(openssl dgst -sha384 -r "$1" | cut -d' ' -f1)"; }

# 1. The root key: generation 1 only, matching the fingerprint you obtained outside GitHub.
[ ! -e "$trust/handovers" ] || refuse "step 1: a root handover exists: use the verifier"
[ "$(field root-fingerprint "$trust/anchors.txt")" = "$root_fp" ] \
  || refuse "step 1: anchors.txt's root fingerprint is not the one you obtained"
field root-public-key "$trust/anchors.txt" | base64 -d > root.der \
  || refuse "step 1: anchors.txt's root key is not base64"
[ "$(fp_of root.der)" = "$root_fp" ] || refuse "step 1: anchors.txt's root key does not match its fingerprint"

# 2. The certificate: signed by the root, for an ML-DSA-87 key that matches its fingerprint,
#    valid today.
cert="$rel/SHA384SUMS-$p.cert"
openssl pkeyutl -verify -pubin -keyform DER -inkey root.der -rawin -in "$cert" \
  -sigfile "$cert.sig" -pkeyopt "$(context cert)" || refuse "step 2: the certificate is not signed by the root"
[ "$(field algorithm "$cert")" = ML-DSA-87 ] || refuse "step 2: the certificate is not for ML-DSA-87"
field public-key "$cert" | base64 -d > signing.der || refuse "step 2: the certificate's key is not base64"
[ "$(openssl pkey -pubin -inform DER -in signing.der -noout -text_pub | head -n 1)" = 'ML-DSA-87 Public-Key:' ] \
  || refuse "step 2: the certified key is not ML-DSA-87"
[ "$(fp_of signing.der)" = "$(field fingerprint "$cert")" ] \
  || refuse "step 2: the certificate's key does not match its fingerprint"
not_before=$(field not-before "$cert") not_after=$(field not-after "$cert")
a_date "$not_before" || refuse "step 2: the certificate's not-before is not YYYY-MM-DD"
a_date "$not_after" || refuse "step 2: the certificate's not-after is not YYYY-MM-DD"
[[ ! $today < $not_before && ! $today > $not_after ]] \
  || refuse "step 2: today is outside the certificate ($not_before to $not_after)"

# 3. The Revocation list: signed by the root, 0 to 45 days old, not listing this key.
list="$trust/revocations.txt"
openssl pkeyutl -verify -pubin -keyform DER -inkey root.der -rawin -in "$list" \
  -sigfile "$list.sig" -pkeyopt "$(context revocation)" || refuse "step 3: the Revocation list is not signed by the root"
issued=$(field issued "$list")
a_date "$issued" || refuse "step 3: the Revocation list's issued date is not YYYY-MM-DD"
age=$(( ($(date -u -d "$today" +%s) - $(date -u -d "$issued" +%s)) / 86400 ))
(( age >= 0 && age <= 45 )) || refuse "step 3: the Revocation list is $age days old (0 to 45 allowed)"
awk -v s="$(field serial "$cert")" -v f="$(field fingerprint "$cert")" \
  '$1 == "revoked:" && ($2 == s || $3 == f) { print "revoked: " $0; bad = 1 } END { exit bad }' "$list" \
  || refuse "step 3: the certificate's key is on the Revocation list"

# 4. The manifest: signed by the certified key, and every listed file matches it.
openssl pkeyutl -verify -pubin -keyform DER -inkey signing.der -rawin -in "$rel/SHA384SUMS-$p" \
  -sigfile "$rel/SHA384SUMS-$p.sig" -pkeyopt "$(context manifest)" \
  || refuse "step 4: the manifest is not signed by the certified key"
(cd "$rel" && sha384sum --strict -c "SHA384SUMS-$p") || refuse "step 4: a listed file is missing or differs"
echo "all checks passed"
```
<!-- openssl-steps:end -->

## Tests

`bash tests/run.sh` makes test Releases with throwaway keys and checks, for each, the verifier's
exit code and the result of the block above. CI runs it on every pull request and push to `main`,
in a container pinned by digest whose OpenSSL 3.5 command line `tests/install-openssl.sh`
installs.

The cases cover each check of the verifier's main path (signatures, certificate, Revocation list,
provenance, `--only`, `--all`, `--state`, one root handover) with a case that fails when the
check is removed. They do not cover every refusal of the handover chain (a fork, a gap, key
reuse, a wrong generation), a collision between two sets in `--all`, a stray file excused
because another set verifies, `resign`, or the `make` and `sign` refusals of inputs they validate.
A check not named here has no case of its own.
