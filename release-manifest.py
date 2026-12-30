#!/usr/bin/env python3
"""Make, sign and verify Release manifests under an offline root.

Why: a modified, unsigned or unapproved artefact is refused, and the root that decides what is
trusted is held offline. Post-quantum signatures only, SHA-384 hashing.

A project's set in a Release directory (flat, project-named):

    SHA384SUMS-<project>            `<sha384>  <name>` per file, sorted; lists the packages, at least
                                    one sbom-<project>-*.cdx.json and provenance-<project>.intoto.json
    SHA384SUMS-<project>.sig        ML-DSA-87 over the manifest, context ucslabs-release-manifest-v1
    SHA384SUMS-<project>.cert       certificate of the Release signing key (below)
    SHA384SUMS-<project>.cert.sig   SLH-DSA-SHA2-256s by the Release root key, context
                                    ucslabs-release-cert-v1

Every name starting `SHA384SUMS-` is reserved and never listed in a manifest.

The trust state is a directory given apart from the Release (published in
`UCSLabs/release-verify`, see its README.md):

    anchors.txt                 generation-1 Release root key and Standby root key
    handovers/<n>.txt, .sig     generation n (2, 3, ...), signed by generation n-1's standby,
                                context ucslabs-release-root-handover-v1
    revocations.txt, .sig       the Revocation list, signed by the newest root, context
                                ucslabs-release-revocation-v1
    revocations-<g>.txt, .sig   for each older generation g: its last list, signed by root g. The
                                current list must repeat every serial and fingerprint in them

Every text file is UTF-8, LF, one `key: value` per line in a fixed order (the *_FIELDS lists
below); an unknown, missing, repeated or out-of-order field refuses. A public key is `<base64 of
DER SubjectPublicKeyInfo>` on one line, next to its `sha384:<hex>` fingerprint, and the two must
agree. The fingerprint is what a person compares; the key is what is used.

Subcommands:

    verify <dir> (--project <p> [--only <file> ...] | --all) --trust-state <dir>
           --root-fingerprint sha384:<hex> --standby-fingerprint sha384:<hex>
           [--state <file>] [--at-date YYYY-MM-DD]
    make   <dir> --project <p>
    resign <published set> --project <p> --trust-state <dir> --root-fingerprint sha384:<hex>
           --standby-fingerprint sha384:<hex> --out <new dir> [--rebuild <dir>] [--at-date YYYY-MM-DD]
    sign   <dir> --project <p> --key <signing key> --cert <file> --cert-sig <file>
           [--passin-env NAME] [--at-date YYYY-MM-DD]
    cert   --root-key <key> --signing-public <key> --serial <n> --generation <n>
           --not-before <date> --not-after <date> --out <file>
    revocations --root-key <key> --version <n> --generation <n> --issued <date>
           [--revoke "<serial> sha384:<hex> <date> <reason>" ...] [--previous <list>] --out <file>
           (--previous, the last list before this one, is required from generation 2)
    handover --standby-key <key> --generation <n> --date <date> --root-public <key>
           --standby-public <key> --previous-list <generation n-1's last list> --out <file>
    anchors --root-public <key> --standby-public <key> --out <file>
    fingerprint <public or private key file>

`cert`, `revocations` and `handover` write <out> and <out>.sig; they are the offline ceremony's
tools. For an encrypted key each command asks for its passphrase once, on
the terminal, and gives it to OpenSSL through its own environment (`-passin env:`), never argv or
disk; in `sign`, --passin-env NAME names a variable that already holds it, so the release job never
writes the decrypted key or the passphrase to disk.
`handover` refuses only the standby it spends as a new key; a key from an older generation is
refused by `verify`, which has the trust state.

`verify` refuses, with exit 1 and one `::error` line for each reason: pinned fingerprints that
differ from anchors.txt, or a key that does not match its fingerprint; a broken handover chain, a
handover not signed by the previous generation's standby, or one that differs from the one the
state file recorded for its generation (a fork: both digests are printed); a root generation older
than the state file's; a Revocation list not signed by the newest root, past 45 days, issued in
the future, older than the state file's, or one that drops a revoked key the state file has seen
for that root; a certificate not signed by the newest root, outside
its dates or longer than 13 months, or on the Revocation list; a signing key that is not the
certificate's; any algorithm but ML-DSA-87 for signing and SLH-DSA-SHA2-256s for the roots; a
manifest that is malformed, does not list the SBOM and provenance, has a package and does not list
BINARIES-<project> (the programs in its packages), or does not match the files; a
provenance file that does not cover the manifest; a file that belongs to no set that verifies (with
--all, to no set or to two); a directory, a link or an unsafe name; a key reused across roles or
generations. With --project, a file of another project's set is accepted only when that set
verifies too, and a listed file that is absent is refused unless the caller names what it
downloaded with --only. It warns when the list is past 35 days, when no --state is given (a
rollback inside 45 days cannot then be seen) and when the state file does not exist yet. With
--state it records the list version (counted within one root generation), the root generation, each
handover's digest and the revoked keys as soon as the trust state verifies, whatever the Release
then gives. Runs that share a state file take turns: each holds `<state>.lock` from reading it to
writing it. Verify in a folder that holds only the Release.

A set verifies only while its certificate is valid: the <project>-latest sets are re-signed before
that, and an older Release is not verifiable after its certificate ends.
A set says its files are ours, not that they are the newest: which version to install is the
installer's choice.

--state needs Linux or macOS (the lock uses fcntl); everything else runs anywhere Python and
OpenSSL do.

`resign` is the first half of re-signing a published set (the release job does
the rest with `make` and `sign`). It refuses unless the set verifies against its own manifest,
signature and certificate under the root generation that certified it, as the trust state's
handover chain gives it, with the certificate's dates and the Revocation list ignored and nothing
else; the folder must hold that set and nothing more. Without --rebuild it also refuses a set
whose key is on the current Revocation list: a revoked key may have signed a swapped file, so its
sets are re-signed only as after a leak. With --rebuild (after a leak) the packages,
every listed file but the SBOMs and the provenance, must also be exactly the rebuild's, by name and
SHA-384; any difference refuses and names the files. It then copies into <new dir>, which it
creates, the files the new set lists: the published files, or after a leak the published packages
with the rebuild's SBOMs and provenance (which name the rebuild's run).

--at-date replaces today's date (UTC) for tests and audits; the date used is always printed. It
cannot go with --state (exit 2).

Exit 0: verified. Exit 1: refused. Exit 2: usage or input error. Exit 3: internal error (a bug,
never a verdict).
Needs Python 3.8 or later (standard library only) and OpenSSL 3.5 or later on PATH.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import hmac
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import traceback
from datetime import date, datetime, timezone
from pathlib import Path

RESERVED_PREFIX = "SHA384SUMS-"
REMOVE = "remove it from the folder (the folder must hold only the Release)"
CTX_MANIFEST = "ucslabs-release-manifest-v1"
CTX_CERT = "ucslabs-release-cert-v1"
CTX_REVOCATION = "ucslabs-release-revocation-v1"
CTX_HANDOVER = "ucslabs-release-root-handover-v1"

SIGNING_ALG = "ML-DSA-87"
ROOT_ALG = "SLH-DSA-SHA2-256s"
# OID -> (name, public key bytes, signature bytes). FIPS 204 table 2, FIPS 205 table 2.
ALLOWED: dict[str, tuple[str, int, int]] = {
    "2.16.840.1.101.3.4.3.19": (SIGNING_ALG, 2592, 4627),
    "2.16.840.1.101.3.4.3.24": (ROOT_ALG, 64, 29792),
}
SIG_LEN = {v[0]: v[2] for v in ALLOWED.values()}

LIST_WARN_DAYS = 35
LIST_MAX_DAYS = 45
CERT_MAX_MONTHS = 13

PROJECT_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}\Z")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+~-]{0,199}\Z")
LINE_RE = re.compile(r"^([0-9a-f]{96})  ([^\n]+)\Z")
# A set with a package lists its programs in BINARIES-<project>. These three sets were signed before
# that rule: they verify, and are signed again, as they are. Each is known by the SHA-384 of its one
# package, so no other set passes for one, whatever its name. Never add a set here.
BEFORE_BINARIES = frozenset({
    "159011c5f22c5d608cf68ab264650dcabef2d5f4659faf2c3f81db0638dff6e1fc625f70022d00f36cc548da1ecb1c4d",
    "6a822767154f9c916bb8762fef4326ad1ce671d5db9258f9896b6b475c9dbe8083f4313a839dad1c2a9851ace74d9159",
    "bf682c0fd92b0d0653c3b75538f88b44727f4481370487958c0aa414d42e3da351168c7853a8e74ca311f5508eb1b819",
})
FINGERPRINT_RE = re.compile(r"^sha384:[0-9a-f]{96}\Z")
INT_RE = re.compile(r"^[1-9][0-9]{0,8}\Z")
DATE_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}\Z")
B64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}\Z")
HEX96_RE = re.compile(r"^[0-9a-f]{96}\Z")
ENV_NAME_RE = re.compile(r"^[A-Z_][A-Z0-9_]{0,63}\Z")
MAX_TEXT = 1 << 20
MAX_SIG = 1 << 16

CERT_FIELDS = ["format", "serial", "root-generation", "algorithm", "fingerprint", "public-key",
               "not-before", "not-after"]
ANCHOR_FIELDS = ["format", "root-public-key", "root-fingerprint", "standby-public-key",
                 "standby-fingerprint"]
HANDOVER_FIELDS = ["format", "generation", "date", "root-public-key", "root-fingerprint",
                   "standby-public-key", "standby-fingerprint", "previous-list"]
REVOCATION_FIELDS = ["format", "version", "root-generation", "issued"]


class Refusal(Exception):
    """A policy failure: exit 1."""


class UsageError(Exception):
    """A usage or input error: exit 2."""


# --- small helpers ----------------------------------------------------------------------------


def valid_name(name: str) -> bool:
    return bool(NAME_RE.match(name)) and ".." not in name and not name.startswith(RESERVED_PREFIX)


def set_names(project: str) -> list[str]:
    m = RESERVED_PREFIX + project
    return [m, m + ".sig", m + ".cert", m + ".cert.sig"]


def project_arg(value: str) -> str:
    if not PROJECT_RE.match(value):
        raise UsageError(f"--project {value!r} is not a project name ([a-z0-9-], 64 at most)")
    return value


def sha384_file(path: Path) -> str:
    digest = hashlib.sha384()
    with open(path, "rb") as handle:
        while chunk := handle.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def read_small(path: Path, limit: int, what: str) -> bytes:
    try:
        if not stat.S_ISREG(os.lstat(path).st_mode):
            raise Refusal(f"{what} {path} is not a regular file")
        with open(path, "rb") as handle:
            data = handle.read(limit + 1)
    except FileNotFoundError as exc:
        raise Refusal(f"{what} {path} is missing") from exc
    except OSError as exc:
        raise Refusal(f"{what} {path} cannot be read: {exc.strerror}") from exc
    if len(data) > limit:
        raise Refusal(f"{what} {path} is larger than {limit} bytes")
    return data


def a_dir(arg: str, what: str) -> Path:
    path = Path(arg)
    if not path.is_dir() or path.is_symlink():
        raise UsageError(f"{what} {arg} is not a directory")
    return path


def parse_date(value: str, what: str) -> date:
    if not DATE_RE.match(value):
        raise Refusal(f"{what} {value!r} is not a YYYY-MM-DD date")
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise Refusal(f"{what} {value!r} is not a date") from exc


def add_months(day: date, months: int) -> date:
    """The same day `months` later, or the month's last day when it has no such day."""
    total = day.month - 1 + months
    year, month = day.year + total // 12, total % 12 + 1
    if year > date.max.year:
        return date.max
    for d in (day.day, 30, 29, 28):
        try:
            return date(year, month, d)
        except ValueError:
            continue
    raise AssertionError("unreachable")


def today(args: argparse.Namespace) -> date:
    if args.at_date:
        try:
            return parse_date(args.at_date, "--at-date")
        except Refusal as exc:
            raise UsageError(str(exc)) from exc
    return datetime.now(timezone.utc).date()


def scan(dist: Path) -> tuple[dict[str, Path], list[str]]:
    """The regular files of dist by name, and the problems with the other entries."""
    files: dict[str, Path] = {}
    problems: list[str] = []
    for entry in sorted(os.scandir(dist), key=lambda e: e.name):
        if not stat.S_ISREG(entry.stat(follow_symlinks=False).st_mode):
            problems.append(f"{entry.name!r} is not a regular file (directory or link): {REMOVE}")
        elif not NAME_RE.match(entry.name):
            problems.append(f"{entry.name!r} has an unsafe name: {REMOVE}")
        else:
            files[entry.name] = Path(entry.path)
    return files, problems


# --- strict text formats ----------------------------------------------------------------------


def text_lines(data: bytes, what: str) -> list[str]:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise Refusal(f"{what} is not UTF-8") from exc
    if not text.endswith("\n") or "\r" in text or "\n\n" in text or text == "\n":
        raise Refusal(f"{what} must use LF only, have no blank line and end with a newline")
    return text[:-1].split("\n")


def parse_kv(data: bytes, fields: list[str], what: str, fmt: str,
             repeated: str | None = None) -> tuple[dict[str, str], list[str]]:
    """Fields in exactly this order, then any number of `repeated` lines. Refuses anything else."""
    values: dict[str, str] = {}
    extra: list[str] = []
    for number, line in enumerate(text_lines(data, what), start=1):
        key, sep, value = line.partition(": ")
        if not sep or not value or value != value.strip():
            raise Refusal(f"{what} line {number} is not `key: value`")
        if len(values) < len(fields):
            if key != fields[len(values)]:
                raise Refusal(f"{what} line {number}: expected {fields[len(values)]!r}, found {key!r}")
            values[key] = value
        elif repeated is not None and key == repeated:
            extra.append(value)
        else:
            raise Refusal(f"{what} line {number}: unexpected field {key!r}")
    if len(values) < len(fields):
        raise Refusal(f"{what} is missing {fields[len(values)]!r}")
    if values["format"] != fmt:
        raise Refusal(f"{what} has format {values['format']!r}, not {fmt!r}")
    return values, extra


def int_field(values: dict[str, str], key: str, what: str) -> int:
    if not INT_RE.match(values[key]):
        raise Refusal(f"{what} {key} {values[key]!r} is not a positive integer")
    return int(values[key])


def packages(project: str, names) -> list[str]:
    """The files of a set that are neither its SBOMs, its provenance nor its list of programs."""
    return sorted(n for n in names if n not in (f"provenance-{project}.intoto.json", f"BINARIES-{project}")
                  and not (n.startswith(f"sbom-{project}-") and n.endswith(".cdx.json")))


def signed_before_binaries(project: str, entries: dict[str, str]) -> bool:
    """Is this one of the three sets that have no list of programs, and never get one? By its files'
    digests."""
    its = packages(project, entries)
    return len(its) == 1 and entries[its[0]] in BEFORE_BINARIES


def parse_manifest(data: bytes, project: str) -> dict[str, str]:
    entries: dict[str, str] = {}
    previous = b""
    for number, line in enumerate(text_lines(data, f"the manifest of {project}"), start=1):
        match = LINE_RE.match(line)
        if not match:
            raise Refusal(f"{project}: manifest line {number} is malformed")
        digest, name = match.groups()
        if not valid_name(name):
            raise Refusal(f"{project}: manifest line {number}: unsafe or reserved name {name!r}")
        if name in entries:
            raise Refusal(f"{project}: manifest line {number}: duplicate entry {name!r}")
        if name.encode() < previous:
            raise Refusal(f"{project}: manifest line {number}: entries are not sorted")
        previous = name.encode()
        entries[name] = digest
    missing = []
    if not any(n.startswith(f"sbom-{project}-") and n.endswith(".cdx.json") for n in entries):
        missing.append(f"an SBOM (sbom-{project}-*.cdx.json)")
    if f"provenance-{project}.intoto.json" not in entries:
        missing.append(f"provenance-{project}.intoto.json")
    if packages(project, entries) and f"BINARIES-{project}" not in entries and not signed_before_binaries(project, entries):
        missing.append(f"BINARIES-{project}, the programs in its packages")
    if missing:
        raise Refusal(f"{project}: the manifest does not list " + " or ".join(missing))
    return entries


# --- OpenSSL ----------------------------------------------------------------------------------


def openssl_path() -> str:
    exe = shutil.which("openssl")
    if not exe:
        raise UsageError("openssl is missing (OpenSSL 3.5 or later is needed)")
    out = subprocess.run([exe, "version"], capture_output=True, text=True, check=False).stdout
    match = re.match(r"OpenSSL (\d+)\.(\d+)", out)
    if not match or (int(match[1]), int(match[2])) < (3, 5):
        raise UsageError(f"OpenSSL 3.5 or later is needed, found: {out.strip() or 'unknown'}")
    return exe


PASSIN_ENV = "RELEASE_MANIFEST_PASSPHRASE"


def ask_passin(key: str) -> list[str] | None:
    """For an encrypted PEM key, ask its passphrase once and hand it to every OpenSSL call of this
    run through this process's environment: -passin env:, never argv or disk. Without this each
    OpenSSL call asked again, two or three times per command. None for any other file: OpenSSL then
    reads it as it is."""
    if not Path(key).is_file():  # a FIFO would block the open; public_der refuses it later
        return None
    try:
        with open(key, "rb") as f:
            encrypted = f.read(64).startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----")
    except OSError:
        return None
    if not encrypted:
        return None
    try:
        os.environ[PASSIN_ENV] = getpass.getpass(f"Enter pass phrase for {key}: ")
    except EOFError as exc:  # no terminal and nothing on stdin: say so, not an internal error
        raise UsageError(f"no passphrase for {key}: run on a terminal, or use --passin-env with sign") from exc
    return ["-passin", f"env:{PASSIN_ENV}"]


def run_openssl(args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run([openssl_path(), *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          check=False)


# --- DER and keys -----------------------------------------------------------------------------


def der_item(buf: bytes, pos: int) -> tuple[int, bytes, int]:
    """Read one DER item: (tag, content, next position). Strict about lengths."""
    if pos + 2 > len(buf):
        raise Refusal("the public key is truncated")
    tag = buf[pos]
    first = buf[pos + 1]
    pos += 2
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or count > 3 or pos + count > len(buf):
            raise Refusal("the public key has a bad length field")
        length = int.from_bytes(buf[pos : pos + count], "big")
        pos += count
        if length < 0x80 or buf[pos - count] == 0:
            raise Refusal("the public key length is not minimally encoded")
    if pos + length > len(buf):
        raise Refusal("the public key is truncated")
    return tag, buf[pos : pos + length], pos + length


def oid_text(content: bytes) -> str:
    if not content or content[-1] & 0x80:
        raise Refusal("the public key has a bad algorithm identifier")
    values: list[int] = []
    current = 0
    for byte in content:
        current = (current << 7) | (byte & 0x7F)
        if not byte & 0x80:
            values.append(current)
            current = 0
    first = values[0]
    head = [first // 40, first % 40] if first < 80 else [2, first - 80]
    return ".".join(str(v) for v in head + values[1:])


def classify_spki(der: bytes) -> str:
    """Algorithm name of a DER SubjectPublicKeyInfo. Refuses anything not on the allow list."""
    tag, body, end = der_item(der, 0)
    if tag != 0x30 or end != len(der):
        raise Refusal("the public key is not a single DER SubjectPublicKeyInfo")
    tag, algorithm, after = der_item(body, 0)
    if tag != 0x30:
        raise Refusal("the public key has no algorithm identifier")
    tag, oid, rest = der_item(algorithm, 0)
    if tag != 0x06:
        raise Refusal("the public key has a bad algorithm identifier")
    oid_dotted = oid_text(oid)
    if oid_dotted not in ALLOWED:
        raise Refusal(f"the key algorithm (OID {oid_dotted}) is not {SIGNING_ALG} or {ROOT_ALG}. "
                      "Classical keys are refused.")
    if rest != len(algorithm):
        raise Refusal("the public key has unexpected algorithm parameters")
    tag, bits, tail = der_item(body, after)
    if tag != 0x03 or tail != len(body) or not bits or bits[0] != 0:
        raise Refusal("the public key has a bad key bit string")
    name, key_len, _ = ALLOWED[oid_dotted]
    if len(bits) - 1 != key_len:
        raise Refusal(f"the {name} public key has the wrong length ({len(bits) - 1} bytes)")
    return name


def fingerprint(der: bytes) -> str:
    return "sha384:" + hashlib.sha384(der).hexdigest()


def der_to_pem(der: bytes) -> str:
    body = base64.b64encode(der).decode()
    lines = "\n".join(body[i : i + 64] for i in range(0, len(body), 64))
    return f"-----BEGIN PUBLIC KEY-----\n{lines}\n-----END PUBLIC KEY-----\n"


def key_from_fields(values: dict[str, str], key_field: str, fp_field: str, alg: str, what: str) -> bytes:
    """The DER key in `key_field`, checked against `fp_field` and the expected algorithm."""
    if not B64_RE.match(values[key_field]):
        raise Refusal(f"{what} {key_field} is not base64 on one line")
    try:
        der = base64.b64decode(values[key_field], validate=True)
    except ValueError as exc:
        raise Refusal(f"{what} {key_field} is not valid base64") from exc
    name = classify_spki(der)
    if name != alg:
        raise Refusal(f"{what} {key_field} is {name}, not {alg}")
    if not FINGERPRINT_RE.match(values[fp_field]):
        raise Refusal(f"{what} {fp_field} is not sha384:<96 hex>")
    if not hmac.compare_digest(fingerprint(der), values[fp_field]):
        raise Refusal(f"{what} {key_field} does not match its {fp_field}")
    return der


def public_der(path: str, passin: list[str] | None = None) -> bytes:
    """DER SPKI of a public or private key file, through OpenSSL. `passin` unlocks an encrypted
    private key (["-passin", "env:NAME"])."""
    if not Path(path).is_file():
        raise UsageError(f"{path} is not a file")
    # The -pubin try is given an empty passphrase so that an encrypted private key fails it at
    # once instead of asking on the terminal; the second try then unlocks it.
    for extra in (["-pubin", "-passin", "pass:"], passin or []):
        done = run_openssl(["pkey", *extra, "-in", path, "-pubout", "-outform", "DER"])
        if done.returncode == 0:
            return done.stdout
    raise UsageError(f"{path} is not a key OpenSSL can read"
                     + (", or the passphrase is wrong" if passin else ""))


def verify_sig(der: bytes, data: bytes, sig: bytes, context: str) -> bool:
    if len(sig) != SIG_LEN[classify_spki(der)]:
        return False
    with tempfile.TemporaryDirectory() as tmp:
        for name, content in (("m", data), ("s", sig), ("p", der_to_pem(der).encode())):
            Path(tmp, name).write_bytes(content)
        done = run_openssl(["pkeyutl", "-verify", "-pubin", "-inkey", str(Path(tmp, "p")), "-rawin",
                            "-in", str(Path(tmp, "m")), "-sigfile", str(Path(tmp, "s")),
                            "-pkeyopt", f"context-string:{context}"])
    return done.returncode == 0


def sign_bytes(key: str, data: bytes, context: str, alg: str,
               passin: list[str] | None = None) -> tuple[bytes, bytes]:
    """Sign with a key of algorithm `alg`; return (signature, DER public key). Checks its own work."""
    der = public_der(key, passin)
    name = classify_spki(der)
    if name != alg:
        raise Refusal(f"{key} is a {name} key, not {alg}")
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "m").write_bytes(data)
        done = run_openssl(["pkeyutl", "-sign", "-inkey", key, *(passin or []), "-rawin", "-in", str(Path(tmp, "m")),
                            "-pkeyopt", f"context-string:{context}", "-out", str(Path(tmp, "s"))])
        if done.returncode != 0 or not Path(tmp, "s").is_file():
            raise Refusal(f"OpenSSL could not sign with {key}")
        sig = Path(tmp, "s").read_bytes()
    if not verify_sig(der, data, sig, context):
        raise Refusal("the new signature does not verify")
    return sig, der


# --- trust state ------------------------------------------------------------------------------


class Trust:
    def __init__(self) -> None:
        self.generation = 1
        self.roots: dict[int, bytes] = {}  # every generation's root, for re-signing (cmd_resign)
        self.handover_digests: dict[str, str] = {}
        self.list_version = 0
        self.list_issued = date.min
        self.revoked_serials: set[int] = set()
        self.revoked_fps: set[str] = set()
        self.revoked: set[str] = set()  # "<serial> <fingerprint>", for the state file


def load_state(path: Path | None) -> dict:
    """The state file, or the state of a first run when there is none yet."""
    if path is None or not path.exists():
        return {"list-version": 0, "root-generation": 1, "handovers": {}, "revoked": []}
    try:
        state = json.loads(read_small(path, MAX_TEXT, "state file"))
    except (ValueError, RecursionError, Refusal) as exc:
        raise UsageError(f"the state file {path} cannot be read as JSON") from exc
    ok = (isinstance(state, dict) and set(state) == {"list-version", "root-generation", "handovers", "revoked"}
          and type(state["list-version"]) is int and type(state["root-generation"]) is int
          and state["list-version"] >= 0 and state["root-generation"] >= 1
          and isinstance(state["handovers"], dict)
          and all(isinstance(v, str) and re.fullmatch("[0-9a-f]{96}", v) for v in state["handovers"].values())
          and isinstance(state["revoked"], list)
          and all(isinstance(v, str) and re.fullmatch("[1-9][0-9]{0,8} sha384:[0-9a-f]{96}", v)
                  for v in state["revoked"]))
    if not ok:
        raise UsageError(f"the state file {path} is malformed")
    return state


def load_trust(trust_dir: Path, root_fp: str, standby_fp: str, state: dict, now: date) -> Trust:
    trust = Trust()
    anchors, _ = parse_kv(read_small(trust_dir / "anchors.txt", MAX_TEXT, "anchors"), ANCHOR_FIELDS,
                          "anchors.txt", "ucslabs-release-anchors-v1")
    for key in ("root-fingerprint", "standby-fingerprint"):
        if not FINGERPRINT_RE.match(anchors[key]):
            raise Refusal(f"anchors.txt {key} is not sha384:<96 hex>")
    if not (hmac.compare_digest(anchors["root-fingerprint"], root_fp)
            and hmac.compare_digest(anchors["standby-fingerprint"], standby_fp)):
        raise Refusal("the pinned fingerprints differ from anchors.txt: do not trust this trust state")
    root = key_from_fields(anchors, "root-public-key", "root-fingerprint", ROOT_ALG, "anchors.txt")
    standby = key_from_fields(anchors, "standby-public-key", "standby-fingerprint", ROOT_ALG, "anchors.txt")
    used = {root, standby}
    if len(used) != 2:
        raise Refusal("anchors.txt names the same key as root and standby")
    trust.roots[1] = root

    # The handover chain: 2, 3, ... with no gap and nothing else in the folder.
    pinned_lists: dict[int, str] = {}  # generation -> the SHA-384 of its last list, from the next handover
    hdir = trust_dir / "handovers"
    names: set[str] = set()
    if hdir.exists() or hdir.is_symlink():
        if not hdir.is_dir() or hdir.is_symlink():
            raise Refusal("handovers is not a directory")
        names = {e.name for e in os.scandir(hdir)}
    generations = sorted(int(n[:-4]) for n in names if re.fullmatch(r"[1-9][0-9]{0,8}\.txt", n))
    expected = {f"{g}.txt" for g in generations} | {f"{g}.txt.sig" for g in generations}
    if names != expected or generations != list(range(2, 2 + len(generations))):
        raise Refusal("handovers/ must hold 2.txt, 2.txt.sig, 3.txt, ... with no gap and nothing else")
    for g in generations:
        what = f"handover {g}"
        data = read_small(hdir / f"{g}.txt", MAX_TEXT, what)
        sig = read_small(hdir / f"{g}.txt.sig", MAX_SIG, what + " signature")
        if not verify_sig(standby, data, sig, CTX_HANDOVER):
            raise Refusal(f"{what} is not signed by generation {g - 1}'s Standby root key")
        digest = hashlib.sha384(data).hexdigest()  # the signature is randomised; the content is what forks
        seen = state["handovers"].get(str(g))
        if seen is not None and not hmac.compare_digest(seen, digest):
            raise Refusal(f"fork: handover {g} is sha384:{digest}, but the state file recorded "
                          f"sha384:{seen} for generation {g}. A Standby root key has leaked: stop, and "
                          "re-pin from the second channel")
        values, _ = parse_kv(data, HANDOVER_FIELDS, what, "ucslabs-release-root-handover-v1")
        if int_field(values, "generation", what) != g:
            raise Refusal(f"{what} names generation {values['generation']}")
        if parse_date(values["date"], f"{what} date") > now:
            raise Refusal(f"{what} is dated in the future")
        if not FINGERPRINT_RE.match(values["previous-list"]):
            raise Refusal(f"{what} previous-list is not sha384:<96 hex>")
        pinned_lists[g - 1] = values["previous-list"]
        trust.handover_digests[str(g)] = digest
        root = key_from_fields(values, "root-public-key", "root-fingerprint", ROOT_ALG, what)
        standby = key_from_fields(values, "standby-public-key", "standby-fingerprint", ROOT_ALG, what)
        if root == standby or root in used or standby in used:
            raise Refusal(f"{what} reuses a key: every generation needs a new root and a new standby")
        used |= {root, standby}
        trust.generation = g
        trust.roots[g] = root
    if trust.generation < state["root-generation"]:
        raise Refusal(f"the trust state reaches root generation {trust.generation}, but generation "
                      f"{state['root-generation']} has been seen: a handover was stripped")

    # The Revocation list, by the newest root.
    data = read_small(trust_dir / "revocations.txt", MAX_TEXT, "Revocation list")
    sig = read_small(trust_dir / "revocations.txt.sig", MAX_SIG, "Revocation list signature")
    if not verify_sig(root, data, sig, CTX_REVOCATION):
        raise Refusal(f"the Revocation list is not signed by the generation {trust.generation} root")
    values, revoked = parse_kv(data, REVOCATION_FIELDS, "the Revocation list",
                               "ucslabs-release-revocation-v1", repeated="revoked")
    if int_field(values, "root-generation", "the Revocation list") != trust.generation:
        raise Refusal(f"the Revocation list names root generation {values['root-generation']}, "
                      f"not the newest, {trust.generation}")
    trust.list_version = int_field(values, "version", "the Revocation list")
    # List versions count within one root generation: a new root starts afresh, so a list a leaked
    # old root issued at a huge version cannot block the new root's lists.
    if trust.generation == state["root-generation"] and trust.list_version < state["list-version"]:
        raise Refusal(f"the Revocation list is version {trust.list_version}, older than version "
                      f"{state['list-version']} already seen (rolled back)")
    trust.list_issued = parse_date(values["issued"], "the Revocation list's issued")
    age = (now - trust.list_issued).days
    if age < 0:
        raise Refusal("the Revocation list is issued in the future")
    if age > LIST_MAX_DAYS:
        raise Refusal(f"the Revocation list is {age} days old (more than {LIST_MAX_DAYS}): "
                      "the founders must re-issue it")
    if age > LIST_WARN_DAYS:
        print(f"::warning title=Release manifest::the Revocation list is {age} days old; it is "
              f"refused after {LIST_MAX_DAYS}", file=sys.stderr)
    for line in revoked:
        parts = line.split(" ", 3)
        if (len(parts) != 4 or not INT_RE.match(parts[0]) or not FINGERPRINT_RE.match(parts[1])
                or not DATE_RE.match(parts[2])):
            raise Refusal(f"the Revocation list has a malformed revoked line: {line!r}")
        parse_date(parts[2], "a revoked line's date")
        trust.revoked_serials.add(int(parts[0]))
        trust.revoked_fps.add(parts[1])
        trust.revoked.add(f"{int(parts[0])} {parts[1]}")
    # A revocation is for good: a later list that drops one (a re-issue typed without it) would
    # quietly bring a withdrawn key back. A listed line revokes its serial and its fingerprint,
    # each on its own (check_cert), so each must stay listed: a line whose serial changes would
    # otherwise stop revoking the old serial. A new root's list carries every entry of the old
    # root's forward, so the current list names every key revoked
    # in any generation, and resign reads only it. Checked against the state file, and against
    # each older generation's last list, kept as revocations-<g>.txt, signed by root g and pinned
    # by the SHA-384 in handover g+1, so an older, shorter list
    # of that root cannot stand in for it.
    older = []
    for g in range(1, trust.generation):
        what = f"generation {g}'s last Revocation list (revocations-{g}.txt)"
        data = read_small(trust_dir / f"revocations-{g}.txt", MAX_TEXT, what)
        if not verify_sig(trust.roots[g], data, read_small(trust_dir / f"revocations-{g}.txt.sig", MAX_SIG,
                                                           what + " signature"), CTX_REVOCATION):
            raise Refusal(f"{what} is not signed by the generation {g} root")
        if not hmac.compare_digest("sha384:" + hashlib.sha384(data).hexdigest(), pinned_lists[g]):
            raise Refusal(f"{what} is not the list handover {g + 1} names ({pinned_lists[g]})")
        values, lines = parse_kv(data, REVOCATION_FIELDS, what, "ucslabs-release-revocation-v1", repeated="revoked")
        if int_field(values, "root-generation", what) != g:
            raise Refusal(f"{what} names root generation {values['root-generation']}")
        for line in lines:
            parts = line.split(" ", 3)
            if len(parts) != 4 or not INT_RE.match(parts[0]) or not FINGERPRINT_RE.match(parts[1]):
                raise Refusal(f"{what} has a malformed revoked line: {line!r}")
            older.append(parts[:2])
    seen = [pair.split(" ") for pair in state["revoked"]] + older
    dropped = sorted({f"serial {s}" for s, _ in seen if int(s) not in trust.revoked_serials}
                     | {fp for _, fp in seen if fp not in trust.revoked_fps})
    if dropped:
        raise Refusal(f"the Revocation list version {trust.list_version} drops revoked keys "
                      f"seen before or revoked by an older root ({', '.join(dropped)}): a "
                      "revocation is never withdrawn, and a new root's list carries the old one's forward. "
                      "If the founders mean to withdraw one only the state holds, the only way on "
                      "is to delete this state file, "
                      "which also discards the rollback and handover history it holds "
                      "(README.md)")
    return trust


def check_cert(cert: bytes, cert_sig: bytes, trust: Trust, now: date, what: str,
               previous: bool = False) -> tuple[bytes, int]:
    """The signing key (DER) a certificate vouches for, and its serial. Refuses a bad one. With
    `previous` (a re-sign) the certificate is checked under the root of the generation it names,
    and its dates and the Revocation list are ignored."""
    values, _ = parse_kv(cert, CERT_FIELDS, f"{what} certificate", "ucslabs-release-cert-v1")
    serial = int_field(values, "serial", what)
    generation = int_field(values, "root-generation", what)
    if generation != trust.generation and not (previous and generation in trust.roots):
        raise Refusal(f"{what}: the certificate names root generation {generation}, "
                      f"not the newest, {trust.generation}")
    if not verify_sig(trust.roots[generation], cert, cert_sig, CTX_CERT):
        raise Refusal(f"{what}: the certificate is not signed by the generation {generation} root")
    if values["algorithm"] != SIGNING_ALG:
        raise Refusal(f"{what}: the certificate is for {values['algorithm']}, not {SIGNING_ALG}")
    der = key_from_fields(values, "public-key", "fingerprint", SIGNING_ALG, f"{what} certificate")
    start = parse_date(values["not-before"], f"{what} not-before")
    end = parse_date(values["not-after"], f"{what} not-after")
    if end < start or end > add_months(start, CERT_MAX_MONTHS):
        raise Refusal(f"{what}: the certificate's dates are not 0 to {CERT_MAX_MONTHS} months apart")
    if previous:
        return der, serial
    if not start <= now <= end:
        raise Refusal(f"{what}: today ({now}) is outside the certificate ({start} to {end})")
    if serial in trust.revoked_serials or values["fingerprint"] in trust.revoked_fps:
        raise Refusal(f"{what}: the signing key (serial {serial}) is on the Revocation list")
    return der, serial


def check_provenance(data: bytes, own: str, entries: dict[str, str]) -> list[str]:
    errors: list[str] = []
    try:
        doc = json.loads(data)
    except (ValueError, RecursionError):
        return [f"{own} is not JSON"]
    if not isinstance(doc, dict) or doc.get("_type") != "https://in-toto.io/Statement/v1":
        return [f"{own} is not an in-toto Statement v1"]
    if doc.get("predicateType") != "https://slsa.dev/provenance/v1":
        errors.append(f"{own}: the predicate is not SLSA provenance v1")
    subjects = doc.get("subject")
    if not isinstance(subjects, list) or not subjects:
        return errors + [f"{own} has no subjects"]
    seen: set[str] = set()
    for subject in subjects:
        name = subject.get("name") if isinstance(subject, dict) else None
        digest = subject.get("digest") if isinstance(subject, dict) else None
        sha = digest.get("sha384") if isinstance(digest, dict) else None
        if not isinstance(name, str) or not isinstance(sha, str) or not HEX96_RE.match(sha) or name in seen:
            errors.append(f"{own} has a malformed or duplicate subject")
            continue
        seen.add(name)
        if name not in entries:
            errors.append(f"{own}: subject {name} is not in the manifest")
        elif not hmac.compare_digest(sha, entries[name]):
            errors.append(f"{own}: the digest of {name} differs from the manifest")
    for name in sorted(entries):
        if name != own and name not in seen:
            errors.append(f"{name} is in the manifest but {own} does not cover it")
    return errors


def verify_set(project: str, files: dict[str, Path], trust: Trust, now: date,
               only: set[str] | None, previous: bool = False) -> tuple[dict[str, str], list[str]]:
    """Verify one project's set. Returns its manifest entries and the problems with its files."""
    paths = [files.get(n) for n in set_names(project)]
    for path, name in zip(paths, set_names(project)):
        if path is None:
            raise Refusal(f"{project}: {name} is missing" + (" (unsigned)" if name.endswith("sig") else ""))
    m, m_sig, cert, cert_sig = paths
    signing, serial = check_cert(read_small(cert, MAX_TEXT, "certificate"),
                                 read_small(cert_sig, MAX_SIG, "certificate signature"), trust, now, project,
                                 previous)
    data = read_small(m, MAX_TEXT, "manifest")
    if not verify_sig(signing, data, read_small(m_sig, MAX_SIG, "signature"), CTX_MANIFEST):
        raise Refusal(f"{project}: the manifest signature does not verify with the certified key")
    entries = parse_manifest(data, project)
    errors: list[str] = []
    wanted = sorted(entries) if only is None else sorted(only)
    prov = f"provenance-{project}.intoto.json"
    if only is not None and not packages(project, only):
        errors.append(f"{project}: --only names no package, only the SBOM, the provenance or the list of programs")
    for name in wanted:
        if name not in entries:
            errors.append(f"{project}: {name} is not in the manifest")
        elif name not in files:
            errors.append(f"{project}: {name} is in the manifest but missing")
        elif not hmac.compare_digest(sha384_file(files[name]), entries[name]):
            errors.append(f"{project}: {name} does not match the manifest (modified)")
    if prov in files:  # checked whenever present, --only or not
        if not hmac.compare_digest(sha384_file(files[prov]), entries[prov]):
            if prov in wanted:
                pass  # already reported above
            else:
                errors.append(f"{project}: {prov} does not match the manifest (modified)")
        else:
            errors += [f"{project}: {e}" for e in check_provenance(
                read_small(files[prov], MAX_TEXT, "provenance"), prov, entries)]
    if not errors:
        checked = sorted({*wanted, prov} if prov in files else set(wanted))
        for name in checked:
            print(f"{project}: checked {name}")
        print(f"{project}: {len(checked)} files verified, signing key serial {serial}")
        if only is not None:
            print(f"{project}: {len(set(entries) - set(checked))} listed files not checked")
    return entries, errors


def save_state(path: Path, trust: Trust, state: dict) -> None:
    same_root = trust.generation == state["root-generation"]
    new = {"list-version": max(trust.list_version, state["list-version"]) if same_root else trust.list_version,
           "root-generation": max(trust.generation, state["root-generation"]),
           "handovers": {**state["handovers"], **trust.handover_digests},
           "revoked": sorted(trust.revoked)}
    tmp = None
    try:
        fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=path.parent)
        with os.fdopen(fd, "w") as f:
            f.write(json.dumps(new, indent=1, sort_keys=True) + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException as exc:
        if tmp is not None:
            Path(tmp).unlink(missing_ok=True)
        if isinstance(exc, OSError):  # a state file it cannot write is exit 2
            raise UsageError(f"the state file {path} cannot be written: {exc.strerror}") from exc
        raise


def lock_state(path: Path):
    """An exclusive lock on `<state>.lock`, held from reading the state file to writing it, so two
    runs that share one state file cannot write back each other's older values."""
    try:
        import fcntl  # Unix only: imported here so that a run without --state works on Windows
    except ImportError as exc:
        raise UsageError("--state needs Linux or macOS (its lock uses fcntl)") from exc
    try:
        f = open(path.with_name(path.name + ".lock"), "a")
    except OSError as exc:
        raise UsageError(f"the state file's lock {path}.lock cannot be written: {exc.strerror}") from exc
    try:
        fcntl.flock(f, fcntl.LOCK_EX)
    except OSError as exc:  # such as no locks on a network file system: exit 2, not a verdict
        f.close()
        raise UsageError(f"the state file's lock {path}.lock cannot be locked: {exc.strerror}") from exc
    return f


# --- subcommands ------------------------------------------------------------------------------


def pinned(args: argparse.Namespace) -> None:
    for flag in ("root_fingerprint", "standby_fingerprint"):
        if not FINGERPRINT_RE.match(getattr(args, flag)):
            raise UsageError(f"--{flag.replace('_', '-')} must be sha384:<96 lowercase hex digits>")


def cmd_verify(args: argparse.Namespace) -> int:
    dist = a_dir(args.dist, "the Release")
    trust_dir = a_dir(args.trust_state, "--trust-state")
    pinned(args)
    if args.only and args.all:
        raise UsageError("--only goes with --project, not --all")
    if args.state and args.at_date:
        raise UsageError("--state goes with today's date, not --at-date: an audit run must not "
                         "record what it judged as of another day")
    now = today(args)
    print(f"date used: {now} (UTC)")
    state_path = Path(args.state) if args.state else None
    lock = lock_state(state_path) if state_path is not None else None
    state = load_state(state_path)
    if state_path is None:
        print("::warning title=Release manifest::no --state file: a rolled-back Revocation list or a "
              "stripped handover inside 45 days cannot be seen", file=sys.stderr)
    elif not state_path.exists():
        print(f"::warning title=Release manifest::the state file {state_path} does not exist: this is "
              "taken as a first run, with nothing seen before", file=sys.stderr)
    trust = load_trust(trust_dir, args.root_fingerprint, args.standby_fingerprint, state, now)
    # The trust state verified: record it now, so a handover is remembered even when a Release
    # fails (as every Release does between a handover and its re-sign).
    if state_path is not None:
        save_state(state_path, trust, state)
        lock.close()
    print(f"root generation {trust.generation}; Revocation list version {trust.list_version}, "
          f"issued {trust.list_issued}")

    files, scan_problems = scan(dist)
    if args.all:
        errors = scan_problems
        projects = sorted(n[len(RESERVED_PREFIX):] for n in files
                          if n.startswith(RESERVED_PREFIX) and "." not in n)
        if not projects:
            raise Refusal("the Release holds no SHA384SUMS-<project> manifest")
        owner: dict[str, str] = {}
        for project in projects:  # a name PROJECT_RE refuses has no valid set: it is a stray below
            if not PROJECT_RE.match(project):
                continue
            entries, found = verify_set(project, files, trust, now, None)
            errors += found
            for name in [*entries, *set_names(project)]:
                if name in owner:
                    errors.append(f"{name} belongs to both {owner[name]} and {project}")
                owner[name] = project
        errors += [f"{n} belongs to no project's set: {REMOVE}" for n in sorted(files) if n not in owner]
    else:
        # With --project, a file outside this set is accepted only when another project's set in
        # the directory lists it and that set verifies too; anything else is unapproved. A fake,
        # unsigned SHA384SUMS-<other> therefore cannot excuse a stray file.
        project = project_arg(args.project)
        only = set(args.only) if args.only else None
        entries, errors = verify_set(project, files, trust, now, only)
        covered = {*entries, *set_names(project)}
        strays = [n for n in sorted(files) if n not in covered]
        others = sorted({n[len(RESERVED_PREFIX):] for n in strays if n.startswith(RESERVED_PREFIX) and "." not in n})
        for other in others:
            if not PROJECT_RE.match(other):
                continue
            try:
                other_entries, problems = verify_set(other, files, trust, now, None)
            except Refusal as exc:
                problems = [str(exc)]
            if problems:
                errors += [f"another set in the directory does not verify, so its files are unapproved: {p}"
                           for p in problems]
            else:
                covered |= {*other_entries, *set_names(other)}
        errors += [f"{n} is in no set that verifies (unapproved): {REMOVE}" for n in strays if n not in covered]
        errors += scan_problems

    if errors:
        raise Refusal("\n".join(errors))
    print("verified")
    return 0


def cmd_make(args: argparse.Namespace) -> int:
    dist = a_dir(args.dist, "the Release")
    project = project_arg(args.project)
    files, problems = scan(dist)
    if problems:
        raise Refusal("; ".join(problems))
    names = sorted((n for n in files if not n.startswith(RESERVED_PREFIX)), key=str.encode)
    if not names:
        raise Refusal(f"{dist} has no files to list")
    data = "".join(f"{sha384_file(files[n])}  {n}\n" for n in names).encode()
    parse_manifest(data, project)  # refuses a set without its SBOM, provenance and list of programs
    (dist / set_names(project)[0]).write_bytes(data)
    print(f"wrote {set_names(project)[0]} with {len(names)} entries")
    return 0


def cmd_resign(args: argparse.Namespace) -> int:
    """Check a published set for re-signing and copy what the new set lists into --out."""
    published = a_dir(args.published, "the published set")
    trust_dir = a_dir(args.trust_state, "--trust-state")
    project = project_arg(args.project)
    pinned(args)
    now = today(args)
    print(f"date used: {now} (UTC)")
    # No state file: the sign job starts fresh each time, and verifies the new set afterwards.
    trust = load_trust(trust_dir, args.root_fingerprint, args.standby_fingerprint, load_state(None), now)
    files, errors = scan(published)
    entries, found = verify_set(project, files, trust, now, None, previous=True)
    errors += found + [f"{n} is not in the set of {project} (unapproved)" for n in sorted(files)
                       if n not in entries and n not in set_names(project)]
    if errors:
        raise Refusal("\n".join(["the published set does not verify against its own signature: "
                                 "it is not re-signed", *errors]))
    take = {n: files[n] for n in entries}
    if args.rebuild is None:
        # A revoked key may have signed a swapped file: only a rebuild can vouch for its set.
        cert, _ = parse_kv(read_small(files[set_names(project)[2]], MAX_TEXT, "certificate"), CERT_FIELDS,
                           "the certificate", "ucslabs-release-cert-v1")
        if int(cert["serial"]) in trust.revoked_serials or cert["fingerprint"] in trust.revoked_fps:
            raise Refusal(f"{project}: the set was signed by a revoked key (serial {cert['serial']}): "
                          "re-sign it as after a leak (resign=leak), with a rebuild")
    if args.rebuild is not None:
        def own(n: str) -> bool:  # what records the run, not the build: never compared
            return n == f"provenance-{project}.intoto.json" or (n.startswith(f"sbom-{project}-") and n.endswith(".cdx.json"))
        rebuilt, problems = scan(a_dir(args.rebuild, "--rebuild"))
        old = {n: d for n, d in entries.items() if not own(n)}
        new = {n: sha384_file(p) for n, p in rebuilt.items() if not own(n)}
        problems += [f"{n} differs from the rebuild" if n in old and n in new else
                     f"{n} is not in the rebuild" if n in old else f"{n} is in the rebuild only"
                     for n in sorted(old.keys() | new.keys()) if old.get(n) != new.get(n)]
        if problems:
            raise Refusal("\n".join([f"after a leak, the packages of {project} must be exactly the "
                                     "rebuild's: they are not, so the set is not re-signed. This is a "
                                     "second incident: withdraw the set", *problems]))
        take = {**{n: files[n] for n in old}, **{n: p for n, p in rebuilt.items() if own(n)}}  # not |: Python 3.8
    out = Path(args.out)
    try:
        out.mkdir()
    except FileExistsError as exc:
        raise UsageError(f"--out {args.out} exists: the new set is written to a new folder") from exc
    for name, path in sorted(take.items()):
        shutil.copyfile(path, out / name)
    print(f"{project}: the published set may be re-signed; {len(take)} files copied to {out}")
    return 0


def cmd_sign(args: argparse.Namespace) -> int:
    """Sign a made manifest with the Release signing key, and add its certificate."""
    dist = a_dir(args.dist, "the Release")
    project = project_arg(args.project)
    passin = None
    if args.passin_env is not None:
        if not ENV_NAME_RE.match(args.passin_env) or args.passin_env not in os.environ:
            raise UsageError(f"--passin-env {args.passin_env!r} does not name a set environment variable")
        passin = ["-passin", f"env:{args.passin_env}"]
    m, m_sig, cert_name, cert_sig_name = set_names(project)
    cert = read_small(Path(args.cert), MAX_TEXT, "certificate")
    cert_sig = read_small(Path(args.cert_sig), MAX_SIG, "certificate signature")
    values, _ = parse_kv(cert, CERT_FIELDS, "the certificate", "ucslabs-release-cert-v1")
    cert_key = key_from_fields(values, "public-key", "fingerprint", SIGNING_ALG, "the certificate")
    int_field(values, "serial", "the certificate")
    int_field(values, "root-generation", "the certificate")
    if values["algorithm"] != SIGNING_ALG:
        raise Refusal(f"the certificate is for {values['algorithm']}, not {SIGNING_ALG}")
    if len(cert_sig) != SIG_LEN[ROOT_ALG]:
        raise Refusal(f"the certificate signature is {len(cert_sig)} bytes, not a {ROOT_ALG} "
                      f"signature ({SIG_LEN[ROOT_ALG]}): the wrong file?")
    now = today(args)
    print(f"date used: {now} (UTC)")
    start = parse_date(values["not-before"], "not-before")
    end = parse_date(values["not-after"], "not-after")
    if end < start or end > add_months(start, CERT_MAX_MONTHS):
        raise Refusal(f"the certificate's dates are not 0 to {CERT_MAX_MONTHS} months apart")
    if not start <= now <= end:
        raise Refusal(f"today ({now}) is outside the certificate ({start} to {end})")
    data = read_small(dist / m, MAX_TEXT, "manifest")
    entries = parse_manifest(data, project)
    files, problems = scan(dist)
    problems += [f"{n} is in the manifest but missing" for n in entries if n not in files]
    problems += [f"{n} does not match the manifest" for n in entries
                 if n in files and not hmac.compare_digest(sha384_file(files[n]), entries[n])]
    if problems:
        raise Refusal("; ".join(problems))
    if passin is None:  # asked after the cheap checks, so a typo there does not cost a passphrase
        passin = ask_passin(args.key)
    if not hmac.compare_digest(fingerprint(public_der(args.key, passin)), values["fingerprint"]):
        raise Refusal("the signing key is not the one the certificate names")
    sig, der = sign_bytes(args.key, data, CTX_MANIFEST, SIGNING_ALG, passin)
    if der != cert_key:
        raise Refusal("the signing key is not the one the certificate names")
    (dist / m_sig).write_bytes(sig)
    (dist / cert_name).write_bytes(cert)
    (dist / cert_sig_name).write_bytes(cert_sig)
    print(f"signed {m}; signing key serial {values['serial']}, {values['fingerprint']}")
    return 0


def write_signed(out: str, text: str, key: str, context: str, passin: list[str] | None = None) -> None:
    data = text.encode()
    sig, _ = sign_bytes(key, data, context, ROOT_ALG, passin or ask_passin(key))
    Path(out).write_bytes(data)
    Path(out + ".sig").write_bytes(sig)
    print(f"wrote {out} and {out}.sig")


def public_key(path: str, alg: str) -> tuple[str, str]:
    """(base64 DER, fingerprint) of a key of algorithm `alg`."""
    der = public_der(path)
    try:
        found = classify_spki(der)
    except Refusal as exc:  # a key outside the allow-list is the same argument mistake as a wrong one
        raise UsageError(f"{path} is not a {alg} key: {exc}") from exc
    if found != alg:
        raise UsageError(f"{path} is not a {alg} key")
    return base64.b64encode(der).decode(), fingerprint(der)


def checked_int(value: str, flag: str) -> int:
    if not INT_RE.match(value):
        raise UsageError(f"{flag} must be a positive integer")
    return int(value)


def checked_date(value: str, flag: str) -> date:
    try:
        return parse_date(value, flag)
    except Refusal as exc:
        raise UsageError(str(exc)) from exc


def cmd_cert(args: argparse.Namespace) -> int:
    start, end = checked_date(args.not_before, "--not-before"), checked_date(args.not_after, "--not-after")
    if end < start or end > add_months(start, CERT_MAX_MONTHS):
        raise UsageError(f"--not-after must be 0 to {CERT_MAX_MONTHS} months after --not-before")
    b64, fp = public_key(args.signing_public, SIGNING_ALG)
    text = ("format: ucslabs-release-cert-v1\n"
            f"serial: {checked_int(args.serial, '--serial')}\n"
            f"root-generation: {checked_int(args.generation, '--generation')}\n"
            f"algorithm: {SIGNING_ALG}\nfingerprint: {fp}\npublic-key: {b64}\n"
            f"not-before: {start}\nnot-after: {end}\n")
    write_signed(args.out, text, args.root_key, CTX_CERT)
    return 0


def cmd_revocations(args: argparse.Namespace) -> int:
    generation = checked_int(args.generation, "--generation")
    text = ("format: ucslabs-release-revocation-v1\n"
            f"version: {checked_int(args.version, '--version')}\n"
            f"root-generation: {generation}\n"
            f"issued: {checked_date(args.issued, '--issued')}\n")
    for line in args.revoke or []:
        parts = line.split(" ", 3)
        if (len(parts) != 4 or not INT_RE.match(parts[0]) or not FINGERPRINT_RE.match(parts[1])
                or not DATE_RE.match(parts[2]) or not parts[3] or parts[3] != parts[3].strip()
                or "\n" in line or "\r" in line):
            raise UsageError(f"--revoke {line!r} is not '<serial> sha384:<hex> <date> <reason>'")
        checked_date(parts[2], "--revoke's date")
        text += f"revoked: {line}\n"
    # Carry forward: from generation 2 the list must repeat every
    # serial and fingerprint of the last list before it. Its signature is verify's to check.
    if args.previous is None and generation > 1:
        raise UsageError("--previous (the last Revocation list before this one) is required from generation 2")
    if args.previous is not None:
        try:
            values, lines = parse_kv(Path(args.previous).read_bytes(), REVOCATION_FIELDS, "--previous",
                                     "ucslabs-release-revocation-v1", repeated="revoked")
        except (OSError, Refusal) as exc:
            raise UsageError(f"--previous {args.previous} is not a Revocation list") from exc
        if values["root-generation"] not in (str(generation), str(generation - 1)):
            raise UsageError("--previous must be a list of this generation or the one before")
        new = [line.split(" ", 2) for line in args.revoke or []]
        old = [line.split(" ", 2) + ["", ""] for line in lines]
        dropped = sorted({f"serial {o[0]}" for o in old if o[0] not in {n[0] for n in new}}
                         | {o[1] or repr(o[0]) for o in old if o[1] not in {n[1] for n in new}})
        if dropped:
            raise UsageError(f"the list drops what --previous revokes ({', '.join(dropped)}): "
                             "carry every revoked line forward")
    write_signed(args.out, text, args.root_key, CTX_REVOCATION)
    return 0


def cmd_handover(args: argparse.Namespace) -> int:
    generation = checked_int(args.generation, "--generation")
    if generation < 2:
        raise UsageError("--generation must be 2 or more (generation 1 is anchors.txt)")
    root_b64, root_fp = public_key(args.root_public, ROOT_ALG)
    sb_b64, sb_fp = public_key(args.standby_public, ROOT_ALG)
    if root_fp == sb_fp:
        raise UsageError("--root-public and --standby-public are the same key")
    text = ("format: ucslabs-release-root-handover-v1\n"
            f"generation: {generation}\ndate: {checked_date(args.date, '--date')}\n"
            f"root-public-key: {root_b64}\nroot-fingerprint: {root_fp}\n"
            f"standby-public-key: {sb_b64}\nstandby-fingerprint: {sb_fp}\n")
    # The old generation's last Revocation list, pinned by its SHA-384.
    try:
        data = Path(args.previous_list).read_bytes()
        parse_kv(data, REVOCATION_FIELDS, "--previous-list", "ucslabs-release-revocation-v1", repeated="revoked")
    except (OSError, Refusal) as exc:
        raise UsageError(f"--previous-list {args.previous_list} is not a Revocation list") from exc
    text += f"previous-list: sha384:{hashlib.sha384(data).hexdigest()}\n"
    # Asked after the cheap checks, so a typo there does not cost a passphrase.
    passin = ask_passin(args.standby_key)
    if fingerprint(public_der(args.standby_key, passin)) in (root_fp, sb_fp):  # verify refuses a reused key
        raise UsageError("--standby-key is spent by this handover: it cannot be the new root or standby")
    write_signed(args.out, text, args.standby_key, CTX_HANDOVER, passin)
    return 0


def cmd_anchors(args: argparse.Namespace) -> int:
    root_b64, root_fp = public_key(args.root_public, ROOT_ALG)
    sb_b64, sb_fp = public_key(args.standby_public, ROOT_ALG)
    if root_fp == sb_fp:
        raise UsageError("--root-public and --standby-public are the same key")
    # Bytes, not text: write_text would write CRLF on Windows, which verify refuses.
    Path(args.out).write_bytes(("format: ucslabs-release-anchors-v1\n"
                                f"root-public-key: {root_b64}\nroot-fingerprint: {root_fp}\n"
                                f"standby-public-key: {sb_b64}\nstandby-fingerprint: {sb_fp}\n").encode())
    print(f"wrote {args.out}")
    return 0


def cmd_fingerprint(args: argparse.Namespace) -> int:
    der = public_der(args.key)
    print(f"{classify_spki(der)} {fingerprint(der)}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("verify")
    p.add_argument("dist")
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument("--project")
    group.add_argument("--all", action="store_true")
    p.add_argument("--only", nargs="+")
    for flag in ("--trust-state", "--root-fingerprint", "--standby-fingerprint"):
        p.add_argument(flag, required=True)
    p.add_argument("--state")
    p.add_argument("--at-date")
    p = sub.add_parser("make")
    p.add_argument("dist")
    p.add_argument("--project", required=True)
    p = sub.add_parser("resign")
    p.add_argument("published")
    for flag in ("--project", "--trust-state", "--root-fingerprint", "--standby-fingerprint", "--out"):
        p.add_argument(flag, required=True)
    p.add_argument("--rebuild")
    p.add_argument("--at-date")
    p = sub.add_parser("sign")
    p.add_argument("dist")
    for flag in ("--project", "--key", "--cert", "--cert-sig"):
        p.add_argument(flag, required=True)
    p.add_argument("--passin-env")
    p.add_argument("--at-date")
    p = sub.add_parser("cert")
    for flag in ("--root-key", "--signing-public", "--serial", "--generation", "--not-before",
                 "--not-after", "--out"):
        p.add_argument(flag, required=True)
    p = sub.add_parser("revocations")
    for flag in ("--root-key", "--version", "--generation", "--issued", "--out"):
        p.add_argument(flag, required=True)
    p.add_argument("--revoke", action="append")
    p.add_argument("--previous")
    p = sub.add_parser("handover")
    for flag in ("--standby-key", "--generation", "--date", "--root-public", "--standby-public",
                 "--previous-list", "--out"):
        p.add_argument(flag, required=True)
    p = sub.add_parser("anchors")
    for flag in ("--root-public", "--standby-public", "--out"):
        p.add_argument(flag, required=True)
    p = sub.add_parser("fingerprint")
    p.add_argument("key")
    args = parser.parse_args()
    handler = {"verify": cmd_verify, "make": cmd_make, "resign": cmd_resign, "sign": cmd_sign, "cert": cmd_cert,
               "revocations": cmd_revocations, "handover": cmd_handover, "anchors": cmd_anchors,
               "fingerprint": cmd_fingerprint}
    try:
        return handler[args.command](args)
    except Refusal as exc:
        for line in str(exc).split("\n"):
            print(f"::error title=Release manifest::{line}", file=sys.stderr)
        return 1
    except UsageError as exc:
        print(f"::error title=Release manifest::{exc}", file=sys.stderr)
        return 2
    except OSError as exc:  # an unreadable file or folder
        print(f"::error title=Release manifest::{exc.filename or ''}: {exc.strerror or exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # a bug: never reported as a refusal
        traceback.print_exc()
        print(f"::error title=Release manifest::internal error, not a verdict: {exc!r}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
