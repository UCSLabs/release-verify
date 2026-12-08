#!/usr/bin/env bash
# Install the `openssl` command line in CI's AlmaLinux 10 container, at exactly the version of the
# image's own openssl-libs (OpenSSL 3.5), from the distribution's GPG-checked repositories.
#
# The image is pinned by digest and has openssl-libs but not the command line. The command line at
# the same version is a thin front end: the cryptography stays the libraries the digest pins. A
# different version, or none, stops the job.
set -euo pipefail

die() { echo "::error::$*" >&2; exit 1; }

evr() { rpm -q --queryformat '%{EPOCH}:%{VERSION}-%{RELEASE}\n' "$1" | sed 's/^(none)://'; }
libs=$(evr openssl-libs) || die "openssl-libs is not installed in the image"
[[ $libs =~ ^([0-9]+:)?[0-9][A-Za-z0-9._+~]*-[A-Za-z0-9._+~]+$ ]] || die "cannot read the version of openssl-libs: $libs"

dnf install -y --setopt=gpgcheck=1 --setopt=install_weak_deps=False "openssl-${libs}" \
  || die "could not install openssl-${libs}"

cli=$(evr openssl) || die "openssl is not installed"
[ "$cli" = "$libs" ] || die "openssl is ${cli}, but openssl-libs is ${libs}"
openssl version | grep -Eq '^OpenSSL (3\.([5-9]|[1-9][0-9])|[4-9])\.' || die "OpenSSL 3.5 or later is needed: $(openssl version)"
echo "openssl ${cli}: $(openssl version)"
