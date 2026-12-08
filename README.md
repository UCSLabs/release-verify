# release-verify

Verifies UCS Labs Releases: each project's `SHA384SUMS-<project>` manifest, signed with an
ML-DSA-87 Release signing key that an offline SLH-DSA-SHA2-256s root certifies.

The verifier, its instructions and the trust state arrive in reviewed pull requests. Until the
trust state is published here, nothing can be verified against this repository.

MIT licence.
