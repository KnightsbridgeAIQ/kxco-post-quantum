# Roadmap

This roadmap covers December 2026 to December 2027. It lists what the project
commits to keep doing and what it will not do. It names only practices the
project follows today.

## What the project will keep doing

- **One forward release line.** Releases run v1.x in sequence. Fixes land in
  the next release rather than being backported, and signatures made by earlier
  versions verify under later ones. See [LIFECYCLE.md](LIFECYCLE.md).
- **NIST's standards.** The library implements ML-KEM, ML-DSA and SLH-DSA
  (FIPS 203, 204 and 205). It also offers one hybrid KEM, `mlKem1024P384`,
  which pairs ML-KEM-1024 with P-384 through the MLKEM1024-P384 combiner of
  draft-irtf-cfrg-concrete-hybrid-kems-04. See [AGILITY.md](AGILITY.md).
- **NIST's vectors on every change.** Every pull request to `main` runs a
  subsample of NIST's ACVP vectors and the cross-implementation interop matrix
  against liboqs, Bouncy Castle and the Python reference implementations, and
  the ACVP jobs must pass before a change merges. The full vector set and the
  same interop matrix run weekly. See [CONFORMANCE.md](CONFORMANCE.md).
- **A supply chain that can be checked.** Releases are published through npm
  Trusted Publishing with provenance, and CI rebuilds the latest published
  version from its tag and compares the two.
- **A small dependency tree.** The only runtime dependencies are
  `@noble/post-quantum` and `@noble/hashes`. Every development dependency is
  reviewed in [audit/dependency-review.json](audit/dependency-review.json),
  and CI fails if the tree drifts from that review.
- **Security response.** Vulnerability reports are handled on the timescales in
  [SECURITY.md](SECURITY.md).

## What the project will not do

- Reimplement a NIST primitive. The maths stays in OpenSSL 3.5 and `@noble`.
- Add public-key signature or key-establishment algorithms outside NIST's
  published post-quantum standards. The one exception is `mlKem1024P384`,
  whose post-quantum half is ML-KEM-1024. HMAC-SHA-256 and HKDF stay as the
  symmetric helpers they are today.
- Maintain backport branches.
- Add runtime dependencies beyond `@noble/post-quantum` and `@noble/hashes`.
- Add a licence check or anything that phones home.

## Changing this document

Changes to this roadmap follow the pull request process in
[GOVERNANCE.md](GOVERNANCE.md).
