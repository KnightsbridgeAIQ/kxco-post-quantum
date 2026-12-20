#!/usr/bin/env node
// Sign release assets with ML-DSA-87, using this package's own signing path.
//
// A post-quantum signing library whose own releases carry only a classical
// signature is making an argument it does not act on. These are signed through
// the same `mlDsa87.sign` any caller uses, so the signature is evidence the
// library works as well as evidence the artefact is ours.
//
//   node scripts/sign-release.mjs <file> [<file>...]
//
// Reads the 32-byte master seed as hex from KXCO_RELEASE_SEED_87 and writes
// <file>.sig beside each input: the ML-DSA-87 signature over the file bytes, as
// hex. The key is derived under the label 'kxco-release-signing-87-v1'.
//
// If KXCO_RELEASE_SEED_87 is not set, the script refuses to sign. It never falls
// back to the ML-DSA-65 key that signed releases before 1.9.0. Those releases
// stay verifiable against release-signing-key.pub.hex.
//
// Verify an ML-DSA-87 signature with the public key in release-signing-key-87.pub.hex:
//
//   import { mlDsa87 } from 'kxco-post-quantum'
//   mlDsa87.verify(publicKeyBytes, fileBytes, sigHex)

import { readFileSync } from 'node:fs'
import { signFiles } from './sign-release-lib.mjs'

const files = process.argv.slice(2)
if (files.length === 0) {
  console.error('usage: sign-release.mjs <file> [<file>...]')
  process.exit(2)
}

const hex = (process.env.KXCO_RELEASE_SEED_87 ?? '').trim()
if (hex === '') {
  console.error('KXCO_RELEASE_SEED_87 is not set; refusing to sign')
  process.exit(2)
}
if (!/^[0-9a-f]{64}$/i.test(hex)) {
  console.error('KXCO_RELEASE_SEED_87 must be 64 hex characters (a 32-byte master seed)')
  process.exit(2)
}

// The published public key is committed to the repository. If the seed in CI
// ever stops matching it, every signature would verify against a key nobody
// has, which is worse than not signing. signFiles refuses in that case.
const expected = readFileSync(new URL('../release-signing-key-87.pub.hex', import.meta.url), 'utf8')

let written
try {
  written = signFiles({ seedHex: hex, expectedPublicKeyHex: expected, files })
} catch (err) {
  console.error(err.message)
  process.exit(1)
}
for (const { file, bytes } of written) {
  console.log(`  ${file}  (${bytes} bytes, ML-DSA-87, verified)`)
}
