// The signing step behind scripts/sign-release.mjs, as functions a test can run
// with a throwaway key.
//
// The command line passes the committed release key as `expectedPublicKeyHex`,
// so in CI nothing changes: a seed that does not derive the published key is
// still refused. A test passes the key its own throwaway seed derives, and the
// release key is never needed to prove that signing and verification work.

import { readFileSync, writeFileSync } from 'node:fs'
import { mlDsa87 } from '../src/index.js'

export const RELEASE_LABEL = 'kxco-release-signing-87-v1'

export function releaseKeypair(seedHex) {
  if (!/^[0-9a-f]{64}$/i.test(seedHex)) {
    throw new Error('the seed must be 64 hex characters (a 32-byte master seed)')
  }
  return mlDsa87.keypairFromMaster(Buffer.from(seedHex, 'hex'), RELEASE_LABEL)
}

// Writes <file>.sig beside each file: the ML-DSA-87 signature over the file
// bytes, as hex. Refuses to sign anything if the seed does not derive the
// expected public key, and refuses to write a signature that does not verify.
export function signFiles({ seedHex, expectedPublicKeyHex, files }) {
  const kp = releaseKeypair(seedHex)
  const actual = Buffer.from(kp.publicKey).toString('hex')
  if (actual !== expectedPublicKeyHex.trim()) {
    throw new Error('the seed does not derive the published ML-DSA-87 release signing key; refusing to sign')
  }
  const written = []
  for (const file of files) {
    const bytes = readFileSync(file)
    const sig = mlDsa87.sign(kp.secretKey, bytes)
    if (mlDsa87.verify(kp.publicKey, bytes, sig) !== true) {
      throw new Error(`${file}: signature did not verify immediately after signing, refusing to publish it`)
    }
    writeFileSync(`${file}.sig`, sig + '\n')
    written.push({ file: `${file}.sig`, bytes: sig.length / 2 })
  }
  return written
}
