// The CBOM's detached signature, end to end with a throwaway key.
//
// Each release signs cbom.cyclonedx.json with the ML-DSA-87 release key and
// publishes cbom.cyclonedx.json.sig beside it. This file runs the same signing
// function on the CBOM the build produces, using a key generated for the test,
// and verifies the result the way a buyer would. The release key is never used.
//
// Every check that should pass has a control that should fail: a changed CBOM,
// a different public key, and a seed that does not derive the expected key.

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { mlDsa87 } from '../src/index.js'
import { buildCbom } from '../scripts/build-cbom.mjs'
import { releaseKeypair, signFiles } from '../scripts/sign-release-lib.mjs'

const hex = (bytes) => Buffer.from(bytes).toString('hex')

const seedHex = randomBytes(32).toString('hex')
const { publicKey } = releaseKeypair(seedHex)
const otherSeedHex = randomBytes(32).toString('hex')
const other = releaseKeypair(otherSeedHex)

function withCbom(fn) {
  const dir = mkdtempSync(join(tmpdir(), 'kxco-cbom-sig-'))
  try {
    const file = join(dir, 'cbom.cyclonedx.json')
    writeFileSync(file, JSON.stringify(buildCbom(), null, 2) + '\n')
    return fn(file)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

const readSig = (file) => readFileSync(`${file}.sig`, 'utf8').trim()

test('signs the CBOM and the detached signature verifies', () => {
  withCbom((file) => {
    const written = signFiles({ seedHex, expectedPublicKeyHex: hex(publicKey), files: [file] })
    assert.equal(written.length, 1)
    assert.equal(written[0].file, `${file}.sig`)
    const sig = readSig(file)
    assert.equal(sig.length / 2, 4627, 'an ML-DSA-87 signature is 4627 bytes')
    assert.equal(written[0].bytes, 4627)
    assert.equal(mlDsa87.verify(publicKey, readFileSync(file), sig), true)
  })
})

test('control: a changed CBOM does not verify against its signature', () => {
  withCbom((file) => {
    signFiles({ seedHex, expectedPublicKeyHex: hex(publicKey), files: [file] })
    const sig = readSig(file)
    const bytes = readFileSync(file)
    bytes[bytes.length - 2] ^= 0x01
    assert.equal(mlDsa87.verify(publicKey, bytes, sig), false)
  })
})

test('control: the signature does not verify under a different public key', () => {
  withCbom((file) => {
    signFiles({ seedHex, expectedPublicKeyHex: hex(publicKey), files: [file] })
    assert.equal(mlDsa87.verify(other.publicKey, readFileSync(file), readSig(file)), false)
  })
})

test('control: refuses to sign when the seed does not derive the expected key', () => {
  withCbom((file) => {
    assert.throws(
      () => signFiles({ seedHex, expectedPublicKeyHex: hex(other.publicKey), files: [file] }),
      /refusing to sign/,
    )
    assert.equal(existsSync(`${file}.sig`), false, 'no signature may be written')
  })
})

test('control: refuses a seed that is not 32 bytes of hex', () => {
  assert.throws(() => releaseKeypair('00'), /64 hex characters/)
})

test('the committed release key is an ML-DSA-87 public key', () => {
  const committed = readFileSync(new URL('../release-signing-key-87.pub.hex', import.meta.url), 'utf8').trim()
  assert.match(committed, /^[0-9a-f]+$/)
  assert.equal(committed.length / 2, 2592, 'an ML-DSA-87 public key is 2592 bytes')
})
