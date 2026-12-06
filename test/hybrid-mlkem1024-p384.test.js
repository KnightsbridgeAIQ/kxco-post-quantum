// MLKEM1024-P384 against draft-irtf-cfrg-concrete-hybrid-kems-04, Appendix B.3.
//
// The vectors are the draft's own, extracted by conformance/hybrid/extract-b3.mjs
// from a draft text of known SHA-256. Every check that passes on them has a
// control beside it that feeds it something wrong and requires a failure, so a
// comparison that always returned true could not pass this file.

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createECDH } from 'node:crypto'

import { ml_kem1024_p384 } from '@noble/post-quantum/hybrid.js'
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js'

import * as hybrid from '../src/ml-kem-1024-p384.js'
import { mlKem1024P384 } from '../src/index.js'
import { deriveSeed } from '../src/derive.js'
import { isNative, requireNativeBackend } from '../src/backend.js'

const B3 = JSON.parse(readFileSync(new URL('../conformance/hybrid/mlkem1024-p384-b3.json', import.meta.url), 'utf8'))
const hex = (h) => Uint8Array.from(Buffer.from(h, 'hex'))
const toHex = (b) => Buffer.from(b).toString('hex')

// P-384 through Node's own OpenSSL, a second implementation of the curve half.
function p384(scalar) {
  const ecdh = createECDH('secp384r1')
  ecdh.setPrivateKey(scalar)
  return ecdh
}

// One vector, every operation. Returns the names of the checks that failed.
function checkVector(v) {
  const failed = []
  const kp = hybrid.keypairFromSeed(hex(v.seed))
  if (toHex(kp.publicKey) !== v.encapsulation_key) failed.push('encapsulation_key')
  if (toHex(kp.secretKey) !== v.decapsulation_key) failed.push('decapsulation_key')
  // The wrapper takes no randomness, so the derandomised encapsulation is run
  // on the pinned noble object the wrapper calls.
  const enc = ml_kem1024_p384.encapsulate(hex(v.encapsulation_key), hex(v.randomness))
  if (toHex(enc.cipherText) !== v.ciphertext) failed.push('ciphertext')
  if (toHex(enc.sharedSecret) !== v.shared_secret) failed.push('shared_secret')
  let decaps
  try { decaps = toHex(hybrid.decapsulate(hex(v.ciphertext), hex(v.decapsulation_key))) } catch { decaps = null }
  if (decaps !== v.shared_secret) failed.push('decapsulate')
  return failed
}

test('the vectors file is the draft -04 Appendix B.3 set, all 10', () => {
  assert.equal(B3.sourceSha256, 'b47aa429c2db5b53f74a6e68cdaf4f30bb754e84d72b0dca0849e92a0916353c')
  assert.equal(B3.vectors.length, 10)
  const extractor = readFileSync(new URL('../conformance/hybrid/extract-b3.mjs', import.meta.url), 'utf8')
  assert.ok(extractor.includes(B3.sourceSha256), 'the extractor pins a different draft text')
})

test('all 10 vectors pass: key generation, encapsulation and decapsulation', () => {
  for (const [i, v] of B3.vectors.entries()) {
    assert.deepEqual(checkVector(v), [], `vector ${i + 1}`)
  }
})

test('control: a vector with one changed byte fails the same check', () => {
  const v = B3.vectors[0]
  const flip = (h) => (h[0] === '0' ? '1' : '0') + h.slice(1)
  for (const field of ['encapsulation_key', 'decapsulation_key', 'ciphertext', 'shared_secret']) {
    const failed = checkVector({ ...v, [field]: flip(v[field]) })
    assert.ok(failed.length > 0, `a changed ${field} passed`)
  }
  assert.ok(checkVector({ ...v, seed: flip(v.seed) }).includes('encapsulation_key'), 'a changed seed passed')
})

test('the public key is the ML-KEM-1024 key followed by the P-384 point, from the draft\'s component keys', () => {
  for (const [i, v] of B3.vectors.entries()) {
    const ek = hex(v.encapsulation_key)
    assert.equal(toHex(ml_kem1024.keygen(hex(v.decapsulation_key_pq)).publicKey), toHex(ek.subarray(0, 1568)), `vector ${i + 1} ML-KEM half`)
    assert.equal(toHex(p384(hex(v.decapsulation_key_t)).getPublicKey()), toHex(ek.subarray(1568)), `vector ${i + 1} P-384 half`)
  }
})

test('neither component secret alone is the shared secret', () => {
  for (const [i, v] of B3.vectors.entries()) {
    const ct = hex(v.ciphertext)
    const mlKemSecret = ml_kem1024.decapsulate(ct.subarray(0, 1568), ml_kem1024.keygen(hex(v.decapsulation_key_pq)).secretKey)
    const ecdhX = p384(hex(v.decapsulation_key_t)).computeSecret(ct.subarray(1568))
    assert.equal(ecdhX.length, 48)
    assert.notEqual(toHex(mlKemSecret), v.shared_secret, `vector ${i + 1}: ML-KEM secret alone`)
    assert.notEqual(toHex(ecdhX), v.shared_secret, `vector ${i + 1}: P-384 secret alone`)
  }
})

test('a changed byte in the ML-KEM half gives an unrelated secret; in the P-384 half it throws', () => {
  const kp = hybrid.keypairFromSeed(new Uint8Array(32).fill(9))
  const { ciphertext, sharedSecret } = hybrid.encapsulate(kp.publicKey)
  const inMlKem = Uint8Array.from(ciphertext); inMlKem[0] ^= 1
  const recovered = hybrid.decapsulate(inMlKem, kp.secretKey)
  assert.equal(recovered.length, 32)
  assert.notEqual(toHex(recovered), toHex(sharedSecret))
  const inP384 = Uint8Array.from(ciphertext); inP384[1664] ^= 1
  assert.throws(() => hybrid.decapsulate(inP384, kp.secretKey), /not on curve/)
})

test('round trip through the wrapper, with the sizes the draft gives', () => {
  const kp = hybrid.keypairFromSeed(new Uint8Array(32).fill(3))
  assert.ok(Buffer.isBuffer(kp.publicKey))
  assert.equal(kp.publicKey.length, 1665)
  assert.equal(kp.secretKey.length, 32)
  assert.deepEqual(kp.seed, kp.secretKey)
  const e = hybrid.encapsulate(kp.publicKey)
  assert.equal(e.ciphertext.length, 1665)
  assert.equal(e.cipherText, e.ciphertext)
  assert.equal(e.sharedSecret.length, 32)
  assert.deepEqual(hybrid.decapsulate(e.ciphertext, kp.secretKey), e.sharedSecret)
  // A stored seed gives back the same public key, which is how a loader checks it.
  assert.deepEqual(hybrid.keypairFromSeed(kp.seed).publicKey, kp.publicKey)
})

test('encapsulation takes no randomness from the caller', () => {
  const kp = hybrid.keypairFromSeed(new Uint8Array(32).fill(5))
  assert.equal(hybrid.encapsulate.length, 1)
  const fixed = new Uint8Array(80).fill(0x64)
  const a = hybrid.encapsulate(kp.publicKey, fixed)
  const b = hybrid.encapsulate(kp.publicKey, fixed)
  assert.notEqual(toHex(a.ciphertext), toHex(b.ciphertext), 'a second argument made encapsulation repeatable')
})

test('keypairFromMaster derives a 32-byte seed under its own info string', () => {
  const master = new Uint8Array(32).fill(0x2a)
  const kp = hybrid.keypairFromMaster(master)
  assert.deepEqual(kp.seed, deriveSeed(master, 'ml-kem-1024-p384-v1', 32))
  assert.deepEqual(hybrid.keypairFromMaster(master).publicKey, kp.publicKey)
  assert.notDeepEqual(hybrid.keypairFromMaster(master, 'other-v1').publicKey, kp.publicKey)
  assert.notDeepEqual(kp.seed, deriveSeed(master, 'ml-kem-1024-v1', 32))
  assert.throws(() => hybrid.keypairFromMaster(new Uint8Array(15)), /at least 16 bytes/)
})

test('wrong lengths are refused', () => {
  const kp = hybrid.keypairFromSeed(new Uint8Array(32).fill(1))
  const { ciphertext } = hybrid.encapsulate(kp.publicKey)
  assert.throws(() => hybrid.keypairFromSeed(new Uint8Array(31)))
  assert.throws(() => hybrid.keypairFromSeed(new Uint8Array(64)))
  assert.throws(() => hybrid.encapsulate(kp.publicKey.subarray(0, 1664)))
  assert.throws(() => hybrid.decapsulate(ciphertext.subarray(0, 1664), kp.secretKey))
  assert.throws(() => hybrid.decapsulate(ciphertext, kp.secretKey.subarray(0, 31)))
  assert.throws(() => hybrid.keypairFromSeed('a'.repeat(32)))
})

test('it is the JavaScript backend, and an operator who requires native for it is refused', () => {
  assert.equal(isNative('MLKEM1024-P384'), false)
  assert.throws(() => requireNativeBackend(['MLKEM1024-P384']), (e) => e.code === 'ERR_KXCO_PQ_BACKEND')
})

test('the package root exports the same module', () => {
  assert.equal(mlKem1024P384.encapsulate, hybrid.encapsulate)
  assert.equal(mlKem1024P384.keypairFromSeed, hybrid.keypairFromSeed)
})
