// MLKEM1024-P384 helpers: hybrid key encapsulation, ML-KEM-1024 with ECDH over P-384.
//
// The construction is MLKEM1024-P384 from draft-irtf-cfrg-concrete-hybrid-kems-04,
// section 4.3: an ML-KEM-1024 (FIPS 203) encapsulation and a P-384 ECDH
// encapsulation run side by side, and both shared secrets, both ciphertexts and
// the P-384 public key go through a SHA3-256 combiner with the label
// "MLKEM1024-P384". Public key 1665 bytes, ciphertext 1665 bytes, secret key a
// 32-byte seed, shared secret 32 bytes. The implementation is `ml_kem1024_p384`
// in @noble/post-quantum, checked against the draft's own test vectors on every
// run of `npm test` (conformance/hybrid/).
//
// Use the shared secret as a KDF input with a context label, exactly as with
// ML-KEM-1024. Unlike ./ml-kem-1024.js, this module never takes randomness from
// the caller: every encapsulation draws its own.
//
// ---------------------------------------------------------------------------
// What the hybrid protects against, and what it does not
//
// An attacker has to recover both the ML-KEM-1024 secret and the P-384 secret
// to learn the shared secret. So the hybrid holds if ML-KEM-1024 falls to a
// classical (non-quantum) attack, or if the ML-KEM implementation has a flaw,
// as long as P-384 stands.
//
// It does not protect against a quantum computer that breaks ML-KEM-1024,
// because the same machine breaks P-384. Against that case the hedge is a
// second post-quantum KEM from another family, which this module is not.
//
// It runs on the JavaScript backend only, on every runtime: OpenSSL has no
// MLKEM1024-P384, so isNative('MLKEM1024-P384') is false and
// requireNativeBackend(['MLKEM1024-P384']) refuses. Supporting it is not a FIPS
// or CNSA 2.0 compliance claim. See CONFORMANCE.md.
//
// Corrupted input does not fail the same way in both halves. A changed byte in
// the ML-KEM half of a ciphertext gives an unrelated shared secret (FIPS 203
// implicit rejection). A changed byte in the P-384 half usually leaves a value
// that is not a point on the curve, and decapsulate throws. Neither outcome
// proves a ciphertext authentic.
// ---------------------------------------------------------------------------

import { ml_kem1024_p384 } from '@noble/post-quantum/hybrid.js'
import { deriveSeed } from './derive.js'

const HAS_BUFFER = typeof Buffer !== 'undefined'

function wrap(bytes) {
  return HAS_BUFFER ? Buffer.from(bytes) : bytes
}

/**
 * Generate an MLKEM1024-P384 keypair from a 32-byte seed.
 *
 * The secret key is the seed itself, as the draft defines it, so storing the
 * seed stores the key. Calling this again on a stored seed returns the same
 * public key, which is how a loader checks a stored key.
 *
 * @param {Buffer|Uint8Array} seed 32 bytes
 * @returns {{ publicKey: Buffer|Uint8Array, secretKey: Buffer|Uint8Array, seed: Buffer|Uint8Array }}
 */
export function keypairFromSeed(seed) {
  const seedU8 = seed instanceof Uint8Array ? Uint8Array.from(seed) : seed
  const k = ml_kem1024_p384.keygen(seedU8)
  return {
    publicKey: wrap(k.publicKey),
    secretKey: wrap(k.secretKey),
    seed:      wrap(seedU8),
  }
}

/**
 * Generate an MLKEM1024-P384 keypair from a master + domain-separation info.
 *
 * The default info differs from the ML-KEM-768 and ML-KEM-1024 defaults, so the
 * same master yields an unrelated key here.
 *
 * @returns {{ publicKey: Buffer|Uint8Array, secretKey: Buffer|Uint8Array, seed: Buffer|Uint8Array }}
 */
export function keypairFromMaster(master, info = 'ml-kem-1024-p384-v1') {
  return keypairFromSeed(deriveSeed(master, info, 32))
}

/**
 * Encapsulate a shared secret to the recipient's MLKEM1024-P384 public key.
 *
 * @param {Buffer|Uint8Array} publicKey 1665 bytes
 * @returns {{ ciphertext: Buffer|Uint8Array, cipherText: Buffer|Uint8Array, sharedSecret: Buffer|Uint8Array }}
 */
export function encapsulate(publicKey) {
  const r = ml_kem1024_p384.encapsulate(publicKey)
  const ct = wrap(r.cipherText)
  return {
    ciphertext:   ct,
    cipherText:   ct,
    sharedSecret: wrap(r.sharedSecret),
  }
}

/**
 * Decapsulate: recover the shared secret from a ciphertext using the secret key.
 *
 * @param {Buffer|Uint8Array} ciphertext 1665 bytes
 * @param {Buffer|Uint8Array} secretKey 32 bytes
 * @returns {Buffer|Uint8Array} shared secret (32 bytes)
 * @throws when the P-384 half of the ciphertext is not a point on the curve
 */
export function decapsulate(ciphertext, secretKey) {
  return wrap(ml_kem1024_p384.decapsulate(ciphertext, secretKey))
}
