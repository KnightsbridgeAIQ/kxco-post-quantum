/// <reference types="node" />

export interface MlKem1024P384Keypair {
  /** 1665-byte public key: the ML-KEM-1024 key followed by the P-384 point */
  publicKey: Buffer
  /** 32-byte secret key. It is the seed: storing it stores the key. */
  secretKey: Buffer
  /** The 32-byte seed, equal to `secretKey` */
  seed: Buffer
}

export interface MlKem1024P384Encapsulation {
  /** 1665-byte ciphertext to transmit to the recipient */
  ciphertext: Buffer
  /** Alias for `ciphertext` (mirrors @noble/post-quantum's camelCase) */
  cipherText: Buffer
  /** 32-byte shared secret; run it through a KDF before use as a key */
  sharedSecret: Buffer
}

/**
 * Generate an MLKEM1024-P384 keypair from a 32-byte seed
 * (draft-irtf-cfrg-concrete-hybrid-kems-04, section 4.3).
 *
 * Holds if either ML-KEM-1024 or P-384 holds. It does not protect against a
 * quantum computer that breaks ML-KEM-1024, because that machine also breaks
 * P-384. JavaScript backend only; not a FIPS or CNSA 2.0 compliance claim.
 */
export function keypairFromSeed(seed: Buffer | Uint8Array): MlKem1024P384Keypair

/**
 * Generate an MLKEM1024-P384 keypair from a master + domain-separation info
 * string. The default `info` differs from the ML-KEM modules' defaults.
 */
export function keypairFromMaster(
  master: Buffer | Uint8Array,
  info?:  string,
): MlKem1024P384Keypair

/**
 * Encapsulate a shared secret to the recipient's MLKEM1024-P384 public key.
 * Draws its own randomness; there is no parameter for it.
 */
export function encapsulate(publicKey: Buffer | Uint8Array): MlKem1024P384Encapsulation

/**
 * Decapsulate: recover the shared secret from a ciphertext.
 *
 * A changed byte in the ML-KEM half returns an unrelated secret (FIPS 203
 * implicit rejection). A P-384 half that is not a point on the curve throws.
 * Neither outcome proves a ciphertext authentic.
 */
export function decapsulate(
  ciphertext: Buffer | Uint8Array,
  secretKey:  Buffer | Uint8Array,
): Buffer
