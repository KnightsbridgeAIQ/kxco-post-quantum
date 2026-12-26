// Hybrid HMAC + ML-DSA-87 or ML-DSA-65 webhook signing, the production pattern used by
// KXCO Bank, KnightsVault, and every product on the KXCO platform.
//
// Why hybrid?
//   - HMAC-SHA-256 is symmetric and post-quantum secure as a MAC. Receivers
//     who share the secret can verify offline with no library dependencies.
//   - ML-DSA-87 or ML-DSA-65 adds NON-REPUDIATION: a receiver who only verifies the PQ
//     signature can prove the message came from the holder of the platform
//     private key — even if the HMAC secret has been leaked to a third party.
//
// Both signatures cover EXACTLY the same envelope: `${timestamp}.${rawBody}`.
//
// Isomorphic: HMAC and SHA-256 come from @noble/hashes, constant-time
// compare is a portable byte loop. No node:crypto dependency. Runs in Node
// and modern browsers.

import { hmac } from '@noble/hashes/hmac.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { sign as mlDsaSign, verify as mlDsaVerify, ml_dsa65 } from './ml-dsa.js'
import { sign as mlDsa87Sign, verify as mlDsa87Verify, ml_dsa87 } from './ml-dsa-87.js'
import { fingerprint } from './kid.js'

// The PQ signature header names its parameter set: `ml-dsa-65=<hex>`, or
// `ml-dsa-87=<hex>` for an ML-DSA-87 key. The key decides which: an ML-DSA-87
// key (4896-byte secret, 2592-byte public) signs and verifies the -87 form,
// and every other key the -65 form, exactly as before -87 existed. A header
// whose prefix names the other set fails, so a key is never checked as the
// set it is not.
const ML_DSA_65 = { prefix: 'ml-dsa-65=', sign: mlDsaSign, verify: mlDsaVerify }
const ML_DSA_87 = { prefix: 'ml-dsa-87=', sign: mlDsa87Sign, verify: mlDsa87Verify }
const ML_DSA_87_SECRET_KEY_BYTES = 4896
const ML_DSA_87_PUBLIC_KEY_BYTES = 2592
const ML_DSA_65_PUBLIC_KEY_BYTES = 1952

const HAS_BUFFER = typeof Buffer !== 'undefined'
const enc = new TextEncoder()

function toBytes(input) {
  if (input instanceof Uint8Array) return input
  if (typeof input === 'string') return enc.encode(input)
  throw new Error('expected Uint8Array or string')
}
function bytesToHex(bytes) {
  let s = ''
  for (let i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, '0')
  return s
}
function wrap(bytes) {
  return HAS_BUFFER ? Buffer.from(bytes) : bytes
}
// Portable constant-time string compare (Node + browser).
function constTimeEqualStrings(a, b) {
  if (a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i)
  return diff === 0
}
// An empty secret counts as no secret: anyone can compute an HMAC under it, and
// an unset environment variable read into a Buffer is exactly that.
function hasSecret(secret) {
  return Boolean(secret) && toBytes(secret).length > 0
}
function headerString(value) {
  return typeof value === 'string' ? value : undefined
}

// ── Envelope v2 ──────────────────────────────────────────────────────────────
//
// v1 above signs `${timestamp}.${rawBody}`. X-KXCO-Event and X-KXCO-Delivery
// travel beside it unsigned, and a signed webhook and a signed API response
// cover the same bytes.
//
// v2 signs, as UTF-8 bytes joined by "\n" (0x0A):
//
//   "kxco-v2" \n context \n timestamp \n event \n deliveryId \n rawBody
//
// `context` is "webhook" or "response". `event` and `deliveryId` are the
// header values, or "" when absent, and must be printable ASCII (0x20 to
// 0x7E), so neither can contain the separator. A v2 message carries
// `X-KXCO-Envelope: v2`; a message without that header is v1. Each envelope
// verifies only as itself. The same format is implemented by
// kxco-post-quantum-webhook and by the Go, Python and Rust verifiers in
// kxco-pq-verifiers, which share test vectors for it.

const V2_TAG = 'kxco-v2'
const V2_CONTEXTS = ['webhook', 'response']
const V2_FIELD_RE = /^[\x20-\x7e]*$/

function checkV2Field(name, value) {
  if (typeof value !== 'string' || !V2_FIELD_RE.test(value)) {
    throw new Error(`${name} must be a string of printable ASCII characters (0x20 to 0x7E)`)
  }
}

/**
 * Build the v2 signed envelope. Throws on a context other than "webhook" or
 * "response", a timestamp that is not a string of decimal digits, or an event
 * or delivery id that is not printable ASCII.
 */
export function envelopeV2(context, timestamp, event, deliveryId, rawBody) {
  if (!V2_CONTEXTS.includes(context)) throw new Error('context must be "webhook" or "response"')
  if (typeof timestamp !== 'string' || !/^[0-9]+$/.test(timestamp)) throw new Error('timestamp must be a string of decimal digits')
  checkV2Field('event', event)
  checkV2Field('deliveryId', deliveryId)
  const head = enc.encode(`${V2_TAG}\n${context}\n${timestamp}\n${event}\n${deliveryId}\n`)
  // toBytes returns a Uint8Array or throws, so byteLength is the body size.
  const body = toBytes(rawBody)
  const out = new Uint8Array(head.byteLength + body.byteLength)
  out.set(head, 0)
  out.set(body, head.byteLength)
  return wrap(out)
}

function setForSecretKey(secretKey) {
  return secretKey?.length === ML_DSA_87_SECRET_KEY_BYTES ? ML_DSA_87 : ML_DSA_65
}

function setForPublicKey(publicKey) {
  if (publicKey?.length === ML_DSA_87_PUBLIC_KEY_BYTES) return ML_DSA_87
  if (publicKey?.length === ML_DSA_65_PUBLIC_KEY_BYTES) return ML_DSA_65
  return null
}

function asBytes(env) {
  return env instanceof Uint8Array ? env : new Uint8Array(env)
}

// signDelivery sends pqKid in X-KXCO-PQ-Kid, so it must name the key that
// signed. The public key is recomputed from the secret key (FIPS 204) and its
// fingerprint compared with pqKid. Recomputing costs about as much as a
// signature, so the fingerprint is cached by the SHA-256 of the secret key: a
// sender that reuses its key pays once, and a changed key is checked afresh.
const KID_CACHE = new Map()
const KID_CACHE_MAX = 64

function secretKeyFingerprint(secretKey) {
  const sk = toBytes(secretKey)
  const id = bytesToHex(sha256(sk))
  let fp = KID_CACHE.get(id)
  if (fp === undefined) {
    const scheme = sk.length === ML_DSA_87_SECRET_KEY_BYTES ? ml_dsa87 : ml_dsa65
    let publicKey
    try { publicKey = scheme.getPublicKey(sk) } catch {
      throw new Error('pqSecretKey is not a valid ML-DSA-65 or ML-DSA-87 secret key')
    }
    fp = fingerprint(publicKey)
    if (KID_CACHE.size >= KID_CACHE_MAX) KID_CACHE.delete(KID_CACHE.keys().next().value)
    KID_CACHE.set(id, fp)
  }
  return fp
}

function checkSignerKid(secretKey, kid) {
  const fp = secretKeyFingerprint(secretKey)
  if (kid !== fp) throw new Error(`pqKid ${kid} is not the fingerprint of pqSecretKey's public key (${fp})`)
}

function pinIsKeyFingerprint(pinnedKid, publicKey) {
  try { return fingerprint(publicKey) === pinnedKid } catch { return false }
}

/**
 * Build the canonical signed envelope: timestamp + "." + raw body string.
 */
export function envelope(timestamp, rawBody) {
  const bodyBytes = toBytes(rawBody)
  const prefixBytes = enc.encode(`${timestamp}.`)
  const out = new Uint8Array(prefixBytes.length + bodyBytes.length)
  out.set(prefixBytes, 0)
  out.set(bodyBytes, prefixBytes.length)
  return wrap(out)
}

/**
 * Compute the hex HMAC-SHA-256 of the envelope using a shared secret.
 */
export function hmacHex(secret, timestamp, rawBody) {
  const env = envelope(timestamp, rawBody)
  const envBytes = env instanceof Uint8Array ? env : new Uint8Array(env)
  const key = toBytes(secret)
  return bytesToHex(hmac(sha256, key, envBytes))
}

/**
 * Verify the HMAC signature in constant time. False for an empty secret.
 */
export function verifyHmac(secret, timestamp, rawBody, sigHeader) {
  if (!hasSecret(secret)) return false
  const expected = 'sha256=' + hmacHex(secret, timestamp, rawBody)
  const given = sigHeader.startsWith('sha256=') ? sigHeader : `sha256=${sigHeader}`
  return constTimeEqualStrings(expected, given)
}

/**
 * Produce the X-KXCO-PQ-Signature header value: `ml-dsa-65=<hex>`, or
 * `ml-dsa-87=<hex>` when `secretKey` is an ML-DSA-87 key.
 */
export function pqSign(secretKey, timestamp, rawBody) {
  const set = secretKey?.length === ML_DSA_87_SECRET_KEY_BYTES ? ML_DSA_87 : ML_DSA_65
  const sig = set.sign(secretKey, envelope(timestamp, rawBody))
  return `${set.prefix}${sig}`
}

/**
 * Verify a hex ML-DSA signature header under the set `publicKey` belongs to.
 *
 * An ML-DSA-65 key takes `ml-dsa-65=<hex>` or, as it always has, the bare hex.
 * An ML-DSA-87 key takes only `ml-dsa-87=<hex>`. A prefix naming the other set
 * is false.
 */
export function verifyPq(publicKey, timestamp, rawBody, sigHeader) {
  const is87 = publicKey?.length === ML_DSA_87_PUBLIC_KEY_BYTES
  // A key of neither set's size is refused here, not left to the primitive.
  if (!is87 && publicKey?.length !== ML_DSA_65_PUBLIC_KEY_BYTES) return false
  const set = is87 ? ML_DSA_87 : ML_DSA_65
  // Only the key's own prefix is stripped. A header naming the other set is
  // then neither that prefix nor bare hex, and fails.
  if (sigHeader.startsWith(set.prefix)) {
    return set.verify(publicKey, envelope(timestamp, rawBody), sigHeader.slice(set.prefix.length))
  }
  if (is87) return false
  return set.verify(publicKey, envelope(timestamp, rawBody), sigHeader)
}

/**
 * Sign a webhook delivery. Returns the full set of headers a sender should
 * attach to the HTTP request.
 *
 * `envelope: 'v2'` signs the v2 envelope, which also covers the event, the
 * delivery id and `context` ("webhook" by default, "response" for a signed
 * API response), and adds `X-KXCO-Envelope: v2`. The default is v1, which
 * every existing receiver verifies.
 *
 * Throws if `pqKid` is not the fingerprint of `pqSecretKey`'s public key.
 */
export function signDelivery({ rawBody, hmacSecret, pqSecretKey, pqKid, event, deliveryId, envelope: version = 'v1', context = 'webhook' }) {
  if (version !== 'v1' && version !== 'v2') throw new Error('envelope must be "v1" or "v2"')
  // pqKid must be the fingerprint of pqSecretKey's public key, the rule
  // verifyDelivery applies to a pinned kid; anything else is refused.
  checkSignerKid(pqSecretKey, pqKid)
  if (!hasSecret(hmacSecret)) throw new Error('hmacSecret must not be empty')
  const ts = Math.floor(Date.now() / 1000).toString()
  let headers
  if (version === 'v2') {
    const env = asBytes(envelopeV2(context, ts, event || '', deliveryId || '', rawBody))
    const set = setForSecretKey(pqSecretKey)
    headers = {
      'Content-Type':        'application/json',
      'X-KXCO-Timestamp':    ts,
      'X-KXCO-Envelope':     'v2',
      'X-KXCO-Signature':    'sha256=' + bytesToHex(hmac(sha256, toBytes(hmacSecret), env)),
      'X-KXCO-PQ-Signature': `${set.prefix}${set.sign(pqSecretKey, env)}`,
      'X-KXCO-PQ-Kid':       pqKid,
    }
  } else {
    headers = {
      'Content-Type':        'application/json',
      'X-KXCO-Timestamp':    ts,
      'X-KXCO-Signature':    'sha256=' + hmacHex(hmacSecret, ts, rawBody),
      'X-KXCO-PQ-Signature': pqSign(pqSecretKey, ts, rawBody),
      'X-KXCO-PQ-Kid':       pqKid,
    }
  }
  if (event)      headers['X-KXCO-Event']    = event
  if (deliveryId) headers['X-KXCO-Delivery'] = deliveryId
  return headers
}

/**
 * Verify a webhook delivery on the receiving side.
 *
 * The envelope is read from `X-KXCO-Envelope`: absent is v1, "v2" is v2, and
 * any other value fails every check. `envelope: 'v2'` refuses v1 deliveries.
 * `context` ("webhook" by default) is the context a v2 message must have been
 * signed under. When a v2 message is checked, or an envelope is refused, the
 * result also carries `envelope`; a v1 result has the same four fields as
 * before.
 *
 * `kidOk` requires the X-KXCO-PQ-Kid header to equal `pinnedKid` and, when
 * `pqPublicKey` is given, `pinnedKid` to be that key's fingerprint, so a pin
 * cannot vouch for a key that is not its own.
 */
export function verifyDelivery({ headers, rawBody, hmacSecret, pqPublicKey, pinnedKid, windowSeconds = 300, envelope: policy = 'any', context = 'webhook' }) {
  // Each header is read only as a string. Some frameworks hand a repeated
  // header over as an array; that counts as missing rather than being coerced,
  // so a header of any other type fails its check instead of throwing.
  const ts      = headerString(headers['x-kxco-timestamp'])
  const sigHmac = headerString(headers['x-kxco-signature'])
  const sigPq   = headerString(headers['x-kxco-pq-signature'])
  const kid     = headerString(headers['x-kxco-pq-kid'])
  const envHdr  = headers['x-kxco-envelope']

  const isV2 = envHdr === 'v2'
  if ((envHdr !== undefined && !isV2) || (!isV2 && policy === 'v2') || !V2_CONTEXTS.includes(context)) {
    return { hmacOk: false, pqOk: false, timestampOk: false, kidOk: false, envelope: envHdr === undefined ? 'v1' : 'unsupported' }
  }

  // Both signatures cover the header exactly as it arrives, so it is read
  // only as the decimal digits it is specified to be. parseInt alone would
  // take the leading digits of `1700000000.{"a":1` and leave the rest of the
  // header to be signed, which lets the start of a body move into it.
  const tsNum = /^[0-9]+$/.test(ts) ? parseInt(ts, 10) : NaN
  const timestampOk = Number.isFinite(tsNum) &&
    Math.abs(Date.now() / 1000 - tsNum) <= windowSeconds

  const kidOk = pinnedKid
    ? kid === pinnedKid && (!pqPublicKey || pinIsKeyFingerprint(pinnedKid, pqPublicKey))
    : true

  if (isV2) {
    const event = headers['x-kxco-event'] === undefined ? '' : headerString(headers['x-kxco-event'])
    const dlv   = headers['x-kxco-delivery'] === undefined ? '' : headerString(headers['x-kxco-delivery'])
    let env = null
    if (timestampOk && typeof event === 'string' && typeof dlv === 'string' &&
        V2_FIELD_RE.test(event) && V2_FIELD_RE.test(dlv)) {
      env = asBytes(envelopeV2(context, ts, event, dlv, rawBody))
    }
    const hmacOk = Boolean(env && hasSecret(hmacSecret) && sigHmac) &&
      constTimeEqualStrings('sha256=' + bytesToHex(hmac(sha256, toBytes(hmacSecret), env)), sigHmac)
    const set = setForPublicKey(pqPublicKey)
    const pqOk = Boolean(env && set && sigPq && kidOk && sigPq.startsWith(set.prefix)) &&
      set.verify(pqPublicKey, env, sigPq.slice(set.prefix.length))
    return { hmacOk, pqOk, timestampOk, kidOk, envelope: 'v2' }
  }

  const hmacOk = (hasSecret(hmacSecret) && sigHmac && timestampOk)
    ? verifyHmac(hmacSecret, ts, rawBody, sigHmac)
    : false

  const pqOk = (pqPublicKey && sigPq && timestampOk && kidOk)
    ? verifyPq(pqPublicKey, ts, rawBody, sigPq)
    : false

  return { hmacOk, pqOk, timestampOk, kidOk }
}
