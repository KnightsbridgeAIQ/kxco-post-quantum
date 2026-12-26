// Regression tests for the December 2026 source review.

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { mlDsa87, webhook, jws, seed, fingerprint } from '../src/index.js'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const kp = mlDsa87.keypairFromMaster(new Uint8Array(32).fill(5), 'audit-test')
const body = '{"amount":1}'

test('a delivery forged under an empty secret does not verify, v1 or v2', () => {
  const ts = Math.floor(Date.now() / 1000).toString()
  const mac = (env) => 'sha256=' + createHmac('sha256', '').update(env).digest('hex')
  const v1 = { 'x-kxco-timestamp': ts, 'x-kxco-signature': mac(webhook.envelope(ts, body)) }
  const v2 = {
    'x-kxco-timestamp': ts, 'x-kxco-envelope': 'v2',
    'x-kxco-signature': mac(webhook.envelopeV2('webhook', ts, '', '', body)),
  }
  for (const hmacSecret of ['', Buffer.alloc(0), new Uint8Array(0), undefined, null]) {
    for (const headers of [v1, v2]) {
      assert.equal(webhook.verifyDelivery({ headers, rawBody: body, hmacSecret }).hmacOk, false)
    }
    assert.equal(webhook.verifyHmac(hmacSecret, ts, body, v1['x-kxco-signature']), false)
  }
})

test('signDelivery refuses an empty secret', () => {
  for (const hmacSecret of ['', Buffer.alloc(0), undefined]) {
    assert.throws(() => webhook.signDelivery({
      rawBody: body, hmacSecret, pqSecretKey: kp.secretKey, pqKid: fingerprint(kp.publicKey),
    }), /hmacSecret/)
  }
})

const load = (file, env) => {
  try {
    execFileSync(process.execPath, ['--input-type=module', '-e', `await import('./src/${file}')`], {
      cwd: ROOT, env: { ...process.env, ...env }, stdio: 'pipe',
    })
    return 'loaded'
  } catch (err) { return String(err.stderr) }
}

test('KXCO_PQ_REQUIRE_NATIVE holds for every entry point that can use OpenSSL', () => {
  const js = { KXCO_PQ_BACKEND: 'javascript' }
  for (const file of ['index.js', 'backend.js', 'ml-dsa.js', 'ml-dsa-87.js', 'ml-kem.js', 'ml-kem-1024.js',
    'slh-dsa.js', 'webhook.js', 'jws.js', '_native.stub.js']) {
    for (const v of ['1', 'true', 'TRUE', ' 1 ']) {
      assert.match(load(file, { ...js, KXCO_PQ_REQUIRE_NATIVE: v }), /ERR_KXCO_PQ_BACKEND/, `${file} with '${v}'`)
    }
  }
  for (const v of ['', '0', 'false']) assert.equal(load('ml-dsa-87.js', { ...js, KXCO_PQ_REQUIRE_NATIVE: v }), 'loaded')
  assert.match(load('ml-dsa-87.js', { KXCO_PQ_REQUIRE_NATIVE: 'yes' }), /must be 1, true, 0 or false/)
})

test('an empty JWS payload round-trips', () => {
  const r = jws.verifyJws(jws.signJws('', kp.secretKey), kp.publicKey)
  assert.equal(r.valid, true)
  assert.equal(r.payload.length, 0)
})

test('fingerprint refuses a missing or empty key', () => {
  for (const v of [undefined, null, 0, 1952, '', new Uint8Array(0)]) assert.throws(() => fingerprint(v), TypeError)
})

test('seed-form parsers refuse truncated, padded and non-canonical input', () => {
  const der = seed.exportSeedPkcs8('ML-DSA-87', kp.seed)
  assert.deepEqual(Buffer.from(seed.importSeedPkcs8(der).seed), Buffer.from(kp.seed))
  for (let n = 0; n < der.length; n++) assert.throws(() => seed.importSeedPkcs8(der.subarray(0, n)), `cut at ${n}`)
  assert.throws(() => seed.importSeedPkcs8(Buffer.concat([der, Buffer.from([0])])), /length/)

  const jwk = seed.exportJwk('ML-DSA-87', kp)
  assert.equal(seed.importJwk(jwk).alg, 'ML-DSA-87')
  assert.throws(() => seed.importJwk({ ...jwk, pub: `${jwk.pub.slice(0, 9)}!\n${jwk.pub.slice(9)}` }), /base64url/)
  assert.throws(() => seed.importJwk({ ...jwk, priv: `${jwk.priv}=` }), /base64url/)
})

test('a seed in a wider typed array is read as its bytes', () => {
  assert.throws(() => seed.keypairFromSeed('ML-DSA-87', new Uint16Array(32)), /got 64/)
  const bytes = Uint8Array.from(kp.seed)
  const same = seed.keypairFromSeed('ML-DSA-87', new Uint32Array(bytes.buffer))
  assert.deepEqual(Buffer.from(same.publicKey), Buffer.from(kp.publicKey))
})
