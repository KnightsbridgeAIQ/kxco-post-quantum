// Envelope v2 and the kid pin, in the low-level webhook helpers.
//
// v2 binds the event, the delivery id and a context ("webhook" or "response")
// into the bytes both signatures cover, behind X-KXCO-Envelope: v2. v1 is
// unchanged and remains the default. verifyDelivery's kidOk now also requires
// the pinned kid to be the fingerprint of the pinned key.

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mlDsa, mlDsa87, webhook, fingerprint } from '../src/index.js'

const k65 = mlDsa.keypairFromMaster(new Uint8Array(32).fill(3), 'webhook-v2-test')
const k87 = mlDsa87.keypairFromMaster(new Uint8Array(32).fill(3), 'webhook-v2-test')
const other = mlDsa87.keypairFromMaster(new Uint8Array(32).fill(4), 'webhook-v2-test')
const body = '{"amount":100}'
const lower = (h) => Object.fromEntries(Object.entries(h).map(([k, v]) => [k.toLowerCase(), v]))

test('envelopeV2 is the documented byte layout', () => {
  const env = webhook.envelopeV2('webhook', '1700000000', 'invoice.paid', 'dlv_1', body)
  assert.equal(Buffer.from(env).toString('utf8'), `kxco-v2\nwebhook\n1700000000\ninvoice.paid\ndlv_1\n${body}`)
  assert.throws(() => webhook.envelopeV2('other', '1', '', '', body), /context/)
  assert.throws(() => webhook.envelopeV2('webhook', '1', 'a\nb', '', body), /event/)
  assert.throws(() => webhook.envelopeV2('webhook', 1700000000, '', '', body), /timestamp/)
  assert.throws(() => webhook.envelopeV2('webhook', ['1700000000'], '', '', body), /timestamp/)
  assert.throws(() => webhook.envelopeV2('webhook', '17e8', '', '', body), /timestamp/)
  assert.throws(() => webhook.envelopeV2('webhook', '1', '', 'é', body), /deliveryId/)
})

for (const [name, kp] of [['ML-DSA-65', k65], ['ML-DSA-87', k87]]) {
  test(`v2 (${name}): event and delivery id are signed; v1 relabelling and header removal fail`, () => {
    const kid = fingerprint(kp.publicKey)
    const h = lower(webhook.signDelivery({ rawBody: body, hmacSecret: 's', pqSecretKey: kp.secretKey, pqKid: kid, event: 'invoice.paid', deliveryId: 'dlv_1', envelope: 'v2' }))
    assert.equal(h['x-kxco-envelope'], 'v2')
    const args = { rawBody: body, hmacSecret: 's', pqPublicKey: kp.publicKey, pinnedKid: kid }
    assert.deepEqual(webhook.verifyDelivery({ headers: h, ...args }), { hmacOk: true, pqOk: true, timestampOk: true, kidOk: true, envelope: 'v2' })
    for (const t of [{ 'x-kxco-event': 'invoice.refunded' }, { 'x-kxco-delivery': 'dlv_9' }, { 'x-kxco-envelope': undefined }]) {
      const hh = { ...h, ...t }
      for (const k of Object.keys(hh)) if (hh[k] === undefined) delete hh[k]
      const r = webhook.verifyDelivery({ headers: hh, ...args })
      assert.equal(r.hmacOk || r.pqOk, false, JSON.stringify(t))
    }
    const asResponse = webhook.verifyDelivery({ headers: h, ...args, context: 'response' })
    assert.equal(asResponse.hmacOk || asResponse.pqOk, false)
  })
}

test('v1 stays the default and verifies as before; envelope "v2" refuses it; unknown envelopes fail', () => {
  const kid = fingerprint(k87.publicKey)
  const h = lower(webhook.signDelivery({ rawBody: body, hmacSecret: 's', pqSecretKey: k87.secretKey, pqKid: kid }))
  assert.equal(h['x-kxco-envelope'], undefined)
  const args = { rawBody: body, hmacSecret: 's', pqPublicKey: k87.publicKey, pinnedKid: kid }
  assert.deepEqual(webhook.verifyDelivery({ headers: h, ...args }), { hmacOk: true, pqOk: true, timestampOk: true, kidOk: true })
  assert.deepEqual(webhook.verifyDelivery({ headers: h, ...args, envelope: 'v2' }), { hmacOk: false, pqOk: false, timestampOk: false, kidOk: false, envelope: 'v1' })
  const r = webhook.verifyDelivery({ headers: { ...h, 'x-kxco-envelope': 'v3' }, ...args })
  assert.equal(r.envelope, 'unsupported')
  assert.equal(r.hmacOk || r.pqOk, false)
  assert.equal(webhook.verifyDelivery({ headers: { ...h, 'x-kxco-envelope': 'v2' }, ...args }).pqOk, false)
})

test('kidOk is false when the pinned kid is not the fingerprint of the pinned key', () => {
  const victimKid = fingerprint(k87.publicKey)
  // A different key signs and claims the victim's kid; the receiver has been
  // given that key under the victim's pin. signDelivery refuses a kid that is
  // not its key's, so the header is changed after signing.
  const h = lower({ ...webhook.signDelivery({ rawBody: body, hmacSecret: 's', pqSecretKey: other.secretKey, pqKid: fingerprint(other.publicKey) }), 'X-KXCO-PQ-Kid': victimKid })
  const r = webhook.verifyDelivery({ headers: h, rawBody: body, pqPublicKey: other.publicKey, pinnedKid: victimKid })
  assert.equal(r.kidOk, false)
  assert.equal(r.pqOk, false)
})

// Reported in the re-test of KXCO-SEC-2026-001: signDelivery sent any pqKid
// in X-KXCO-PQ-Kid. It now refuses one that is not its key's fingerprint.
test('signDelivery refuses a pqKid that is not the fingerprint of pqSecretKey', () => {
  for (const kp of [k65, k87]) {
    const kid = fingerprint(kp.publicKey)
    for (const envelope of ['v1', 'v2']) {
      const h = webhook.signDelivery({ rawBody: body, hmacSecret: 's', pqSecretKey: kp.secretKey, pqKid: kid, envelope })
      assert.equal(h['X-KXCO-PQ-Kid'], kid)
      assert.throws(() => webhook.signDelivery({ rawBody: body, hmacSecret: 's', pqSecretKey: kp.secretKey, pqKid: fingerprint(other.publicKey), envelope }), /is not the fingerprint/)
      assert.throws(() => webhook.signDelivery({ rawBody: body, hmacSecret: 's', pqSecretKey: kp.secretKey, pqKid: 'ffffffffffffffff', envelope }), /is not the fingerprint/)
      assert.throws(() => webhook.signDelivery({ rawBody: body, hmacSecret: 's', pqSecretKey: kp.secretKey, envelope }), /is not the fingerprint/)
    }
  }
  // The check is cached per key, so a second key after the first is still checked.
  assert.throws(() => webhook.signDelivery({ rawBody: body, hmacSecret: 's', pqSecretKey: other.secretKey, pqKid: fingerprint(k87.publicKey) }), /is not the fingerprint/)
  // A mutated key is a different key and is checked afresh.
  const sk = Uint8Array.from(k87.secretKey)
  webhook.signDelivery({ rawBody: body, hmacSecret: 's', pqSecretKey: sk, pqKid: fingerprint(k87.publicKey) })
  sk.set(other.secretKey)
  assert.throws(() => webhook.signDelivery({ rawBody: body, hmacSecret: 's', pqSecretKey: sk, pqKid: fingerprint(k87.publicKey) }), /is not the fingerprint/)
})

// The same vectors are in kxco-post-quantum-webhook and kxco-pq-verifiers
// (vectors/vectors.json, section webhook_envelope_v2), so every KXCO verifier
// is held to the same bytes.
test('envelope v2 vectors: every case gives the pinned result', async () => {
  const { readFileSync } = await import('node:fs')
  const v = JSON.parse(readFileSync(new URL('./fixtures/envelope-v2-vectors.json', import.meta.url), 'utf8'))
  for (const s of v.signed) {
    assert.equal(Buffer.from(webhook.envelopeV2(s.context, s.timestamp, s.event, s.delivery_id, s.body_utf8)).toString('hex'), s.expect_envelope_hex, s.name)
  }
  for (const c of v.cases) {
    const s = v.signed.find((x) => x.name === c.signed)
    const publicKey = Buffer.from(v.public_keys[s.public_key], 'hex')
    const headers = {
      'x-kxco-envelope': 'v2', 'x-kxco-timestamp': s.timestamp,
      'x-kxco-signature': c.header_from === 'v1' ? s.v1_hmac_header : s.hmac_header,
      'x-kxco-pq-signature': c.header_from === 'v1' ? s.v1_pq_header : s.pq_header,
      'x-kxco-pq-kid': fingerprint(publicKey),
    }
    if (c.event) headers['x-kxco-event'] = c.event
    if (c.delivery_id) headers['x-kxco-delivery'] = c.delivery_id
    const r = webhook.verifyDelivery({
      headers, rawBody: c.body_utf8, hmacSecret: v.hmac_secret_utf8, pqPublicKey: publicKey,
      pinnedKid: fingerprint(publicKey), windowSeconds: Number.MAX_SAFE_INTEGER, context: c.context,
    })
    assert.equal(r.hmacOk, c.expect_hmac_ok, `${c.name} [hmac]`)
    assert.equal(r.pqOk, c.expect_pq_ok, `${c.name} [pq]`)
  }
  for (const k of v.kid_binding) {
    const r = webhook.verifyDelivery({
      headers: { 'x-kxco-timestamp': '1748000000', 'x-kxco-pq-kid': k.header_kid },
      rawBody: '', pqPublicKey: Buffer.from(v.public_keys[k.public_key], 'hex'), pinnedKid: k.pinned_kid,
    })
    assert.equal(r.kidOk, k.expect_kid_ok, k.name)
  }
})
