/// <reference types="node" />

/**
 * Build the canonical signed envelope: `timestamp + "." + raw_body`.
 *
 * Receivers MUST construct the envelope from the timestamp header and the
 * RAW request body bytes as received. Re-serialising a parsed JSON object
 * will not produce the same bytes and signature verification will fail.
 */
export function envelope(
  timestamp: string | number,
  rawBody:   string | Buffer,
): Buffer

/**
 * Compute the hex HMAC-SHA-256 of the envelope using the shared secret.
 * Returns the hex value WITHOUT the `sha256=` prefix.
 */
export function hmacHex(
  secret:    string | Buffer,
  timestamp: string | number,
  rawBody:   string | Buffer,
): string

/**
 * Constant-time verify of the X-KXCO-Signature header.
 * Accepts the header value with or without the `sha256=` prefix.
 */
export function verifyHmac(
  secret:    string | Buffer,
  timestamp: string | number,
  rawBody:   string | Buffer,
  sigHeader: string,
): boolean

/**
 * Produce the X-KXCO-PQ-Signature header value: the hex ML-DSA signature
 * over the envelope, prefixed with its parameter set. The key decides it: an
 * ML-DSA-87 secret key (4896 bytes) gives `ml-dsa-87=<hex>`, and an
 * ML-DSA-65 key gives `ml-dsa-65=<hex>` as it always has.
 */
export function pqSign(
  secretKey: Buffer | Uint8Array,
  timestamp: string | number,
  rawBody:   string | Buffer,
): string

/**
 * Verify a hex ML-DSA signature header under the set `publicKey` belongs to.
 * An ML-DSA-65 key accepts the value with or without the `ml-dsa-65=` prefix.
 * An ML-DSA-87 key (2592 bytes) accepts only `ml-dsa-87=<hex>`. A prefix
 * naming the other set returns false.
 */
export function verifyPq(
  publicKey: Buffer | Uint8Array,
  timestamp: string | number,
  rawBody:   string | Buffer,
  sigHeader: string,
): boolean

/**
 * Build the v2 signed envelope:
 * `"kxco-v2\n" + context + "\n" + timestamp + "\n" + event + "\n" + deliveryId + "\n" + rawBody`.
 * Throws on a context other than "webhook" or "response", a timestamp that is
 * not a string of decimal digits, or an event or delivery id that is not
 * printable ASCII (0x20 to 0x7E).
 */
export function envelopeV2(
  context:    'webhook' | 'response',
  timestamp:  string,
  event:      string,
  deliveryId: string,
  rawBody:    string | Buffer,
): Buffer

export interface SignDeliveryArgs {
  /** The exact body bytes that will be transmitted */
  rawBody:     string | Buffer
  /** Per-endpoint shared secret for HMAC */
  hmacSecret:  string | Buffer
  /** Raw ML-DSA-65 or ML-DSA-87 secret key. The key decides the header form. */
  pqSecretKey: Buffer | Uint8Array
  /** 16-hex kid fingerprint of the matching public key. signDelivery throws if it is not that fingerprint. */
  pqKid:       string
  /** Optional event name (eg. "payment.settled") */
  event?:      string
  /** Optional delivery / idempotency identifier */
  deliveryId?: string
  /** Signed envelope. "v1" (default) signs timestamp.body; "v2" also signs the event, delivery id and context, and adds X-KXCO-Envelope: v2 */
  envelope?:   'v1' | 'v2'
  /** v2 only: "webhook" (default) or "response" */
  context?:    'webhook' | 'response'
}

export interface SignDeliveryHeaders {
  'Content-Type':         'application/json'
  'X-KXCO-Timestamp':     string
  'X-KXCO-Signature':     string   // sha256=<hex>
  'X-KXCO-PQ-Signature':  string   // ml-dsa-65=<hex>, or ml-dsa-87=<hex> for an ML-DSA-87 key
  'X-KXCO-PQ-Kid':        string
  'X-KXCO-Event'?:        string
  'X-KXCO-Delivery'?:     string
  'X-KXCO-Envelope'?:     'v2'
}

/**
 * Sign a webhook delivery. Returns the full set of headers a sender
 * should attach to the HTTP request.
 *
 * The caller is responsible for sending `rawBody` byte-for-byte
 * unchanged. The receiver verifies against the bytes as transmitted.
 */
export function signDelivery(args: SignDeliveryArgs): SignDeliveryHeaders

export interface VerifyDeliveryArgs {
  /**
   * HTTP headers with LOWERCASE keys. Each KXCO header is read only as a
   * string; a header that arrives as an array counts as missing.
   */
  headers: Record<string, string | string[] | undefined>
  /** The EXACT request body bytes as received */
  rawBody: string | Buffer
  /** Optional: enable HMAC verification by providing the shared secret */
  hmacSecret?: string | Buffer
  /** Optional: enable PQ verification by providing the platform public key */
  pqPublicKey?: Buffer | Uint8Array
  /** Required when `pqPublicKey` is provided */
  pinnedKid?: string
  /** Replay-window in seconds. Default 300 (5 minutes). */
  windowSeconds?: number
  /** "any" (default) takes v1 and v2; "v2" refuses a delivery without X-KXCO-Envelope: v2 */
  envelope?: 'any' | 'v2'
  /** The context a v2 message must have been signed under: "webhook" (default) or "response" */
  context?: 'webhook' | 'response'
}

export interface VerifyDeliveryResult {
  hmacOk:      boolean
  pqOk:        boolean
  timestampOk: boolean
  kidOk:       boolean
  /** Present when a v2 message was checked ("v2") or an envelope was refused ("v1" under envelope: "v2", or "unsupported") */
  envelope?:   'v1' | 'v2' | 'unsupported'
}

/**
 * Verify a webhook delivery on the receiving side.
 *
 * Returns a breakdown of which predicates passed. A delivery is
 * acceptable when `(hmacOk || pqOk) && timestampOk && kidOk`.
 * `kidOk` also requires `pinnedKid` to be the fingerprint of `pqPublicKey`
 * when both are given.
 */
export function verifyDelivery(args: VerifyDeliveryArgs): VerifyDeliveryResult
