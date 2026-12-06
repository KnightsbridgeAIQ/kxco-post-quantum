// Extract the MLKEM1024-P384 test vectors from draft-irtf-cfrg-concrete-hybrid-kems-04,
// Appendix B.3, into the JSON file test/hybrid-mlkem1024-p384.test.js reads.
//
// The draft text is not committed. Fetch it, check its hash, then run:
//
//   curl -sO https://www.ietf.org/archive/id/draft-irtf-cfrg-concrete-hybrid-kems-04.txt
//   node conformance/hybrid/extract-b3.mjs draft-irtf-cfrg-concrete-hybrid-kems-04.txt \
//     > conformance/hybrid/mlkem1024-p384-b3.json
//
// The script refuses a draft text whose SHA-256 is not the one the committed
// vectors came from, so the JSON can always be regenerated and compared.

import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'

const SOURCE_SHA256 = 'b47aa429c2db5b53f74a6e68cdaf4f30bb754e84d72b0dca0849e92a0916353c'
// decapsulation_key_pq and decapsulation_key_t are the ML-KEM-1024 and P-384
// secret keys that the 32-byte decapsulation_key expands to.
const FIELDS = [
  'seed', 'randomness', 'encapsulation_key', 'decapsulation_key',
  'decapsulation_key_pq', 'decapsulation_key_t', 'ciphertext', 'shared_secret',
]

const bytes = readFileSync(process.argv[2])
const sha256 = createHash('sha256').update(bytes).digest('hex')
if (sha256 !== SOURCE_SHA256) {
  console.error(`draft text SHA-256 is ${sha256}, expected ${SOURCE_SHA256}`)
  process.exit(1)
}

const text = bytes.toString('utf8')
const start = text.indexOf('\nB.3.  MLKEM1024-P384')
const tail = text.slice(start + 1)
const end = tail.search(/\n(Acknowledgments|Authors' Addresses)/)
const lines = (end === -1 ? tail : tail.slice(0, end)).split('\n')
  // Page footers and headers sit between the lines of a long value.
  .filter((l) => !/^Connolly & Barnes/.test(l) && !/^Internet-Draft/.test(l))

const vectors = []
let cur = null
let field = null
for (const line of lines) {
  const m = line.match(/^\s+([a-z_]+) = ([0-9a-f]+)\s*$/)
  if (m) {
    field = m[1]
    if (field === 'seed') { cur = {}; vectors.push(cur) }
    cur[field] = m[2]
    continue
  }
  const c = line.match(/^\s+([0-9a-f]+)\s*$/)
  if (c && cur && field) { cur[field] += c[1]; continue }
  if (line.trim() !== '') field = null
}

for (const [i, v] of vectors.entries()) {
  const keys = Object.keys(v).sort().join(',')
  if (keys !== [...FIELDS].sort().join(',')) {
    console.error(`vector ${i + 1} has fields ${keys}`)
    process.exit(1)
  }
}

const out = {
  source: 'draft-irtf-cfrg-concrete-hybrid-kems-04, Appendix B.3 (MLKEM1024-P384)',
  url: 'https://www.ietf.org/archive/id/draft-irtf-cfrg-concrete-hybrid-kems-04.txt',
  sourceSha256: SOURCE_SHA256,
  retrieved: '2026-12-06',
  vectors: vectors.map((v) => Object.fromEntries(FIELDS.map((f) => [f, v[f]]))),
}
process.stdout.write(JSON.stringify(out, null, 2) + '\n')
