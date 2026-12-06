/// <reference types="node" />

export * as mlDsa  from './ml-dsa.js'
export * as mlKem  from './ml-kem.js'
export * as slhDsa from './slh-dsa.js'

/** ML-DSA-87 (Category 5). Not a CNSA 2.0 compliance claim; see CONFORMANCE.md. */
export * as mlDsa87   from './ml-dsa-87.js'
/** ML-KEM-1024 (Category 5). Not a CNSA 2.0 compliance claim; see CONFORMANCE.md. */
export * as mlKem1024 from './ml-kem-1024.js'
/** MLKEM1024-P384 hybrid KEM. Holds if either half holds; not a hedge against a quantum attack on ML-KEM. */
export * as mlKem1024P384 from './ml-kem-1024-p384.js'
export * from './derive.js'
export * from './kid.js'
export * as webhook from './webhook.js'

/** Seed-form keys: RFC 9964 AKP JWKs and LAMPS seed-form PKCS#8. */
export * as seed from './seed.js'
/** Compact JWS using the RFC 9964 algorithm names. Format only, no network. */
export * as jws from './jws.js'
export { backend, isNative, requireNativeBackend } from './backend.js'
