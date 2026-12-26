// The operator control KXCO_PQ_REQUIRE_NATIVE, applied where the backend is
// chosen.
//
// It used to be checked in backend.js, which only the package's main entry
// loads. A service importing 'kxco-post-quantum/ml-dsa-87' directly, or a
// bundler that dropped backend.js as unused, ran without the check and nothing
// said so. Every module that can use OpenSSL imports `#native`, and `native`
// is the return value of the function below, so the check cannot be skipped by
// the entry point or removed as dead code.
//
// Read defensively: this module is also loaded in browsers, where `process`
// does not exist.

function requirement() {
  let value
  try { value = globalThis.process?.env?.KXCO_PQ_REQUIRE_NATIVE } catch { return false }
  if (value === undefined || value === null) return false
  const v = String(value).trim().toLowerCase()
  if (v === '1' || v === 'true') return true
  if (v === '' || v === '0' || v === 'false') return false
  // As with KXCO_PQ_BACKEND: a control that silently did nothing would leave
  // the operator believing it was in force.
  throw new Error(`KXCO_PQ_REQUIRE_NATIVE must be 1, true, 0 or false, got '${value}'`)
}

/** Why this process is on the JavaScript backend. */
export function javascriptReason(pinned) {
  // Two different facts wear the same result, and an evidence bundle that
  // conflated them would be wrong. Absent means the runtime cannot do it.
  // Pinned means it can and the operator said not to.
  return pinned === 'javascript'
    ? 'KXCO_PQ_BACKEND=javascript pins this process to the JavaScript backend'
    : 'the runtime does not provide the FIPS 203/204/205 primitives'
}

/** Returns `native` unchanged, or throws when the operator requires it and it is absent. */
export function enforceRequirement(native, pinned) {
  if (requirement() && native === null) {
    const reason = javascriptReason(pinned)
    const err = new Error(`the openssl backend is required and is not the one running: ${reason}`)
    err.code = 'ERR_KXCO_PQ_BACKEND'
    throw Object.assign(err, { required: 'openssl', actual: 'javascript', reason, pinned: pinned ?? undefined })
  }
  return native
}
