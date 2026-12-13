// PharmaTrust workstation crypto: everything the browser signs or hashes.
// Runs unchanged in browsers and in Node 22 (tests compare it with the Python server).
//
// PROTOTYPE LIMIT: the private key is read from an UNENCRYPTED PKCS#8 file chosen by the user
// and never leaves the browser. A real deployment keeps it on a hardware token or WebAuthn.

const enc = new TextEncoder();

export function bytesToB64(bytes) {
  let binary = "";
  for (const b of new Uint8Array(bytes)) binary += String.fromCharCode(b);
  return btoa(binary);
}

export function b64ToBytes(text) {
  return Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
}

function sortKeys(value) {
  if (Array.isArray(value)) return value.map(sortKeys);
  if (value !== null && typeof value === "object") {
    return Object.keys(value).sort().reduce((out, key) => {
      out[key] = sortKeys(value[key]);
      return out;
    }, {});
  }
  return value;
}

// Same bytes as Python's json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=False).
export const canonicalJson = (value) => JSON.stringify(sortKeys(value));

export async function sha256Hex(input) {
  const data = typeof input === "string" ? enc.encode(input) : input;
  const digest = await crypto.subtle.digest("SHA-256", data);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export async function importPrivateKey(pem) {
  const body = pem.replace(/-----[A-Z ]+-----/g, "").replace(/\s+/g, "");
  return crypto.subtle.importKey(
    "pkcs8", b64ToBytes(body), { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"],
  );
}

// WebCrypto returns the raw r||s form (64 bytes): exactly what the server expects.
export async function signB64(key, message) {
  const data = typeof message === "string" ? enc.encode(message) : message;
  return bytesToB64(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, data));
}

export const sessionRequestHash = (challengeId) => sha256Hex("session:" + challengeId);

export const proposalRequestHash = (formulaId, body) =>
  sha256Hex(canonicalJson({
    formula_id: formulaId,
    base_version: body.base_version,
    parameter: body.parameter,
    new_value: body.new_value,
    unit: body.unit,
    reason: body.reason,
    change_reference: body.change_reference,
  }));

export const approvalRequestHash = (changeRequestId, proposalHash) =>
  sha256Hex(canonicalJson({
    action: "approve",
    change_request_id: String(changeRequestId),
    proposal_hash: proposalHash,
  }));

// Proof of possession: signs  nonce|timestamp_ms|request_hash  with the user's key.
export async function buildProof(key, serial, challenge, requestHash, nowMs = Date.now()) {
  const message = `${challenge.nonce_b64}|${nowMs}|${requestHash}`;
  return {
    certificate_serial: serial,
    challenge_id: challenge.challenge_id,
    timestamp: new Date(nowMs).toISOString(),
    request_hash: requestHash,
    signature_b64: await signB64(key, message),
  };
}

// A capture bound to the challenge and to the user's key:  sample|challenge|modality|digest.
export async function buildSample(key, modality, imageB64, challengeId, extraB64 = []) {
  const parts = [imageB64, ...extraB64].map(b64ToBytes);
  const joined = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const p of parts) { joined.set(p, offset); offset += p.length; }
  const digest = await sha256Hex(joined);
  return {
    modality,
    image_b64: imageB64,
    extra_images_b64: extraB64,
    challenge_id: challengeId,
    captured_at: new Date().toISOString(),
    workstation_signature: await signB64(key, `sample|${challengeId}|${modality}|${digest}`),
  };
}
