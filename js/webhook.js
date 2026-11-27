// Crossly webhook signatures: verify and sign, in the browser and in Node 18+.
//
//   Crossly-Signature: t=<unix seconds>,v1=<hex HMAC-SHA256(secret, "<t>.<rawBody>")>
//
// This is the exact module the playground page runs, and the one CI runs against the shared
// conformance vectors (test/webhook.test.mjs). It mirrors @crossly/sdk's verifyWebhook:
// same parsing, same order of checks (signature first, then freshness), same reason codes,
// plus an explanation of each verdict for humans.
//
// Nothing here touches the network. Web Crypto only.

export const DEFAULT_TOLERANCE_SECONDS = 300;

/** Reasons, identical to the SDKs' WebhookVerificationError.reason values. */
export const REASONS = {
  ok: 'ok',
  malformed_header: 'malformed_header',
  bad_signature: 'bad_signature',
  timestamp_out_of_tolerance: 'timestamp_out_of_tolerance',
  missing_secret: 'missing_secret',
  no_crypto: 'no_crypto',
};

/**
 * Parse `t=…,v1=…` field by field. Unknown fields (a future `v2=`) are ignored and
 * whitespace around fields is tolerated. Returns null when `t` or `v1` is missing.
 * @param {string} header
 * @returns {{ t: number, v1: string, fields: Array<[string, string]> } | null}
 */
export function parseSignatureHeader(header) {
  let t = null;
  let v1 = null;
  const fields = [];
  for (const part of String(header ?? '').split(',')) {
    const eq = part.indexOf('=');
    if (eq === -1) continue;
    const key = part.slice(0, eq).trim();
    const value = part.slice(eq + 1).trim();
    fields.push([key, value]);
    if (key === 't') {
      const n = Number(value);
      if (Number.isFinite(n)) t = n; // as the SDK: Number(), so the signed t is the normalised number
    } else if (key === 'v1') {
      v1 = value;
    }
  }
  if (t === null || !v1) return null;
  return { t, v1, fields };
}

/** Constant-time string compare: walks the whole longer input, never returns early. */
export function timingSafeEqualString(a, b) {
  const length = Math.max(a.length, b.length);
  let diff = a.length ^ b.length;
  for (let i = 0; i < length; i += 1) diff |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0);
  return diff === 0;
}

function subtle() {
  const s = globalThis.crypto?.subtle;
  if (!s) {
    const e = new Error('Web Crypto (crypto.subtle) is unavailable. Use a modern browser over https, or Node 18+.');
    e.reason = REASONS.no_crypto;
    throw e;
  }
  return s;
}

function toHex(buffer) {
  let out = '';
  for (const byte of new Uint8Array(buffer)) out += byte.toString(16).padStart(2, '0');
  return out;
}

/**
 * HMAC-SHA256 of `${t}.${body}` with the secret's UTF-8 bytes as the key, as lowercase hex.
 * @param {string} secret
 * @param {number|string} t
 * @param {string} body
 */
export async function computeSignature(secret, t, body) {
  const enc = new TextEncoder();
  const key = await subtle().importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return toHex(await subtle().sign('HMAC', key, enc.encode(`${t}.${body}`)));
}

/**
 * Verify a delivery. Never throws for a bad delivery: returns a verdict with a reason and a
 * human explanation, so the page can say WHY.
 *
 * @param {string|Uint8Array} rawBody  the exact bytes received
 * @param {string|null|undefined} signatureHeader  the Crossly-Signature header, verbatim
 * @param {string} secret  the endpoint's signing secret
 * @param {{ toleranceSeconds?: number, nowSeconds?: number }} [options]
 * @returns {Promise<{ ok: boolean, reason: string, message: string, hints: string[],
 *   t?: number, received?: string, expected?: string, ageSeconds?: number, event?: unknown }>}
 */
export async function verifyWebhook(rawBody, signatureHeader, secret, options = {}) {
  const tolerance = options.toleranceSeconds ?? DEFAULT_TOLERANCE_SECONDS;
  const now = options.nowSeconds ?? Math.floor(Date.now() / 1000);
  const body = typeof rawBody === 'string' ? rawBody : new TextDecoder().decode(rawBody);

  if (!secret) {
    return {
      ok: false,
      reason: REASONS.missing_secret,
      message: 'No signing secret. Paste the secret Crossly showed when the webhook was created.',
      hints: ['Lost it? Delete the webhook and create a new one: the secret is only shown once.'],
    };
  }
  if (!signatureHeader) {
    return {
      ok: false,
      reason: REASONS.malformed_header,
      message: 'No Crossly-Signature header.',
      hints: ['Check your framework is not dropping or renaming the header. Header names are case-insensitive.'],
    };
  }
  const parsed = parseSignatureHeader(signatureHeader);
  if (!parsed) {
    const hasT = /(^|,)\s*t\s*=/.test(signatureHeader);
    const hasV1 = /(^|,)\s*v1\s*=/.test(signatureHeader);
    const hints = [];
    if (!hasT) hints.push('There is no t= field.');
    else if (!parseSignatureHeader(`${signatureHeader},v1=x`)) hints.push('The t= value is not a number of seconds.');
    if (!hasV1) hints.push('There is no v1= field.');
    return {
      ok: false,
      reason: REASONS.malformed_header,
      message: 'The header is not in the form t=<unix seconds>,v1=<hex>.',
      hints,
    };
  }

  let expected;
  try {
    expected = await computeSignature(secret, parsed.t, body);
  } catch (e) {
    return { ok: false, reason: e.reason ?? REASONS.no_crypto, message: e.message, hints: [] };
  }

  if (!timingSafeEqualString(expected, parsed.v1)) {
    const hints = [];
    if (parsed.v1.toLowerCase() === expected) {
      hints.push('The digest matches only case-insensitively. Crossly sends lowercase hex, and a verifier must compare case-sensitively, so this is rejected.');
    } else if (!/^[0-9a-f]{64}$/i.test(parsed.v1)) {
      hints.push(`v1 is ${parsed.v1.length} characters; an HMAC-SHA256 hex digest is 64. It looks truncated or mangled.`);
    } else {
      hints.push('Most common cause: the body was parsed and re-serialised before verifying. Verify the exact raw bytes (express.raw(), request.text(), request.get_data()).');
      if (/\r\n/.test(body)) hints.push('The body contains CRLF line endings. If you pasted it, make sure they are the bytes that were sent.');
      if (/\s$/.test(body)) hints.push('The body ends with whitespace or a newline. A trailing newline changes the signature.');
      hints.push('Check it is the secret of THIS webhook endpoint (each endpoint has its own), with no surrounding spaces or quotes.');
      hints.push('t is part of the signed message, so an edited timestamp also lands here.');
    }
    return {
      ok: false,
      reason: REASONS.bad_signature,
      message: 'The signature does not match this body and secret.',
      hints,
      t: parsed.t,
      received: parsed.v1,
      expected,
    };
  }

  const ageSeconds = now - parsed.t;
  if (Math.abs(ageSeconds) > tolerance) {
    return {
      ok: false,
      reason: REASONS.timestamp_out_of_tolerance,
      message: `The signature is genuine, but t is ${Math.abs(ageSeconds)} s ${ageSeconds >= 0 ? 'in the past' : 'in the future'} (tolerance ${tolerance} s).`,
      hints: [
        ageSeconds >= 0
          ? 'This is the replay guard working. For a captured delivery that is expected; on live traffic, check your server clock.'
          : 'A timestamp in the future usually means a wrong clock on the receiving machine.',
      ],
      t: parsed.t,
      received: parsed.v1,
      expected,
      ageSeconds,
    };
  }

  let event;
  try {
    event = JSON.parse(body);
  } catch {
    event = undefined;
  }
  return {
    ok: true,
    reason: REASONS.ok,
    message: `Valid: signature matches and t is ${Math.abs(ageSeconds)} s from now (tolerance ${tolerance} s).`,
    hints: event === undefined ? ['The signature is valid, but the body is not JSON.'] : ['Deliveries are at-least-once: dedupe on the body id before acting.'],
    t: parsed.t,
    received: parsed.v1,
    expected,
    ageSeconds,
    event,
  };
}

/**
 * Sign a body the way Crossly does, for testing your own receiver.
 * @param {string} body
 * @param {string} secret
 * @param {number} [t] unix seconds, default now
 * @returns {Promise<string>} the Crossly-Signature header value
 */
export async function signWebhook(body, secret, t = Math.floor(Date.now() / 1000)) {
  if (!secret) throw new Error('A secret is required.');
  if (!Number.isInteger(t)) throw new Error('t must be whole unix seconds.');
  return `t=${t},v1=${await computeSignature(secret, t, body)}`;
}
