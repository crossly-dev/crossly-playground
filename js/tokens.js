// Token inspector: says what a Crossly credential is from its shape alone, and where it may be used.
//
// Pure string work. It never sends the token anywhere, never stores it, and never calls an API to
// "check" it: a JWT is decoded locally (base64url) and its signature is NOT verified.
//
// Shapes come from https://crossly.net/docs/api-authentication and
// https://crossly.net/docs/api-buyer-auth.

const API = {
  live: 'https://crossly.net/api',
  test: 'https://sandbox.crossly.net/api',
};

/** Where a credential may live. */
export const SURFACE = {
  server: 'server', // backend, CI, agents on your own machine. Never in a browser or app bundle.
  public: 'public', // safe in a web page or app bundle
  none: 'none', // not usable any more
};

function envInfo(env) {
  return env === 'live'
    ? { env, apiBase: API.live, envNote: 'Live: accepted by crossly.net only. The sandbox answers 401 credential_environment_mismatch.' }
    : { env, apiBase: API.test, envNote: 'Test: accepted by the sandbox (sandbox.crossly.net) only. crossly.net answers 401 credential_environment_mismatch.' };
}

function b64urlDecode(segment) {
  const pad = segment.length % 4 === 0 ? '' : '='.repeat(4 - (segment.length % 4));
  const b64 = (segment + pad).replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(b64);
  const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  return new TextDecoder().decode(bytes);
}

/** Decode a JWT's header and payload without verifying it. Returns null if it is not a JWT. */
export function decodeJwt(token) {
  const parts = token.split('.');
  if (parts.length !== 3 || !parts.every((p) => /^[A-Za-z0-9_-]*$/.test(p)) || !parts[0] || !parts[1]) return null;
  try {
    const header = JSON.parse(b64urlDecode(parts[0]));
    const payload = JSON.parse(b64urlDecode(parts[1]));
    if (typeof header !== 'object' || typeof payload !== 'object' || !header || !payload) return null;
    return { header, payload };
  } catch {
    return null;
  }
}

function inspectJwt(token, nowSeconds) {
  const jwt = decodeJwt(token);
  if (!jwt) return null;
  const { header, payload } = jwt;
  const scopes = typeof payload.scope === 'string' ? payload.scope.split(' ').filter(Boolean) : Array.isArray(payload.scp) ? payload.scp : [];
  const aud = Array.isArray(payload.aud) ? payload.aud : payload.aud ? [payload.aud] : [];
  const isCrossly = payload.iss === 'https://crossly.net/atlas';
  const notes = [];
  const warnings = [];

  if (typeof payload.exp === 'number') {
    const left = payload.exp - nowSeconds;
    if (left <= 0) warnings.push(`Expired ${formatDuration(-left)} ago (exp ${new Date(payload.exp * 1000).toISOString()}). Refresh it at https://crossly.net/atlas/oauth2/token.`);
    else notes.push(`Expires in ${formatDuration(left)} (exp ${new Date(payload.exp * 1000).toISOString()}). Access tokens live 8 hours.`);
  }
  if (!isCrossly) {
    warnings.push(`Issuer is ${JSON.stringify(payload.iss ?? null)}, not https://crossly.net/atlas: this is not a Crossly-issued token.`);
  }
  if (isCrossly && !aud.includes('https://crossly.net/api/v1')) {
    warnings.push(`Audience is ${JSON.stringify(payload.aud ?? null)}, not https://crossly.net/api/v1. The API only accepts tokens issued for it: pass resource=https://crossly.net/api/v1 on authorize and token.`);
  }
  if (isCrossly && payload.token_use && payload.token_use !== 'access_token') {
    warnings.push(`token_use is ${JSON.stringify(payload.token_use)}, not access_token. This is not an API access token; do not send it as a Bearer token.`);
  }
  const buyer = scopes.length > 0 && scopes.filter((s) => s !== 'openid' && s !== 'offline_access').every((s) => s.startsWith('buyer:'));
  const anyBuyer = scopes.some((s) => s.startsWith('buyer:'));
  let usedFor;
  if (!isCrossly) usedFor = 'Unknown issuer.';
  else if (buyer) usedFor = 'The buyer API, /v1/buyer/*, with the buyer:* scopes the shopper consented to. It reaches nothing else.';
  else if (anyBuyer) usedFor = 'Mixed seller and buyer scopes. Seller scopes work on /v1/*, buyer scopes on /v1/buyer/*.';
  else if (scopes.length) usedFor = 'The seller API, /v1/*, with the scopes the seller consented to. It does not authenticate /v1/buyer/*.';
  else usedFor = 'A Crossly OAuth token with no readable scope claim.';
  notes.push('Decoded locally; the signature was NOT verified. Only Crossly can say whether it is valid.');

  return {
    kind: isCrossly ? 'oauth_access_token' : 'jwt',
    label: isCrossly ? (buyer ? 'OAuth access token (buyer)' : 'OAuth access token') : 'A JWT, not issued by Crossly',
    surface: SURFACE.server,
    usedFor,
    apiBase: API.live,
    scopes,
    claims: {
      iss: payload.iss,
      aud: payload.aud,
      sub: payload.sub,
      client_id: payload.client_id,
      token_use: payload.token_use,
      exp: payload.exp,
      iat: payload.iat,
      alg: header.alg,
    },
    notes,
    warnings,
  };
}

function formatDuration(s) {
  if (s < 90) return `${Math.round(s)} s`;
  if (s < 5400) return `${Math.round(s / 60)} min`;
  if (s < 172800) return `${Math.round(s / 3600)} h`;
  return `${Math.round(s / 86400)} days`;
}

const SERVER_ONLY =
  'Server-side only: environment variables or a secret manager. Never in browser code, a mobile app bundle, NEXT_PUBLIC_/VITE_/EXPO_PUBLIC_ variables, or a git repository.';

/**
 * Identify a credential.
 * @param {string} input  the token, optionally with "Bearer " in front
 * @param {{ nowSeconds?: number }} [options]
 */
export function inspectToken(input, options = {}) {
  const nowSeconds = options.nowSeconds ?? Math.floor(Date.now() / 1000);
  const token = String(input ?? '')
    .trim()
    .replace(/^authorization:\s*/i, '')
    .replace(/^bearer\s+/i, '')
    .replace(/^["']|["']$/g, '');
  const warnings = [];
  if (!token) return { kind: 'empty', label: 'Nothing to inspect', surface: SURFACE.none, usedFor: '', notes: [], warnings: [] };
  if (/\s/.test(token)) warnings.push('The value contains whitespace or a line break. Tokens never do: check for a copy-paste error.');

  let m;
  if ((m = /^crossly_pat_(live|test)_([0-9a-f]{8})_([a-z0-9]{32})$/.exec(token))) {
    return {
      kind: 'personal_access_token',
      label: 'Personal access token (PAT)',
      surface: SURFACE.server,
      usedFor: 'The seller API, /v1/*, acting as the user who created it, with the scopes it was minted with. It does not authenticate /v1/buyer/*: buyer calls need a buyer OAuth token.',
      ...envInfo(m[1]),
      prefix: m[2],
      notes: [
        `Public id ${m[2]}: safe to log and show. The remaining 32 characters are the secret.`,
        SERVER_ONLY,
        'Lost or leaked: revoke it under Settings → API & webhooks (or DELETE /v1/pat/{id}) and mint a new one.',
      ],
      warnings,
    };
  }
  if (token.startsWith('crossly_pat_')) {
    const parts = token.split('_');
    const why = [];
    if (!['live', 'test'].includes(parts[2])) why.push(`the environment segment is ${JSON.stringify(parts[2] ?? '')}, not live or test`);
    if (!/^[0-9a-f]{8}$/.test(parts[3] ?? '')) why.push('the prefix segment is not 8 lowercase hex characters');
    if (!/^[a-z0-9]{32}$/.test(parts.slice(4).join('_'))) why.push('the secret segment is not 32 lowercase letters and digits');
    return {
      kind: 'malformed_pat',
      label: 'Looks like a PAT, but malformed',
      surface: SURFACE.server,
      usedFor: 'Crossly will reject it with 401 invalid_token.',
      notes: ['Expected crossly_pat_<live|test>_<8 hex>_<32 lowercase alphanumerics>.', SERVER_ONLY],
      warnings: [...warnings, `Not a valid PAT: ${why.join('; ') || 'unexpected structure'}. It may be truncated.`],
    };
  }
  if ((m = /^crossly_pk_(live|test)_([0-9a-f]+)$/.exec(token))) {
    return {
      kind: 'publishable_key',
      label: 'Publishable key',
      surface: SURFACE.public,
      usedFor: 'Public web pages: the @crossly/embed elements (crossly-catalog, crossly-buy-button, …). It reads one storefront and nothing else, so it is the one Crossly credential that may ship in frontend code.',
      ...envInfo(m[1]),
      notes: ['Mint and revoke with POST /v1/embeds/keys and DELETE /v1/embeds/keys/{id} (scope accounts:write), or crossly.embeds.createKey() in @crossly/sdk.'],
      warnings,
    };
  }
  if ((m = /^crossly_ek_(live|test)_(.+)$/.exec(token))) {
    return {
      kind: 'experience_key',
      label: 'Experience key',
      surface: SURFACE.server,
      usedFor: 'Creator back-ends and CI: the creator API only (worlds, items, game packages, entitlements), and only from the key’s IP allowlist.',
      ...envInfo(m[1]),
      notes: ['Minted in Creator Studio or with POST /v1/creator/experience-keys.', SERVER_ONLY],
      warnings,
    };
  }
  if (/^crossly_oat_/.test(token)) {
    return {
      kind: 'legacy_oauth_token',
      label: 'Old OAuth access token (crossly_oat_)',
      surface: SURFACE.none,
      usedFor: 'Nothing: crossly_oat_ tokens are no longer accepted.',
      notes: ['Get a new token from https://crossly.net/atlas/oauth2/token (refresh, or send the user through authorization again). New access tokens are JWTs.'],
      warnings,
    };
  }
  if (/^crossly_ort_/.test(token)) {
    return {
      kind: 'refresh_token',
      label: 'OAuth refresh token (older crossly_ort_ format)',
      surface: SURFACE.server,
      usedFor: 'Only the token endpoint, with grant_type=refresh_token. Never as a Bearer token on the API.',
      notes: [
        'Refresh tokens rotate: each refresh returns a new one. Store it, and never refresh the same token from two processes.',
        SERVER_ONLY,
      ],
      warnings,
    };
  }
  if (/^crossly_secret_/.test(token)) {
    return {
      kind: 'client_secret',
      label: 'OAuth app client secret',
      surface: SURFACE.server,
      usedFor: 'Authenticating a confidential app to the token endpoint (HTTP Basic). Never on the API, never in a public client.',
      notes: ['A public client (SPA, mobile, CLI) has no secret and relies on PKCE instead.', SERVER_ONLY],
      warnings,
    };
  }
  if (/^crossly_app_/.test(token)) {
    return {
      kind: 'client_id',
      label: 'OAuth app client id',
      surface: SURFACE.public,
      usedFor: 'Identifies your app on the authorize and token endpoints. Not a secret, and not a credential: it authenticates nothing by itself.',
      notes: [],
      warnings,
    };
  }
  if (/^[0-9a-f]{64}$/.test(token)) {
    return {
      kind: 'webhook_secret',
      label: 'Probably a webhook signing secret',
      surface: SURFACE.server,
      usedFor: 'Verifying Crossly-Signature on deliveries to one webhook endpoint. It is never sent to Crossly, and is not an API token.',
      notes: ['64 hex characters is the shape of a webhook secret, but any SHA-256 hex digest looks the same.', SERVER_ONLY],
      warnings,
    };
  }
  const jwt = inspectJwt(token, nowSeconds);
  if (jwt) {
    jwt.warnings = [...warnings, ...jwt.warnings];
    return jwt;
  }
  return {
    kind: 'unknown',
    label: 'Not a recognised Crossly credential',
    surface: SURFACE.none,
    usedFor: '',
    notes: ['Crossly credentials start with crossly_pat_, crossly_pk_ or crossly_ek_, or are a JWT (eyJ…) from https://crossly.net/atlas/oauth2/token.'],
    warnings,
  };
}
