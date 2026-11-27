// OAuth 2.0 authorization-code + PKCE (RFC 7636, S256) for Crossly's authorization server.
//
// Endpoints are the ones Crossly publishes in its discovery document,
// https://crossly.net/atlas/.well-known/openid-configuration. CI (test/pkce.test.mjs) fetches that
// document and fails if any constant below drifts from it.
//
// Everything is generated in the browser with Web Crypto. Nothing is sent anywhere: the page only
// builds a URL for you to open.

export const ISSUER = 'https://crossly.net/atlas';
export const DISCOVERY_URL = `${ISSUER}/.well-known/openid-configuration`;
export const AUTHORIZE_ENDPOINT = `${ISSUER}/oauth2/authorize`;
export const TOKEN_ENDPOINT = `${ISSUER}/oauth2/token`;
export const REVOKE_ENDPOINT = `${ISSUER}/oauth2/revoke`;
export const USERINFO_ENDPOINT = `${ISSUER}/oauth2/userinfo`;
/** The API, named as the OAuth `resource` (RFC 8707) so the token's audience is the API. */
export const API_RESOURCE = 'https://crossly.net/api/v1';

const UNRESERVED = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~';

function webCrypto() {
  const c = globalThis.crypto;
  if (!c?.subtle || !c.getRandomValues) throw new Error('Web Crypto is unavailable. Use a modern browser over https, or Node 18+.');
  return c;
}

/** base64url without padding. */
export function base64url(bytes) {
  let bin = '';
  for (const b of new Uint8Array(bytes)) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** A code_verifier: 32 random bytes, base64url, so 43 characters from the RFC 7636 alphabet. */
export function createCodeVerifier(byteLength = 32) {
  return base64url(webCrypto().getRandomValues(new Uint8Array(byteLength)));
}

/** RFC 7636 rule: 43 to 128 characters of [A-Z a-z 0-9 - . _ ~]. */
export function isValidCodeVerifier(v) {
  return typeof v === 'string' && v.length >= 43 && v.length <= 128 && [...v].every((c) => UNRESERVED.includes(c));
}

/** code_challenge = BASE64URL(SHA-256(ASCII(code_verifier))). */
export async function codeChallengeS256(verifier) {
  if (!isValidCodeVerifier(verifier)) throw new Error('A code_verifier is 43 to 128 characters of A-Z, a-z, 0-9, "-", ".", "_" and "~".');
  return base64url(await webCrypto().subtle.digest('SHA-256', new TextEncoder().encode(verifier)));
}

/** An unguessable `state`, to tie the callback to the request that started it. */
export function createState() {
  return base64url(webCrypto().getRandomValues(new Uint8Array(16)));
}

/**
 * Build the authorize URL. `openid` is always included (Crossly requires it on every request),
 * and so is `resource`.
 * @param {{ clientId: string, redirectUri: string, scopes: string[], state: string,
 *   codeChallenge: string, offlineAccess?: boolean }} p
 */
export function buildAuthorizeUrl(p) {
  const problems = [];
  if (!p.clientId) problems.push('client_id is required.');
  if (!p.redirectUri) problems.push('redirect_uri is required.');
  else {
    try {
      const u = new URL(p.redirectUri);
      if (u.hash) problems.push('redirect_uri must not contain a #fragment.');
    } catch {
      problems.push('redirect_uri must be an absolute URL, exactly as registered for your app.');
    }
  }
  if (!p.codeChallenge) problems.push('code_challenge is required: PKCE is mandatory.');
  if (!p.state) problems.push('state is required.');
  const api = (p.scopes ?? []).filter((s) => s && s !== 'openid' && s !== 'offline_access');
  if (api.length === 0) problems.push('Pick at least one API scope.');
  const buyer = api.filter((s) => s.startsWith('buyer:'));
  const warnings = [];
  if (buyer.length && buyer.length !== api.length) {
    warnings.push('This mixes seller and buyer:* scopes. Seller apps and shopper apps are usually separate: a buyer token reaches only /v1/buyer/*, a seller token never reaches it.');
  }
  const scope = ['openid', ...api, ...(p.offlineAccess ? ['offline_access'] : [])].join(' ');
  const url = new URL(AUTHORIZE_ENDPOINT);
  url.search = new URLSearchParams({
    response_type: 'code',
    client_id: p.clientId ?? '',
    redirect_uri: p.redirectUri ?? '',
    resource: API_RESOURCE,
    scope,
    state: p.state ?? '',
    code_challenge: p.codeChallenge ?? '',
    code_challenge_method: 'S256',
  }).toString();
  return { url: url.toString(), scope, problems, warnings };
}

const shq = (s) => `'${String(s).replace(/'/g, `'\\''`)}'`;

/**
 * The token request that follows the redirect, as a curl command. A public client sends
 * client_id; a confidential one authenticates with HTTP Basic instead.
 */
export function tokenExchangeCurl({ clientId, redirectUri, codeVerifier, confidential = false }) {
  const lines = [`curl -X POST ${TOKEN_ENDPOINT}`];
  if (confidential) lines.push(`  -u "$CLIENT_ID:$CLIENT_SECRET"`);
  lines.push(
    `  -d grant_type=authorization_code`,
    `  -d code="$CODE"`,
    `  --data-urlencode code_verifier=${shq(codeVerifier)}`,
    `  --data-urlencode redirect_uri=${shq(redirectUri)}`,
    `  --data-urlencode resource=${API_RESOURCE}`,
  );
  if (!confidential) lines.push(`  --data-urlencode client_id=${shq(clientId)}`);
  return lines.join(' \\\n');
}
