import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import * as pkce from '../js/pkce.js';
import { SELLER_SCOPES, BUYER_SCOPES, OIDC_SCOPES } from '../js/scopes.js';

const ONLINE = process.env.ONLINE === '1';

test('code_verifier: 43 chars of the RFC 7636 alphabet, fresh every time', () => {
  const seen = new Set();
  for (let i = 0; i < 200; i += 1) {
    const v = pkce.createCodeVerifier();
    assert.equal(v.length, 43);
    assert.ok(pkce.isValidCodeVerifier(v), v);
    seen.add(v);
  }
  assert.equal(seen.size, 200);
});

test('code_challenge = base64url(sha256(verifier)), identical to Node crypto', async () => {
  for (let i = 0; i < 50; i += 1) {
    const v = pkce.createCodeVerifier(32 + (i % 64));
    const want = createHash('sha256').update(v, 'ascii').digest('base64url');
    const got = await pkce.codeChallengeS256(v);
    assert.equal(got, want);
    assert.equal(got.length, 43);
    assert.doesNotMatch(got, /[+/=]/);
  }
});

test('invalid verifiers are refused', async () => {
  assert.equal(pkce.isValidCodeVerifier('short'), false);
  assert.equal(pkce.isValidCodeVerifier('a'.repeat(129)), false);
  assert.equal(pkce.isValidCodeVerifier(`${'a'.repeat(42)}!`), false);
  await assert.rejects(pkce.codeChallengeS256('short'));
});

test('authorize URL carries everything Crossly requires', () => {
  const r = pkce.buildAuthorizeUrl({
    clientId: 'app_123',
    redirectUri: 'https://app.example/cb',
    scopes: ['listings:read', 'openid'],
    state: 'st',
    codeChallenge: 'ch',
    offlineAccess: true,
  });
  assert.deepEqual(r.problems, []);
  const u = new URL(r.url);
  assert.equal(`${u.origin}${u.pathname}`, 'https://crossly.net/atlas/oauth2/authorize');
  assert.deepEqual(Object.fromEntries(u.searchParams), {
    response_type: 'code',
    client_id: 'app_123',
    redirect_uri: 'https://app.example/cb',
    resource: 'https://crossly.net/api/v1',
    scope: 'openid listings:read offline_access',
    state: 'st',
    code_challenge: 'ch',
    code_challenge_method: 'S256',
  });
});

test('authorize URL problems and warnings', () => {
  const r = pkce.buildAuthorizeUrl({ clientId: '', redirectUri: 'not a url', scopes: [], state: '', codeChallenge: '' });
  assert.ok(r.problems.length >= 4);
  const mixed = pkce.buildAuthorizeUrl({
    clientId: 'a',
    redirectUri: 'https://a.example/cb',
    scopes: ['orders:read', 'buyer:cart:read'],
    state: 's',
    codeChallenge: 'c',
  });
  assert.equal(mixed.warnings.length, 1);
});

test('token exchange curl', () => {
  const pub = pkce.tokenExchangeCurl({ clientId: 'app', redirectUri: 'https://a.example/cb', codeVerifier: 'v' });
  assert.match(pub, /grant_type=authorization_code/);
  assert.match(pub, /client_id='app'/);
  assert.match(pub, /resource=https:\/\/crossly\.net\/api\/v1/);
  const conf = pkce.tokenExchangeCurl({ clientId: 'app', redirectUri: 'https://a.example/cb', codeVerifier: 'v', confidential: true });
  assert.match(conf, /-u "\$CLIENT_ID:\$CLIENT_SECRET"/);
  assert.doesNotMatch(conf, /client_id=/);
});

test('scope lists: no duplicates, buyer scopes are buyer:*, nothing ungrantable', () => {
  const all = [...SELLER_SCOPES, ...BUYER_SCOPES].map(([s]) => s);
  assert.equal(new Set(all).size, all.length);
  assert.ok(BUYER_SCOPES.every(([s]) => s.startsWith('buyer:')));
  assert.ok(SELLER_SCOPES.every(([s]) => !s.startsWith('buyer:')));
  for (const never of ['*', 'billing:write', 'payouts:write', 'funding:write', 'apps:read', 'apps:write']) assert.ok(!all.includes(never), never);
});

test('endpoints and scopes match the live discovery document', { skip: !ONLINE && 'set ONLINE=1' }, async () => {
  const res = await fetch(pkce.DISCOVERY_URL);
  assert.equal(res.status, 200);
  const d = await res.json();
  assert.equal(d.issuer, pkce.ISSUER);
  assert.equal(d.authorization_endpoint, pkce.AUTHORIZE_ENDPOINT);
  assert.equal(d.token_endpoint, pkce.TOKEN_ENDPOINT);
  assert.equal(d.revocation_endpoint, pkce.REVOKE_ENDPOINT);
  assert.equal(d.userinfo_endpoint, pkce.USERINFO_ENDPOINT);
  assert.ok(d.code_challenge_methods_supported.includes('S256'));
  assert.ok(d.response_types_supported.includes('code'));
  assert.notEqual(d.require_pushed_authorization_requests, true, 'PAR became mandatory: a plain authorize URL no longer works');
  const missing = [...SELLER_SCOPES, ...BUYER_SCOPES, ...OIDC_SCOPES].map(([s]) => s).filter((s) => !d.scopes_supported.includes(s));
  assert.deepEqual(missing, [], 'scopes in js/scopes.js that the server no longer supports');
});

test('every listed scope is still on the scopes docs page', { skip: !ONLINE && 'set ONLINE=1' }, async () => {
  const res = await fetch('https://crossly.net/docs/api-scopes');
  assert.equal(res.status, 200);
  const html = await res.text();
  assert.deepEqual([...SELLER_SCOPES, ...BUYER_SCOPES].map(([s]) => s).filter((s) => !html.includes(s)), []);
});
