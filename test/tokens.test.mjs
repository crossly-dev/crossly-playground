import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { inspectToken, decodeJwt } from '../js/tokens.js';

const PAT = 'crossly_pat_live_a3b1c2d4_8x7yqo2nf3kl9d1mv6jr8b0teucp4hs2'; // the documented example
const jwt = (payload, header = { alg: 'RS256', typ: 'JWT' }) =>
  `${Buffer.from(JSON.stringify(header)).toString('base64url')}.${Buffer.from(JSON.stringify(payload)).toString('base64url')}.c2ln`;
const NOW = 1_800_000_000;

test('personal access token, live and test', () => {
  const live = inspectToken(PAT);
  assert.equal(live.kind, 'personal_access_token');
  assert.equal(live.surface, 'server');
  assert.equal(live.env, 'live');
  assert.equal(live.apiBase, 'https://crossly.net/api');
  assert.equal(live.prefix, 'a3b1c2d4');
  const t = inspectToken(PAT.replace('_live_', '_test_'));
  assert.equal(t.env, 'test');
  assert.equal(t.apiBase, 'https://sandbox.crossly.net/api');
});

test('Bearer prefix, header name and quotes are stripped', () => {
  assert.equal(inspectToken(`Authorization: Bearer ${PAT}`).kind, 'personal_access_token');
  assert.equal(inspectToken(`"${PAT}"`).kind, 'personal_access_token');
});

test('malformed PATs are called out', () => {
  for (const bad of [PAT.slice(0, -1), PAT.replace('_live_', '_prod_'), PAT.replace('a3b1c2d4', 'A3B1C2D4')]) {
    const r = inspectToken(bad);
    assert.equal(r.kind, 'malformed_pat', bad);
    assert.ok(r.warnings.length > 0);
  }
});

test('publishable key is the only frontend-safe credential', () => {
  const r = inspectToken('crossly_pk_live_0123abcd');
  assert.equal(r.kind, 'publishable_key');
  assert.equal(r.surface, 'public');
  for (const t of [PAT, 'crossly_ek_live_x1', 'crossly_ort_x', 'crossly_secret_x', 'a'.repeat(64)]) {
    assert.notEqual(inspectToken(t).surface, 'public', t);
  }
});

test('other shapes', () => {
  assert.equal(inspectToken('crossly_ek_test_abc').kind, 'experience_key');
  assert.equal(inspectToken('crossly_oat_abc').kind, 'legacy_oauth_token');
  assert.equal(inspectToken('crossly_oat_abc').surface, 'none');
  assert.equal(inspectToken('crossly_ort_abc').kind, 'refresh_token');
  assert.equal(inspectToken('crossly_app_abc').kind, 'client_id');
  assert.equal(inspectToken('crossly_secret_abc').kind, 'client_secret');
  assert.equal(inspectToken('0123456789abcdef'.repeat(4)).kind, 'webhook_secret');
  assert.equal(inspectToken('hello').kind, 'unknown');
  assert.equal(inspectToken('   ').kind, 'empty');
});

test('Crossly OAuth access token (seller)', () => {
  const r = inspectToken(
    jwt({ iss: 'https://crossly.net/atlas', aud: 'https://crossly.net/api/v1', token_use: 'access_token', scope: 'openid listings:read orders:read', exp: NOW + 3600 }),
    { nowSeconds: NOW },
  );
  assert.equal(r.kind, 'oauth_access_token');
  assert.equal(r.surface, 'server');
  assert.deepEqual(r.scopes, ['openid', 'listings:read', 'orders:read']);
  assert.match(r.usedFor, /seller API/);
  assert.equal(r.warnings.length, 0);
});

test('Crossly OAuth access token (buyer), expired', () => {
  const r = inspectToken(
    jwt({ iss: 'https://crossly.net/atlas', aud: 'https://crossly.net/api/v1', token_use: 'access_token', scope: 'openid buyer:cart:read', exp: NOW - 10 }),
    { nowSeconds: NOW },
  );
  assert.match(r.label, /buyer/);
  assert.match(r.usedFor, /\/v1\/buyer\//);
  assert.ok(r.warnings.some((w) => /Expired/.test(w)));
});

test('wrong audience, id token, foreign issuer', () => {
  assert.ok(inspectToken(jwt({ iss: 'https://crossly.net/atlas', aud: 'my-client', scope: 'openid' })).warnings.some((w) => /resource=/.test(w)));
  assert.ok(
    inspectToken(jwt({ iss: 'https://crossly.net/atlas', aud: 'https://crossly.net/api/v1', token_use: 'id_token' })).warnings.some((w) =>
      /not an API access token/.test(w),
    ),
  );
  assert.equal(inspectToken(jwt({ iss: 'https://accounts.example.com' })).kind, 'jwt');
});

test('decodeJwt rejects non-JWTs', () => {
  assert.equal(decodeJwt('a.b'), null);
  assert.equal(decodeJwt('not.a.jwt!'), null);
  assert.equal(decodeJwt('e30.bm90IGpzb24.x'), null);
});

test('the inspector module has no way to send or store a token', () => {
  const src = readFileSync(new URL('../js/tokens.js', import.meta.url), 'utf8');
  assert.doesNotMatch(src, /\bfetch\s*\(|XMLHttpRequest|sendBeacon|WebSocket|EventSource|localStorage|sessionStorage|indexedDB|\bimport\s*\(/);
});
