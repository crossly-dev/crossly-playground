// Runs the shared conformance vectors through js/webhook.js: the same file index.html loads.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { verifyWebhook, signWebhook, parseSignatureHeader, timingSafeEqualString } from '../js/webhook.js';

const file = JSON.parse(readFileSync(new URL('./webhook-vectors.json', import.meta.url), 'utf8'));

test('vector file is the expected set', () => {
  assert.ok(file.vectors.length >= 22, `expected at least 22 vectors, got ${file.vectors.length}`);
  assert.ok(file.vectors.filter((v) => v.expect !== 'ok').length >= 13);
});

for (const v of file.vectors) {
  test(`vector: ${v.name} -> ${v.expect}`, async () => {
    const r = await verifyWebhook(v.body, v.header, v.secret, {
      nowSeconds: v.now,
      toleranceSeconds: v.toleranceSeconds ?? file.toleranceSeconds,
    });
    assert.equal(r.reason, v.expect, r.message);
    assert.equal(r.ok, v.expect === 'ok');
    assert.equal(typeof r.message, 'string');
    assert.ok(Array.isArray(r.hints));
  });
}

test('signWebhook round-trips through verifyWebhook', async () => {
  const body = '{"id":"evt_1","type":"order.created","data":{}}';
  const header = await signWebhook(body, 's3cret', 1700000000);
  assert.match(header, /^t=1700000000,v1=[0-9a-f]{64}$/);
  const r = await verifyWebhook(body, header, 's3cret', { nowSeconds: 1700000100 });
  assert.equal(r.reason, 'ok');
  assert.equal(r.event.id, 'evt_1');
});

test('signWebhook reproduces every valid vector byte for byte', async () => {
  for (const v of file.vectors.filter((x) => x.expect === 'ok')) {
    const p = parseSignatureHeader(v.header);
    assert.equal(await signWebhook(v.body, v.secret, p.t), `t=${p.t},v1=${p.v1}`, v.name);
  }
});

test('Uint8Array bodies verify like strings', async () => {
  const v = file.vectors.find((x) => x.expect === 'ok');
  const r = await verifyWebhook(new TextEncoder().encode(v.body), v.header, v.secret, { nowSeconds: v.now });
  assert.equal(r.reason, 'ok');
});

test('missing secret', async () => {
  const v = file.vectors[0];
  assert.equal((await verifyWebhook(v.body, v.header, '', { nowSeconds: v.now })).reason, 'missing_secret');
});

test('missing header is malformed_header', async () => {
  assert.equal((await verifyWebhook('{}', undefined, 'x')).reason, 'malformed_header');
});

test('a trailing newline is a bad signature, and the hint says so', async () => {
  const v = file.vectors[0];
  const r = await verifyWebhook(`${v.body}\n`, v.header, v.secret, { nowSeconds: v.now });
  assert.equal(r.reason, 'bad_signature');
  assert.ok(r.hints.some((x) => /trailing newline/.test(x)));
});

test('constant-time compare', () => {
  assert.equal(timingSafeEqualString('abc', 'abc'), true);
  assert.equal(timingSafeEqualString('abc', 'abd'), false);
  assert.equal(timingSafeEqualString('abc', 'ab'), false);
  assert.equal(timingSafeEqualString('', ''), true);
  assert.equal(timingSafeEqualString('ABC', 'abc'), false);
});
