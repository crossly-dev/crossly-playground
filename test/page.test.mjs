// Static checks on the page itself: the wiring in app.js matches index.html, every asset exists,
// and the Content-Security-Policy keeps the page from sending anything anywhere but crossly.net.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync, readdirSync } from 'node:fs';

const root = new URL('../', import.meta.url);
const read = (p) => readFileSync(new URL(p, root), 'utf8');
const html = read('index.html');
const ids = new Set([...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]));
const jsFiles = readdirSync(new URL('js/', root)).filter((f) => f.endsWith('.js'));

test('ids are unique', () => {
  const all = [...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]);
  assert.equal(new Set(all).size, all.length);
});

test('every element app.js looks up exists in index.html', () => {
  const app = read('js/app.js');
  const used = [...app.matchAll(/\$\('([^']+)'\)/g)].map((m) => m[1]);
  assert.ok(used.length > 20);
  assert.deepEqual(used.filter((id) => !ids.has(id)), []);
  const reveal = [...html.matchAll(/data-reveal="([^"]+)"/g)].map((m) => m[1]);
  assert.deepEqual(reveal.filter((id) => !ids.has(id)), []);
});

test('every label points at a real control', () => {
  const fors = [...html.matchAll(/<label for="([^"]+)"/g)].map((m) => m[1]);
  assert.ok(fors.length > 10);
  assert.deepEqual(fors.filter((id) => !ids.has(id)), []);
});

test('every local asset exists', () => {
  const refs = [...html.matchAll(/(?:src|href)="([^"#:]+)"/g)].map((m) => m[1]).filter((p) => p !== './');
  for (const p of refs) assert.ok(existsSync(new URL(p, root)), p);
  for (const f of jsFiles) {
    for (const m of read(`js/${f}`).matchAll(/from '\.\/([^']+)'/g)) assert.ok(existsSync(new URL(`js/${m[1]}`, root)), `${f} imports ${m[1]}`);
  }
});

test('CSP: no inline script or style, network limited to self and crossly.net', () => {
  const csp = /http-equiv="Content-Security-Policy" content="([^"]+)"/.exec(html)?.[1];
  assert.ok(csp, 'CSP meta tag missing');
  const d = Object.fromEntries(csp.split(';').map((x) => x.trim().split(/\s+/)).map(([k, ...v]) => [k, v]));
  assert.deepEqual(d['default-src'], ["'none'"]);
  assert.deepEqual(d['script-src'], ["'self'"]);
  assert.deepEqual(d['style-src'], ["'self'"]);
  assert.deepEqual(d['connect-src'], ["'self'", 'https://crossly.net']);
  assert.deepEqual(d['form-action'], ["'none'"]);
  assert.doesNotMatch(html, /<script(?![^>]*\bsrc=)[^>]*>/, 'inline <script>');
  assert.doesNotMatch(html, /\sstyle="/, 'inline style attribute');
  assert.doesNotMatch(html, /\son[a-z]+="/, 'inline event handler');
});

test('the page says tokens and secrets never leave the browser', () => {
  assert.match(html, /never sent anywhere/);
  assert.match(html, /token never leaves this page/i);
});

test('the only fetches are the recipe schema (live, then the bundled copy)', () => {
  const calls = [];
  for (const f of jsFiles) for (const m of read(`js/${f}`).matchAll(/\bfetch\(([^,)]+)/g)) calls.push(`${f}: ${m[1].trim()}`);
  assert.deepEqual(calls.sort(), ["app.js: 'schema/automation-recipe-v1.json'", 'app.js: SCHEMA_URL']);
  for (const f of jsFiles) assert.doesNotMatch(read(`js/${f}`), /XMLHttpRequest|sendBeacon|WebSocket|EventSource|innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(|new Function/, f);
});

test('dark mode: every light token is redefined for dark, both ways', () => {
  const css = read('css/site.css');
  const block = (sel) => {
    const i = css.indexOf(sel);
    assert.ok(i >= 0, sel);
    const start = css.indexOf('{', i);
    let depth = 0;
    for (let j = start; j < css.length; j += 1) {
      if (css[j] === '{') depth += 1;
      if (css[j] === '}' && --depth === 0) return css.slice(start, j);
    }
    return '';
  };
  const vars = (s) => new Set([...s.matchAll(/(--[a-z-]+)\s*:/g)].map((m) => m[1]));
  const light = vars(block(':root {'));
  for (const sel of [':root:not([data-theme="light"])', ':root[data-theme="dark"]']) {
    const dark = vars(block(sel));
    assert.deepEqual([...light].filter((v) => !dark.has(v)), [], sel);
  }
});
