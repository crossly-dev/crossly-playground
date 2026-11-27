// Wires the page to the tool modules. All DOM output is built with textContent: nothing pasted
// into the page is ever interpreted as HTML. Nothing pasted is sent over the network.
import { verifyWebhook, signWebhook, DEFAULT_TOLERANCE_SECONDS } from './webhook.js';
import { inspectToken, SURFACE } from './tokens.js';
import { validateDocument, assertSupportedSchema, SCHEMA_URL, EXAMPLE_RECIPE } from './recipe.js';
import { createCodeVerifier, codeChallengeS256, createState, buildAuthorizeUrl, tokenExchangeCurl } from './pkce.js';
import { SELLER_SCOPES, BUYER_SCOPES } from './scopes.js';

const $ = (id) => document.getElementById(id);

function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? '' : String(v));
  }
  for (const c of children.flat()) if (c !== null && c !== undefined && c !== false) el.append(c instanceof Node ? c : String(c));
  return el;
}

function show(target, ...nodes) {
  target.replaceChildren(...nodes);
}

function verdict(kind, title, paragraphs = [], list = []) {
  return h(
    'div',
    { class: `verdict ${kind}` },
    h('span', { class: 'title' }, title),
    ...paragraphs.map((p) => h('p', {}, p)),
    list.length ? h('ul', {}, ...list.map((li) => h('li', {}, li))) : null,
  );
}

function kv(pairs) {
  return h('dl', { class: 'kv' }, ...pairs.filter(([, v]) => v !== undefined && v !== '').flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, String(v))]));
}

function output(label, text, id) {
  const pre = h('pre', { class: 'block', id }, text);
  const btn = h('button', { type: 'button', class: 'ghost small', 'aria-label': `Copy ${label}` }, 'Copy');
  btn.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(text);
      btn.textContent = 'Copied';
    } catch {
      btn.textContent = 'Select and copy';
    }
    setTimeout(() => (btn.textContent = 'Copy'), 1500);
  });
  return h('div', { class: 'out' }, h('div', { class: 'out-head' }, h('span', {}, label), btn), pre);
}

const intOrUndefined = (v) => (v.trim() === '' ? undefined : Number.parseInt(v, 10));
const now = () => Math.floor(Date.now() / 1000);

// ---- theme ---------------------------------------------------------------------------------
const THEMES = ['system', 'light', 'dark'];
function applyTheme(t) {
  if (t === 'system') document.documentElement.removeAttribute('data-theme');
  else document.documentElement.setAttribute('data-theme', t);
  $('theme-toggle').textContent = `Theme: ${t}`;
  $('theme-toggle').setAttribute('aria-pressed', String(t !== 'system'));
}
let theme = 'system';
try {
  theme = THEMES.includes(localStorage.getItem('theme')) ? localStorage.getItem('theme') : 'system';
} catch {}
applyTheme(theme);
$('theme-toggle').addEventListener('click', () => {
  theme = THEMES[(THEMES.indexOf(theme) + 1) % THEMES.length];
  applyTheme(theme);
  try {
    localStorage.setItem('theme', theme);
  } catch {}
});

// ---- show/hide secrets ---------------------------------------------------------------------
for (const btn of document.querySelectorAll('[data-reveal]')) {
  btn.addEventListener('click', () => {
    const input = $(btn.dataset.reveal);
    const reveal = input.type === 'password';
    input.type = reveal ? 'text' : 'password';
    btn.textContent = reveal ? 'Hide' : 'Show';
    btn.setAttribute('aria-pressed', String(reveal));
  });
}

// ---- verify --------------------------------------------------------------------------------
const REASON_TITLE = {
  ok: 'Valid delivery',
  malformed_header: 'Rejected: malformed header',
  bad_signature: 'Rejected: bad signature',
  timestamp_out_of_tolerance: 'Rejected: timestamp out of tolerance',
  missing_secret: 'Rejected: missing secret',
  no_crypto: 'Cannot verify: no Web Crypto',
};

$('wh-verify').addEventListener('click', async () => {
  const tol = intOrUndefined($('wh-tolerance').value);
  const r = await verifyWebhook($('wh-body').value, $('wh-header').value.trim().replace(/^crossly-signature:\s*/i, ''), $('wh-secret').value, {
    toleranceSeconds: Number.isFinite(tol) ? tol : DEFAULT_TOLERANCE_SECONDS,
    nowSeconds: intOrUndefined($('wh-now').value),
  });
  const details = kv([
    ['reason', r.reason],
    ['t', r.t !== undefined ? `${r.t} (${new Date(r.t * 1000).toISOString()})` : undefined],
    ['age', r.ageSeconds !== undefined ? `${r.ageSeconds} s` : undefined],
    ['received v1', r.received],
    ['expected v1', r.expected],
    ['event', r.event && typeof r.event === 'object' ? [r.event.type, r.event.id].filter(Boolean).join(' · ') : undefined],
  ]);
  const box = verdict(r.ok ? 'ok' : 'bad', REASON_TITLE[r.reason] ?? r.reason, [r.message], r.hints);
  box.append(details);
  show($('wh-result'), box);
});

const DEMO_SECRET = 'demo-secret-not-a-real-one';
const demoBody = (t) =>
  JSON.stringify({ id: 'evt_demo_0001', type: 'order.created', created: t, data: { orderId: 'ord_demo', platform: 'ebay' } });

$('wh-example').addEventListener('click', async () => {
  const t = now();
  const body = demoBody(t);
  $('wh-body').value = body;
  $('wh-secret').value = DEMO_SECRET;
  $('wh-header').value = await signWebhook(body, DEMO_SECRET, t);
  $('wh-now').value = '';
  show($('wh-result'), verdict('warn', 'Example loaded', ['A made-up body signed just now with a demo secret. Press Verify, then change one character of the body and verify again.']));
});

// ---- sign ----------------------------------------------------------------------------------
$('sg-body').value = demoBody(now());
const shq = (s) => `'${String(s).replace(/'/g, `'\\''`)}'`;

$('sg-run').addEventListener('click', async () => {
  const body = $('sg-body').value;
  const secret = $('sg-secret').value;
  const t = intOrUndefined($('sg-t').value) ?? now();
  if (!secret) return show($('sg-result'), verdict('bad', 'A signing secret is required.'));
  if (!Number.isInteger(t)) return show($('sg-result'), verdict('bad', 't must be whole unix seconds.'));
  const header = await signWebhook(body, secret, t);
  let type = '';
  try {
    type = JSON.parse(body)?.type ?? '';
  } catch {}
  const url = $('sg-url').value.trim() || 'http://localhost:3000/webhooks/crossly';
  const curl = [
    `curl -X POST ${shq(url)}`,
    `  -H 'Content-Type: application/json'`,
    `  -H ${shq(`Crossly-Signature: ${header}`)}`,
    type ? `  -H ${shq(`Crossly-Event: ${type}`)}` : null,
    `  --data-raw ${shq(body)}`,
  ]
    .filter(Boolean)
    .join(' \\\n');
  show(
    $('sg-result'),
    output('Crossly-Signature', header, 'sg-header-out'),
    output('curl', curl, 'sg-curl-out'),
    h('p', { class: 'help' }, '--data-raw sends the body byte for byte; your receiver must verify those exact bytes. A signature older than the tolerance (300 s by default) is rejected, so re-sign before replaying.'),
  );
});

// ---- token ---------------------------------------------------------------------------------
const SURFACE_TEXT = {
  [SURFACE.server]: ['bad', 'Server-side only'],
  [SURFACE.public]: ['ok', 'Safe in frontend code'],
  [SURFACE.none]: ['warn', 'Not usable'],
};
function renderToken() {
  const value = $('tk-input').value;
  if (!value.trim()) return show($('tk-result'));
  const r = inspectToken(value);
  const [cls, where] = SURFACE_TEXT[r.surface] ?? ['warn', ''];
  const box = verdict(r.kind === 'unknown' ? 'warn' : cls, `${r.label}${where && r.kind !== 'unknown' ? ` · ${where}` : ''}`, [r.usedFor, r.envNote].filter(Boolean), [...r.warnings, ...r.notes]);
  const pairs = [
    ['environment', r.env],
    ['API base', r.apiBase],
    ['public id', r.prefix],
  ];
  if (r.claims) {
    for (const [k, v] of Object.entries(r.claims)) if (v !== undefined) pairs.push([k, Array.isArray(v) ? v.join(', ') : v]);
    if (r.scopes?.length) pairs.push(['scopes', r.scopes.join(' ')]);
  }
  box.append(kv(pairs));
  show($('tk-result'), box);
}
$('tk-input').addEventListener('input', renderToken);
$('tk-clear').addEventListener('click', () => {
  $('tk-input').value = '';
  renderToken();
  $('tk-input').focus();
});

// ---- recipe --------------------------------------------------------------------------------
let schema = null;
async function loadSchema() {
  const note = $('rc-schema');
  try {
    const res = await fetch(SCHEMA_URL, { mode: 'cors', credentials: 'omit', cache: 'no-cache' });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const live = await res.json();
    assertSupportedSchema(live);
    schema = live;
    note.textContent = 'Using the live schema from crossly.net.';
  } catch (e) {
    const res = await fetch('schema/automation-recipe-v1.json');
    schema = await res.json();
    note.textContent = `Could not load the live schema (${e.message}); using the copy bundled with this page.`;
  }
}
const schemaReady = loadSchema();

$('rc-example').addEventListener('click', () => {
  $('rc-input').value = JSON.stringify(EXAMPLE_RECIPE, null, 2);
  show($('rc-result'));
});
$('rc-validate').addEventListener('click', async () => {
  await schemaReady;
  const text = $('rc-input').value;
  if (!text.trim()) return show($('rc-result'), verdict('warn', 'Paste a recipe first, or load the example.'));
  const r = validateDocument(schema, text);
  if (r.error) return show($('rc-result'), verdict('bad', 'Not JSON', [r.error]));
  const nodes = [];
  const bad = r.recipes.filter((x) => x.errors.length);
  const count = r.recipes.filter((x) => x.index !== null || r.kind === 'recipe').length;
  nodes.push(
    r.ok
      ? verdict('ok', r.kind === 'bundle' ? `Valid bundle of ${count} recipe${count === 1 ? '' : 's'}` : 'Valid recipe', r.kind === 'recipe' ? [`${r.recipes[0].trigger} → ${r.recipes[0].action}`] : [])
      : verdict('bad', ((n) => `${n} problem${n === 1 ? '' : 's'}`)(bad.reduce((n, x) => n + x.errors.length, 0))),
  );
  for (const x of bad) {
    const where = x.index === null ? (r.kind === 'bundle' ? 'Bundle' : x.name ? `“${x.name}”` : 'Recipe') : `Recipe ${x.index}${x.name ? ` “${x.name}”` : ''}`;
    nodes.push(h('h3', {}, where), h('ul', { class: 'errors' }, ...x.errors.map((e) => h('li', {}, h('code', {}, e.path || '(root)'), ' ', e.message))));
  }
  show($('rc-result'), ...nodes);
});

// ---- oauth ---------------------------------------------------------------------------------
function scopeItems(list, target) {
  target.replaceChildren(
    ...list.map(([scope, name]) =>
      h('li', { 'data-scope': `${scope} ${name}`.toLowerCase() }, h('label', {}, h('input', { type: 'checkbox', value: scope, name: 'scope' }), h('div', {}, h('code', {}, scope), h('span', {}, name)))),
    ),
  );
}
scopeItems(SELLER_SCOPES, $('oa-seller'));
scopeItems(BUYER_SCOPES, $('oa-buyer'));
$('oa-filter').addEventListener('input', () => {
  const q = $('oa-filter').value.trim().toLowerCase();
  for (const li of document.querySelectorAll('.scope-list li')) li.hidden = q !== '' && !li.dataset.scope.includes(q);
});

$('oa-generate').addEventListener('click', async () => {
  const scopes = [...document.querySelectorAll('.scope-list input:checked')].map((i) => i.value);
  const verifier = createCodeVerifier();
  const challenge = await codeChallengeS256(verifier);
  const state = createState();
  const clientId = $('oa-client').value.trim();
  const redirectUri = $('oa-redirect').value.trim();
  const r = buildAuthorizeUrl({ clientId, redirectUri, scopes, state, codeChallenge: challenge, offlineAccess: $('oa-offline').checked });
  const nodes = [];
  if (r.problems.length) nodes.push(verdict('bad', 'Not ready yet', [], r.problems));
  if (r.warnings.length) nodes.push(verdict('warn', 'Check this', [], r.warnings));
  nodes.push(output('code_verifier (keep it secret, server-side or in session storage until the callback)', verifier, 'oa-verifier-out'));
  nodes.push(output('code_challenge (S256)', challenge, 'oa-challenge-out'));
  nodes.push(output('state (compare it on the callback)', state, 'oa-state-out'));
  nodes.push(output('Authorize URL', r.url, 'oa-url-out'));
  if (!r.problems.length) nodes.push(h('p', {}, h('a', { href: r.url, target: '_blank', rel: 'noopener noreferrer' }, 'Open the consent screen in a new tab')));
  nodes.push(output('Then exchange the code', tokenExchangeCurl({ clientId, redirectUri, codeVerifier: verifier, confidential: $('oa-confidential').checked }), 'oa-curl-out'));
  nodes.push(
    h(
      'p',
      { class: 'help' },
      'The answer is { access_token, token_type, expires_in, refresh_token, scope }. The access token is a JWT for https://crossly.net/api/v1 that lives 8 hours; refresh tokens rotate, so store the new one on every refresh.',
    ),
  );
  show($('oa-result'), ...nodes);
});

// ---- nav highlight -------------------------------------------------------------------------
const links = [...document.querySelectorAll('.tabs a')];
const observer = new IntersectionObserver(
  (entries) => {
    for (const e of entries) {
      if (!e.isIntersecting) continue;
      for (const a of links) a.setAttribute('aria-current', String(a.getAttribute('href') === `#${e.target.id}`));
    }
  },
  { rootMargin: '-40% 0px -55% 0px' },
);
for (const s of document.querySelectorAll('main section')) observer.observe(s);
