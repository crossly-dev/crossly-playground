// Browser smoke test of the built site (CI only): serves the folder, drives every tool in
// Chromium at phone and desktop width in light and dark, fails on console errors (including CSP
// violations), horizontal scroll, or serious/critical axe accessibility violations.
//
//   node e2e/smoke.mjs _site
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname, join, normalize, resolve } from 'node:path';
import { chromium } from 'playwright';
import { AxeBuilder } from '@axe-core/playwright';

const dir = resolve(process.argv[2] ?? '_site');
const TYPES = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.json': 'application/json', '.png': 'image/png' };
const server = createServer(async (req, res) => {
  const path = normalize(decodeURIComponent(new URL(req.url, 'http://x').pathname)).replace(/^([/\\])+/, '');
  const file = join(dir, path === '' || path.endsWith('/') ? `${path}index.html` : path);
  if (!file.startsWith(dir)) return res.writeHead(403).end();
  try {
    const body = await readFile(file);
    res.writeHead(200, { 'content-type': TYPES[extname(file)] ?? 'application/octet-stream' }).end(body);
  } catch {
    res.writeHead(404).end('not found');
  }
});
await new Promise((r) => server.listen(0, '127.0.0.1', r));
const base = `http://127.0.0.1:${server.address().port}/`;

const PAT = 'crossly_pat_test_a3b1c2d4_8x7yqo2nf3kl9d1mv6jr8b0teucp4hs2';
const failures = [];
const check = (cond, msg) => {
  if (!cond) failures.push(msg);
};

const browser = await chromium.launch();
for (const [name, opts] of [
  ['phone light', { viewport: { width: 375, height: 740 }, colorScheme: 'light', isMobile: true, hasTouch: true }],
  ['phone dark', { viewport: { width: 375, height: 740 }, colorScheme: 'dark', isMobile: true, hasTouch: true }],
  ['desktop light', { viewport: { width: 1280, height: 900 }, colorScheme: 'light' }],
  ['desktop dark', { viewport: { width: 1280, height: 900 }, colorScheme: 'dark' }],
]) {
  const ctx = await browser.newContext(opts);
  await ctx.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: base.slice(0, -1) });
  const page = await ctx.newPage();
  const errors = [];
  const requests = [];
  page.on('console', (m) => m.type() === 'error' && errors.push(m.text()));
  page.on('pageerror', (e) => errors.push(String(e)));
  page.on('request', (r) => requests.push(r.url()));
  await page.goto(base, { waitUntil: 'networkidle' });
  const tag = `[${name}]`;

  await page.waitForFunction(() => !document.getElementById('rc-schema').textContent.startsWith('Loading'));
  const schemaNote = await page.textContent('#rc-schema');
  console.log(`${tag} schema: ${schemaNote}`);

  // verify: example is valid, a tampered body is not
  await page.click('#wh-example');
  await page.click('#wh-verify');
  await page.waitForSelector('#wh-result .verdict');
  check((await page.getAttribute('#wh-result .verdict', 'class')).includes('ok'), `${tag} signed example should verify`);
  await page.fill('#wh-body', (await page.inputValue('#wh-body')).replace('ord_demo', 'ord_dem0'));
  await page.click('#wh-verify');
  check((await page.textContent('#wh-result')).includes('bad signature'), `${tag} tampered body should be a bad signature`);

  // sign
  await page.fill('#sg-secret', 'whsec_test');
  await page.fill('#sg-t', '1700000000');
  await page.click('#sg-run');
  check(/^t=1700000000,v1=[0-9a-f]{64}$/.test((await page.textContent('#sg-header-out')).trim()), `${tag} signature generator output`);

  // token
  await page.fill('#tk-input', PAT);
  check((await page.textContent('#tk-result')).includes('Personal access token'), `${tag} token inspector identifies a PAT`);
  check((await page.textContent('#tk-result')).includes('sandbox'), `${tag} token inspector names the sandbox for a test PAT`);

  // recipe
  await page.click('#rc-example');
  await page.click('#rc-validate');
  await page.waitForSelector('#rc-result .verdict');
  check((await page.textContent('#rc-result')).includes('Valid recipe'), `${tag} example recipe is valid`);
  await page.fill('#rc-input', '{"schemaVersion":1,"name":"x","trigger":{"type":"listing.sol"},"action":{"type":"inbox.send_thank_you"}}');
  await page.click('#rc-validate');
  check((await page.textContent('#rc-result')).includes('did you mean "listing.sold"'), `${tag} recipe typo suggestion`);

  // oauth
  await page.fill('#oa-client', 'app_test');
  await page.fill('#oa-redirect', 'https://app.example/callback');
  await page.fill('#oa-filter', 'listings:read');
  await page.check('#oa-seller input[value="listings:read"]');
  await page.click('#oa-generate');
  const url = (await page.textContent('#oa-url-out')).trim();
  check(url.startsWith('https://crossly.net/atlas/oauth2/authorize?'), `${tag} authorize URL`);
  check(new URL(url).searchParams.get('scope') === 'openid listings:read offline_access', `${tag} scope param: ${url}`);

  // layout + theme
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  check(overflow <= 0, `${tag} horizontal scroll of ${overflow}px`);
  const bg = await page.evaluate(() => getComputedStyle(document.body).backgroundColor);
  const dark = opts.colorScheme === 'dark';
  const lum = bg.match(/\d+/g).slice(0, 3).reduce((a, b) => a + Number(b), 0) / 3;
  check(dark ? lum < 80 : lum > 200, `${tag} body background ${bg}`);

  // nothing but this origin and the schema on crossly.net
  const foreign = requests.filter((u) => !u.startsWith(base) && u !== 'https://crossly.net/schemas/automation-recipe-v1.json');
  check(foreign.length === 0, `${tag} unexpected requests: ${foreign.join(', ')}`);

  const axe = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  for (const v of axe.violations.filter((x) => ['serious', 'critical'].includes(x.impact))) {
    failures.push(`${tag} axe ${v.id} (${v.impact}): ${v.help} — ${v.nodes.slice(0, 3).map((n) => n.target.join(' ')).join('; ')}`);
  }
  // If the live schema is unreachable the browser logs the failed request itself; the page then
  // falls back to its bundled copy, which is what the schema note above reports.
  const schemaDown = schemaNote.startsWith('Could not load the live schema');
  const real = errors.filter((m) => !(schemaDown && (m.includes('automation-recipe-v1.json') || m.includes('Failed to load resource'))));
  if (schemaDown) console.log(`::warning::${tag} live schema unavailable; tested with the bundled copy`);
  check(real.length === 0, `${tag} console errors: ${real.join(' | ')}`);
  await page.screenshot({ path: `screenshot-${name.replace(' ', '-')}.png`, fullPage: false });
  await ctx.close();
  console.log(`${tag} done`);
}
await browser.close();
server.close();

if (failures.length) {
  console.error(`\n${failures.length} failure(s):\n  ${failures.join('\n  ')}`);
  process.exit(1);
}
console.log('\nOK: every tool works in Chromium at phone and desktop width, light and dark, with no serious axe violations.');
