// The page's recipe validator (js/recipe.js) must agree with Ajv, a full draft 2020-12
// implementation, on every input: generated valid instances for every trigger, condition and
// action, mutations of each, and every recipe in crossly-dev/crossly-recipes when RECIPES_DIR
// points at a checkout of it. ONLINE=1 also checks the bundled schema against the live one.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import Ajv2020 from 'ajv/dist/2020.js';
import { validate, validateDocument, assertSupportedSchema, SCHEMA_URL, EXAMPLE_RECIPE } from '../js/recipe.js';

const schema = JSON.parse(readFileSync(new URL('../schema/automation-recipe-v1.json', import.meta.url), 'utf8'));
const ajv = new Ajv2020({ allErrors: true, strict: false });
const ajvValidate = ajv.compile(schema);

function agree(instance, label) {
  const ours = validate(schema, instance);
  const theirs = ajvValidate(instance);
  assert.equal(ours.length === 0, theirs, `${label}: playground says ${ours.length ? JSON.stringify(ours) : 'valid'}, Ajv says ${theirs ? 'valid' : JSON.stringify(ajvValidate.errors)}`);
  return theirs;
}

// Smallest instance satisfying a (sub)schema: required properties only, with plain values.
function minimal(s) {
  if (Object.hasOwn(s, 'const')) return s.const;
  if (s.enum) return s.enum[0];
  if (s.oneOf) return minimal(s.oneOf[0]);
  switch (s.type) {
    case 'object': {
      const o = {};
      for (const k of s.required ?? []) o[k] = minimal(s.properties[k]);
      return o;
    }
    case 'array':
      return [];
    case 'string':
      return 'x'.repeat(Math.max(1, s.minLength ?? 1));
    case 'integer':
      return 1;
    case 'number':
      return 1.5;
    case 'boolean':
      return true;
    default:
      return null;
  }
}

// Every value a property could take, for exercising optional properties too.
function full(s) {
  if (Object.hasOwn(s, 'const')) return s.const;
  if (s.enum) return s.enum[s.enum.length - 1];
  if (s.oneOf) return full(s.oneOf[s.oneOf.length - 1]);
  if (s.type === 'object') return Object.fromEntries(Object.entries(s.properties ?? {}).map(([k, v]) => [k, full(v)]));
  if (s.type === 'array') return s.items ? [full(s.items)] : [];
  return minimal(s);
}

const base = () => ({
  schemaVersion: 1,
  name: 'test',
  trigger: minimal(schema.properties.trigger),
  action: minimal(schema.properties.action),
});

test('the schema only uses keywords the validator implements', () => {
  assert.doesNotThrow(() => assertSupportedSchema(schema));
  assert.throws(() => assertSupportedSchema({ type: 'object', patternProperties: {} }), /patternProperties/);
});

test('the example recipe is valid', () => {
  assert.equal(agree(EXAMPLE_RECIPE, 'example'), true);
});

for (const slot of ['trigger', 'condition', 'action']) {
  const branches = schema.properties[slot].oneOf;
  test(`${slot}: every type, minimal and fully populated, and mutations, agree with Ajv`, () => {
    assert.ok(branches.length > 0);
    for (const b of branches) {
      const type = b.properties.type.const;
      for (const [label, value] of [
        ['minimal', minimal(b)],
        ['full', full(b)],
      ]) {
        const r = { ...base(), [slot]: value };
        assert.equal(agree(r, `${type} ${label}`), true, `${type} ${label} should be valid`);
      }
      // mutations
      agree({ ...base(), [slot]: { ...full(b), extra: 1 } }, `${type} extra property`);
      agree({ ...base(), [slot]: { type: `${type}x` } }, `${type} unknown type`);
      const cfg = b.properties.config;
      if (cfg) {
        agree({ ...base(), [slot]: { type, config: { ...full(cfg), bogus: true } } }, `${type} bogus config key`);
        agree({ ...base(), [slot]: { type, config: 'nope' } }, `${type} config wrong type`);
        for (const req of cfg.required ?? []) {
          const c = full(cfg);
          delete c[req];
          agree({ ...base(), [slot]: { type, config: c } }, `${type} missing config.${req}`);
          agree({ ...base(), [slot]: { type, config: { ...full(cfg), [req]: [] } } }, `${type} config.${req} wrong type`);
        }
        for (const [k, p] of Object.entries(cfg.properties ?? {})) {
          if (p.type === 'integer') agree({ ...base(), [slot]: { type, config: { ...full(cfg), [k]: 1.5 } } }, `${type} config.${k} non-integer`);
          if (p.enum) agree({ ...base(), [slot]: { type, config: { ...full(cfg), [k]: '__nope__' } } }, `${type} config.${k} outside enum`);
        }
      }
    }
  });
}

test('top-level mutations agree with Ajv', () => {
  const cases = {
    'no name': (() => { const r = base(); delete r.name; return r; })(),
    'empty name': { ...base(), name: '' },
    'name of 200': { ...base(), name: 'n'.repeat(200) },
    'name of 201': { ...base(), name: 'n'.repeat(201) },
    'name of 200 astral chars': { ...base(), name: '😀'.repeat(200) },
    'schemaVersion 2': { ...base(), schemaVersion: 2 },
    'schemaVersion "1"': { ...base(), schemaVersion: '1' },
    'schemaVersion 1.0': { ...base(), schemaVersion: 1.0 },
    'extra top-level key': { ...base(), enabled: true },
    'with $schema': { ...base(), $schema: SCHEMA_URL },
    'platforms ok': { ...base(), platforms: full(schema.properties.platforms ?? { type: 'array' }) },
    'platforms wrong type': { ...base(), platforms: 'ebay' },
    'array instead of object': [base()],
    null: null,
    'a string': 'recipe',
  };
  for (const [label, value] of Object.entries(cases)) agree(value, label);
});

test('errors point at the problem', () => {
  const r = validateDocument(schema, JSON.stringify({ ...base(), trigger: { type: 'listing.sol' } }));
  assert.equal(r.ok, false);
  assert.ok(r.recipes[0].errors.some((e) => e.path === '/trigger/type' && /did you mean "listing.sold"/.test(e.message)));
  const j = validateDocument(schema, '{"name": "x",}');
  assert.equal(j.kind, 'invalid');
  assert.match(j.error, /line 1/);
});

test('bundles', () => {
  const ok = validateDocument(schema, JSON.stringify({ schemaVersion: 1, recipes: [base(), base()] }));
  assert.equal(ok.kind, 'bundle');
  assert.equal(ok.ok, true);
  assert.equal(ok.recipes.length, 2);
  const bad = validateDocument(schema, JSON.stringify({ schemaVersion: 1, recipes: [base(), { ...base(), name: '' }] }));
  assert.equal(bad.ok, false);
  assert.equal(bad.recipes[1].errors[0].path, '/recipes/1/name');
  assert.equal(validateDocument(schema, JSON.stringify({ schemaVersion: 1, recipes: [] })).ok, false);
});

function* jsonFiles(dir) {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) yield* jsonFiles(p);
    else if (name.endsWith('.json')) yield p;
  }
}

const RECIPES_DIR = process.env.RECIPES_DIR;
test('every recipe in crossly-dev/crossly-recipes', { skip: !(RECIPES_DIR && existsSync(join(RECIPES_DIR, 'recipes'))) && 'set RECIPES_DIR to a checkout' }, () => {
  let n = 0;
  for (const file of jsonFiles(join(RECIPES_DIR, 'recipes'))) {
    const doc = JSON.parse(readFileSync(file, 'utf8'));
    const items = Array.isArray(doc.recipes) ? doc.recipes : [doc];
    for (const r of items) {
      agree(r, file);
      n += 1;
    }
    // Agreement with Ajv is the contract here. A recipe both call invalid is a problem in the
    // corpus (or a stale schema), reported as a warning so it is visible without blocking this repo.
    for (const r of validateDocument(schema, readFileSync(file, 'utf8')).recipes) {
      for (const e of r.errors) console.log(`::warning file=${file}::${r.name ?? 'recipe'}: ${e.path} ${e.message}`);
    }
  }
  assert.ok(n > 0, 'no recipes found');
});

test('the bundled schema matches the live one', { skip: process.env.ONLINE !== '1' && 'set ONLINE=1' }, async (t) => {
  const res = await fetch(SCHEMA_URL);
  if (res.status !== 200) {
    // The page falls back to the bundled copy, so an unreachable live schema is a warning, not a failure.
    console.log(`::warning::${SCHEMA_URL} answered HTTP ${res.status}; the page is using its bundled copy`);
    t.skip(`live schema unavailable (HTTP ${res.status})`);
    return;
  }
  assert.equal(res.headers.get('access-control-allow-origin'), '*', 'the page fetches the schema cross-origin');
  assert.deepEqual(await res.json(), schema, 'schema/automation-recipe-v1.json is stale: copy the live schema in');
});
