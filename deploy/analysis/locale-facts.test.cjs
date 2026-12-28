// SPDX-License-Identifier: Apache-2.0
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { analyzePair, MAX_OUTPUT_BYTES } = require('./locale-facts.cjs');

function fixture(t, left, right) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'ocr-locale-facts-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.writeFileSync(path.join(root, 'en.ts'), left);
  fs.writeFileSync(path.join(root, 'fr.ts'), right);
  return root;
}

test('static exported maps report exact key and interpolation facts without values', t => {
  const root = fixture(t,
    "export const english = { 'a.b': 'PRIVATE {name} {name}', nested: { ok: 'yes' }, only: 'left' } as const",
    "export default ({ 'a.b': 'SECRET {name}', nested: { ok: `oui` }, autre: 'right' })");
  const report = analyzePair('en.ts', 'fr.ts', root);
  assert.equal(report.complete, true);
  assert.deepEqual(report.summary, { duplicate_keys: 0, key_differences: 2, placeholder_differences: 1 });
  const mismatch = report.facts.find(f => f.kind === 'placeholder_difference');
  assert.deepEqual(mismatch.key, ['a.b']);
  assert.deepEqual(mismatch.left.tokens, [{ name: 'name', count: 2 }]);
  assert.deepEqual(mismatch.right.tokens, [{ name: 'name', count: 1 }]);
  assert.equal(mismatch.left.location.line, 1);
  assert.equal(mismatch.left.location.column, 26);
  assert.equal(report.inputs[0].key_count, 3);
  assert.doesNotMatch(JSON.stringify(report), /PRIVATE|SECRET|yes|oui/);
  assert.equal(report.inputs[0].sha256.length, 64);
});

test('decoded duplicate keys retain both literal locations and invalidate parity', t => {
  const root = fixture(t, "export const en = {\n 'a': 'one',\n '\\u0061': 'two', nested: { a: 'fine' }\n} as const",
    "export const fr = { a: 'un' } as const");
  const report = analyzePair('en.ts', 'fr.ts', root);
  assert.equal(report.complete, false);
  assert.equal(report.comparison, 'not_performed_incomplete_input');
  assert.equal(report.summary.duplicate_keys, 1);
  assert.deepEqual(report.facts[0].key, ['a']);
  assert.equal(report.facts[0].first.line, 2);
  assert.equal(report.facts[0].duplicate.line, 3);
  assert.equal(report.facts[0].duplicate.column, 2);
});

test('nested paths do not conflate dotted keys or repeated names in different scopes', t => {
  const root = fixture(t, "export const en = { 'a.b': 'x', a: { b: 'y' }, c: { b: 'z' } }",
    "export const fr = { 'a.b': 'x', a: { b: 'y' }, c: { b: 'z' } }");
  const report = analyzePair('en.ts', 'fr.ts', root);
  assert.equal(report.complete, true);
  assert.equal(report.inputs[0].key_count, 3);
  assert.deepEqual(report.facts, []);
});

test('erased type imports and satisfies wrappers preserve literal maps without loading modules', t => {
  const root = fixture(t,
    "import type { Catalog } from './payload.cjs'; export const identityEnglish = ({ a: 'Hello {name}' } as const) satisfies Catalog",
    "import type { Catalog } from './missing-types'; export const identityFrench = ({ a: 'Salut {name}' } satisfies Catalog) as const");
  fs.writeFileSync(path.join(root, 'payload.cjs'), "require('node:fs').writeFileSync(__dirname + '/EXECUTED', 'bad')");
  const report = analyzePair('en.ts', 'fr.ts', root);
  assert.equal(report.complete, true);
  assert.equal(report.inputs[0].export_name, 'identityEnglish');
  assert.equal(report.inputs[1].export_name, 'identityFrench');
  assert.deepEqual(report.facts, []);
  assert.equal(fs.existsSync(path.join(root, 'EXECUTED')), false);
});

test('explicit export pairs select only exact names and disclose their limited scope', t => {
  const root = fixture(t,
    "export const unusedEnglish = { ignore: 'x' }; export const workspaceEnglish = { selected: '{count}' } as const satisfies Record<string, string>",
    "export const workspaceFrench = { selected: '{count}', extra: 'y' } as const; export const unusedFrench = { different: 'z' }");
  const ambiguous = analyzePair('en.ts', 'fr.ts', root);
  assert.equal(ambiguous.complete, false);
  assert.equal(ambiguous.comparison, 'not_performed_incomplete_input');
  const report = analyzePair('en.ts', 'fr.ts', root, ['workspaceEnglish', 'workspaceFrench']);
  assert.equal(report.complete, true);
  assert.equal(report.scope, 'explicit_pair_selected_exports');
  assert.deepEqual(report.selected_exports, ['workspaceEnglish', 'workspaceFrench']);
  assert.deepEqual(report.pair, ['en.ts', 'fr.ts']);
  assert.deepEqual(report.inputs.map(input => input.export_name), ['workspaceEnglish', 'workspaceFrench']);
  assert.deepEqual(report.inputs.map(input => input.unselected_export_count), [1, 1]);
  assert.deepEqual(report.facts.map(fact => fact.key), [['extra']]);
  const missing = analyzePair('en.ts', 'fr.ts', root, ['workspaceEnglish', 'workspaceEnglish']);
  assert.equal(missing.complete, false);
  assert.ok(missing.inputs[1].unsupported.some(item => item.code === 'selected_export_missing'));
  assert.throws(() => analyzePair('en.ts', 'fr.ts', root, ['workspaceEnglish']), { code: 'invalid_export_pair' });
  fs.appendFileSync(path.join(root, 'en.ts'), "; export const workspaceEnglish = { collision: 'x' }");
  const duplicate = analyzePair('en.ts', 'fr.ts', root, ['workspaceEnglish', 'workspaceFrench']);
  assert.equal(duplicate.complete, false);
  assert.ok(duplicate.inputs[0].unsupported.some(item => item.code === 'selected_export_ambiguous'));
});

test('selected dynamic values and runtime imports remain unsupported and are not executed', t => {
  const root = fixture(t,
    "export const en = { a: import('./payload.cjs') } satisfies Record<string, unknown>",
    "export const fr = { a: 'x' }");
  fs.writeFileSync(path.join(root, 'payload.cjs'), "require('node:fs').writeFileSync(__dirname + '/EXECUTED', 'bad')");
  const dynamic = analyzePair('en.ts', 'fr.ts', root, ['en', 'fr']);
  assert.equal(dynamic.complete, false);
  assert.ok(dynamic.inputs[0].unsupported.some(item => item.code === 'non_static_string_value'));
  fs.writeFileSync(path.join(root, 'en.ts'), "import { type Catalog } from './payload.cjs'; export const en = { a: 'x' } satisfies Catalog");
  const runtime = analyzePair('en.ts', 'fr.ts', root, ['en', 'fr']);
  assert.equal(runtime.complete, false);
  assert.ok(runtime.inputs[0].unsupported.some(item => item.code === 'unsupported_statement'));
  assert.equal(fs.existsSync(path.join(root, 'EXECUTED')), false);
});

test('CLI accepts either two paths or two paths and both explicit export names', t => {
  const root = fixture(t,
    "export const first = { a: 'x' }; export const en = { b: 'y' }",
    "export const fr = { b: 'z' }; export const other = { c: 'x' }");
  const script = path.join(__dirname, 'locale-facts.cjs');
  const result = spawnSync(process.execPath, [script, 'en.ts', 'fr.ts', 'en', 'fr'], { cwd: root, encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr);
  assert.equal(JSON.parse(result.stdout).complete, true);
  assert.deepEqual(JSON.parse(result.stdout).selected_exports, ['en', 'fr']);
  const partial = spawnSync(process.execPath, [script, 'en.ts', 'fr.ts', 'en'], { cwd: root, encoding: 'utf8' });
  assert.equal(partial.status, 64);
});

test('unsupported syntax and interpolation are explicit and never execute project imports', t => {
  const cases = [
    "import './payload.cjs'; export const en = { a: 'x' }",
    "export const en = { a: import('./payload.cjs') }",
    "export const en = { ...other, a: 'x' }",
    "export const en = { ['a']: 'x' }",
    "export const en = { a: `hello ${run()}` }",
    "export const en = { a: '{count, plural, one {item}}' }",
    "const en = { a: 'x' }; export default en",
    "export const a = { x: 'x' }; export const b = { y: 'y' }",
    "export const en = { a: 'unterminated }",
  ];
  const root = fixture(t, '', "export const fr = { a: 'x' }");
  fs.writeFileSync(path.join(root, 'payload.cjs'), "require('node:fs').writeFileSync(__dirname + '/EXECUTED', 'bad')");
  for (const source of cases) {
    fs.writeFileSync(path.join(root, 'en.ts'), source);
    const report = analyzePair('en.ts', 'fr.ts', root);
    assert.equal(report.complete, false, source);
    assert.ok(report.inputs[0].unsupported_count > 0, source);
    assert.equal(report.comparison, 'not_performed_incomplete_input');
  }
  assert.equal(fs.existsSync(path.join(root, 'EXECUTED')), false);
});

test('unsafe paths, symlinks, unsupported extensions and invalid UTF8 are rejected', t => {
  const root = fixture(t, "export const en = { a: 'x' }", "export const fr = { a: 'x' }");
  for (const bad of ['../en.ts', '/en.ts', 'C:/en.ts', 'a\\en.ts', '.git/en.ts', 'en.json']) {
    assert.throws(() => analyzePair(bad, 'fr.ts', root), { code: 'unsafe_source_path' });
  }
  fs.symlinkSync('en.ts', path.join(root, 'link.ts'));
  assert.throws(() => analyzePair('link.ts', 'fr.ts', root), { code: 'symlink_source_path' });
  fs.writeFileSync(path.join(root, 'en.ts'), Buffer.from([0xff]));
  assert.throws(() => analyzePair('en.ts', 'fr.ts', root), { code: 'invalid_source_utf8' });
});

test('bounded UTF8 JSON omits whole facts with exact summary counts', t => {
  const keys = Array.from({ length: 1600 }, (_, i) => `'clé${i}${'é'.repeat(30)}': 'not emitted'`); // allow-non-english: fixture exercises multibyte truncation
  const root = fixture(t, `export const en = {${keys.join(',')}}`, 'export const fr = {}');
  const report = analyzePair('en.ts', 'fr.ts', root);
  assert.equal(report.complete, true);
  assert.equal(report.summary.key_differences, keys.length);
  assert.ok(report.omitted > 0);
  assert.equal(report.omitted + report.facts.length, keys.length);
  const encoded = JSON.stringify(report);
  assert.ok(Buffer.byteLength(encoded) + 1 <= MAX_OUTPUT_BYTES);
  assert.deepEqual(JSON.parse(encoded), report);
});

test('CLI produces one JSON report and never resolves project node_modules', t => {
  const root = fixture(t, "export const en = { a: 'x' }", "export const fr = { a: 'x' }");
  const fake = path.join(root, 'node_modules/typescript');
  fs.mkdirSync(fake, { recursive: true });
  fs.writeFileSync(path.join(fake, 'index.js'), "throw new Error('project compiler executed')");
  const script = path.join(__dirname, 'locale-facts.cjs');
  const result = spawnSync(process.execPath, [script, 'en.ts', 'fr.ts'], { cwd: root, encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr);
  assert.equal(JSON.parse(result.stdout).parser.version, '6.0.3');
  const denied = spawnSync(process.execPath, [script, 'en.ts', 'fr.ts'], {
    cwd: root, encoding: 'utf8', env: { ...process.env, NODE_PATH: '' },
  });
  assert.equal(denied.status, 78);
  assert.equal(JSON.parse(denied.stdout).error, 'trusted_typescript_unavailable');
});
