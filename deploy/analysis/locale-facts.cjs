// SPDX-License-Identifier: Apache-2.0
'use strict';

// Syntactic facts from an operator-selected pair; no project module is loaded.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { TextDecoder } = require('node:util');

const MAX_OUTPUT_BYTES = 65536;
const MAX_SOURCE_BYTES = 2 * 1024 * 1024;
const MAX_KEYS = 10000;
const MAX_DEPTH = 32;

function fail(code) {
  throw Object.assign(new Error(code), { code });
}

function compiler(root) {
  // Resolve only explicit operator-supplied global roots, never local node_modules.
  for (const entry of (process.env.NODE_PATH || '').split(path.delimiter)) {
    if (!entry || !path.isAbsolute(entry)) continue;
    try {
      const packageRoot = fs.realpathSync(path.join(entry, 'typescript'));
      const relative = path.relative(root, packageRoot);
      if (!relative || (!relative.startsWith(`..${path.sep}`) && relative !== '..' && !path.isAbsolute(relative))) continue;
      const pkg = JSON.parse(fs.readFileSync(path.join(packageRoot, 'package.json'), 'utf8'));
      if (pkg.version !== '6.0.3') continue;
      const ts = require(path.join(packageRoot, 'lib/typescript.js'));
      if (ts.version === '6.0.3') return ts;
    } catch { /* Another explicit global root may contain the pinned compiler. */ }
  }
  fail('trusted_typescript_unavailable');
}

function readSource(root, relative) {
  if (typeof relative !== 'string' || !relative || Buffer.byteLength(relative) > 4096 ||
      /[\\\x00-\x1f\x7f]/.test(relative) || path.posix.isAbsolute(relative) || /^[A-Za-z]:/.test(relative) ||
      !/\.(?:[cm]?[jt]s)$/.test(relative) || relative.split('/').some(p => !p || p === '.' || p === '..' || p === '.git')) {
    fail('unsafe_source_path');
  }
  let current = root;
  const parts = relative.split('/');
  for (let i = 0; i < parts.length; i++) {
    current = path.join(current, parts[i]);
    const stat = fs.lstatSync(current);
    if (stat.isSymbolicLink()) fail('symlink_source_path');
    if (i < parts.length - 1 && !stat.isDirectory()) fail('invalid_source_file');
    if (i === parts.length - 1 && !stat.isFile()) fail('invalid_source_file');
  }
  const fd = fs.openSync(current, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
  try {
    const before = fs.fstatSync(fd);
    if (!before.isFile() || before.size > MAX_SOURCE_BYTES) fail('source_size_limit');
    const bytes = Buffer.alloc(before.size + 1);
    let length = 0;
    while (length < bytes.length) {
      const count = fs.readSync(fd, bytes, length, bytes.length - length, null);
      if (!count) break;
      length += count;
    }
    const after = fs.fstatSync(fd);
    if (length !== before.size || before.size !== after.size || before.mtimeMs !== after.mtimeMs) fail('source_changed');
    const raw = bytes.subarray(0, length);
    let text;
    try { text = new TextDecoder('utf-8', { fatal: true }).decode(raw); }
    catch { fail('invalid_source_utf8'); }
    return { text, sha256: crypto.createHash('sha256').update(raw).digest('hex') };
  } finally { fs.closeSync(fd); }
}

function inspect(ts, relative, source, exportName) {
  const kind = /\.[cm]?js$/.test(relative) ? ts.ScriptKind.JS : ts.ScriptKind.TS;
  const ast = ts.createSourceFile(relative, source.text, ts.ScriptTarget.Latest, true, kind);
  const metadata = { path: relative, sha256: source.sha256, key_count: 0, complete: true,
    unsupported_count: 0, unsupported: [], unsupported_omitted: 0 };
  const leaves = new Map();
  const duplicates = [];
  let visited = 0;
  function location(node) {
    const start = ast.getLineAndCharacterOfPosition(node.getStart(ast));
    const end = ast.getLineAndCharacterOfPosition(node.getEnd());
    return { line: start.line + 1, column: start.character + 1, end_line: end.line + 1, end_column: end.character + 1 };
  }
  function unsupported(code, node) {
    metadata.complete = false;
    metadata.unsupported_count++;
    if (metadata.unsupported.length < 16) metadata.unsupported.push({ code, ...(node ? { location: location(node) } : {}) });
    else metadata.unsupported_omitted++;
  }
  function unwrap(node) {
    while (node) {
      if (ts.isParenthesizedExpression(node)) node = node.expression;
      else if (ts.isSatisfiesExpression(node)) node = node.expression;
      else if (ts.isAsExpression(node) && ts.isTypeReferenceNode(node.type) &&
               ts.isIdentifier(node.type.typeName) && node.type.typeName.text === 'const') node = node.expression;
      else return node;
    }
    return node;
  }
  function tokens(value, node) {
    const counts = new Map();
    const rest = value.replace(/\{([A-Za-z_][A-Za-z0-9_]*)\}/g, (_, name) => {
      counts.set(name, (counts.get(name) || 0) + 1);
      return '';
    });
    if (/[{}]/.test(rest)) unsupported('unsupported_interpolation', node);
    return [...counts].sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0).map(([name, count]) => ({ name, count }));
  }
  function walk(object, prefix, depth) {
    if (depth > MAX_DEPTH) { unsupported('nesting_limit', object); return; }
    const seen = new Map();
    for (const property of object.properties) {
      if (++visited > MAX_KEYS) { unsupported('key_limit', property); return; }
      if (!ts.isPropertyAssignment(property) ||
          !(ts.isIdentifier(property.name) || ts.isStringLiteral(property.name))) {
        unsupported('unsupported_property', property); continue;
      }
      const name = property.name.text;
      const key = [...prefix, name];
      if (name === '__proto__') { unsupported('prototype_property', property.name); continue; }
      if (seen.has(name)) {
        duplicates.push({ kind: 'duplicate_key', path: relative, key, first: seen.get(name), duplicate: location(property.name) });
        unsupported('duplicate_key_ambiguous', property.name);
      } else seen.set(name, location(property.name));
      const value = unwrap(property.initializer);
      if (ts.isObjectLiteralExpression(value)) walk(value, key, depth + 1);
      else if (ts.isStringLiteral(value) || ts.isNoSubstitutionTemplateLiteral(value)) {
        metadata.key_count++;
        leaves.set(JSON.stringify(key), { key, location: location(property.name), tokens: tokens(value.text, value) });
      } else unsupported('non_static_string_value', value);
    }
  }
  if (ast.parseDiagnostics.length) unsupported('parse_error');
  const maps = [];
  for (const statement of ast.statements) {
    if (ts.isVariableStatement(statement) && statement.modifiers?.some(m => m.kind === ts.SyntaxKind.ExportKeyword) &&
        (statement.declarationList.flags & ts.NodeFlags.Const)) {
      for (const declaration of statement.declarationList.declarations) {
        const value = unwrap(declaration.initializer);
        if (!ts.isIdentifier(declaration.name) || !value || !ts.isObjectLiteralExpression(value)) unsupported('unsupported_export', declaration);
        else maps.push({ name: declaration.name.text, node: value });
      }
    } else if (ts.isExportAssignment(statement) && !statement.isExportEquals) {
      const value = unwrap(statement.expression);
      if (value && ts.isObjectLiteralExpression(value)) maps.push({ name: 'default', node: value });
      else unsupported('unsupported_export', statement);
    } else if (ts.isImportDeclaration(statement) && statement.importClause?.isTypeOnly) continue;
    else if (!ts.isEmptyStatement(statement)) unsupported('unsupported_statement', statement);
  }
  const selected = exportName === undefined ? maps : maps.filter(map => map.name === exportName);
  if (selected.length !== 1) unsupported(exportName === undefined ? 'expected_one_exported_map' :
    selected.length === 0 ? 'selected_export_missing' : 'selected_export_ambiguous');
  else {
    metadata.export_name = selected[0].name;
    metadata.unselected_export_count = maps.length - 1;
    walk(selected[0].node, [], 0);
  }
  return { metadata, leaves, duplicates };
}

function analyzePair(leftPath, rightPath, sourceRoot = process.cwd(), exportNames) {
  if (exportNames !== undefined && (!Array.isArray(exportNames) || exportNames.length !== 2 ||
      exportNames.some(name => typeof name !== 'string' || !name || Buffer.byteLength(name) > 4096 || /[\x00-\x1f\x7f]/.test(name)))) {
    fail('invalid_export_pair');
  }
  const root = fs.realpathSync(sourceRoot);
  const ts = compiler(root);
  const left = inspect(ts, leftPath, readSource(root, leftPath), exportNames?.[0]);
  const right = inspect(ts, rightPath, readSource(root, rightPath), exportNames?.[1]);
  const complete = left.metadata.complete && right.metadata.complete;
  const report = { schema_version: 1, scope: exportNames ? 'explicit_pair_selected_exports' : 'explicit_pair_static_maps',
    pair: [leftPath, rightPath], ...(exportNames ? { selected_exports: [...exportNames] } : {}),
    parser: { name: 'typescript', version: ts.version, columns: 'utf16_1based' }, complete,
    comparison: complete ? 'performed' : 'not_performed_incomplete_input',
    inputs: [left.metadata, right.metadata],
    summary: { duplicate_keys: left.duplicates.length + right.duplicates.length, key_differences: 0, placeholder_differences: 0 },
    facts: [], omitted: 0 };
  let remaining = MAX_OUTPUT_BYTES - Buffer.byteLength(JSON.stringify(report)) - 32;
  function append(fact) {
    const size = Buffer.byteLength(JSON.stringify(fact)) + 1;
    if (size <= remaining) { report.facts.push(fact); remaining -= size; }
    else report.omitted++;
  }
  for (const fact of [...left.duplicates, ...right.duplicates]) append(fact);
  if (complete) {
    const keys = [...new Set([...left.leaves.keys(), ...right.leaves.keys()])].sort();
    for (const key of keys) {
      const a = left.leaves.get(key), b = right.leaves.get(key);
      if (!a || !b) {
        report.summary.key_differences++;
        append({ kind: 'key_only_in', side: a ? 'left' : 'right', key: (a || b).key, location: (a || b).location });
      } else if (JSON.stringify(a.tokens) !== JSON.stringify(b.tokens)) {
        report.summary.placeholder_differences++;
        append({ kind: 'placeholder_difference', key: a.key,
          left: { location: a.location, tokens: a.tokens }, right: { location: b.location, tokens: b.tokens } });
      }
    }
  }
  // Account for summary/omission digit growth, retaining only whole encoded facts.
  while (Buffer.byteLength(JSON.stringify(report)) + 1 > MAX_OUTPUT_BYTES && report.facts.length) {
    report.facts.pop(); report.omitted++;
  }
  if (Buffer.byteLength(JSON.stringify(report)) + 1 > MAX_OUTPUT_BYTES) fail('metadata_size_limit');
  return report;
}

if (require.main === module) {
  try {
    if (process.argv.length !== 4 && process.argv.length !== 6) fail('usage_two_relative_pair_paths');
    process.stdout.write(`${JSON.stringify(analyzePair(process.argv[2], process.argv[3], process.cwd(),
      process.argv.length === 6 ? process.argv.slice(4) : undefined))}\n`);
  } catch (error) {
    const known = new Set(['trusted_typescript_unavailable', 'unsafe_source_path', 'symlink_source_path',
      'invalid_source_file', 'source_size_limit', 'source_changed', 'invalid_source_utf8', 'metadata_size_limit',
      'invalid_export_pair', 'usage_two_relative_pair_paths']);
    const code = known.has(error.code) ? error.code : 'source_read_failed';
    process.stdout.write(`${JSON.stringify({ schema_version: 1, complete: false, error: code })}\n`);
    process.exitCode = code === 'trusted_typescript_unavailable' ? 78 : code.startsWith('usage_') ? 64 : 2;
  }
}

module.exports = { analyzePair, MAX_OUTPUT_BYTES };
