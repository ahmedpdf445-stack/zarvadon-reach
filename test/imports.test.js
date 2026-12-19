import test from 'node:test';
import assert from 'node:assert/strict';
import { extractSpecifiers, packageName } from '../src/imports.js';

const specs = (code) => extractSpecifiers(code).map((s) => `${s.kind}:${s.specifier}`);

test('static, side-effect, require, dynamic', () => {
  const code = `
    import a from 'a';
    import 'b';
    import { c } from "c";
    const d = require('d');
    const e = await import('e');
    export * from 'f';
    export { g } from 'g';
  `;
  assert.deepEqual(specs(code), [
    'static:a', 'side-effect:b', 'static:c', 'require:d', 'dynamic:e', 'export-from:f', 'export-from:g',
  ]);
});

test('ignores imports inside comments and strings', () => {
  const code = `
    // import x from 'nope1';
    /* require('nope2') */
    const s = "import y from 'nope3'";
    const t = 'require("nope4")';
  `;
  assert.deepEqual(specs(code), []);
});

test('handles regex literals and division', () => {
  const code = `
    const r = /import\\('nope'\\)/g;
    const half = total / 2;
    import z from 'z';
  `;
  assert.deepEqual(specs(code), ['static:z']);
});

test('type-only imports are separated from runtime imports', () => {
  const code = `
    import type { A } from 'types-a';
    import { type B, type C } from 'types-b';
    import { D } from 'runtime-d';
    import type E from 'types-e';
  `;
  assert.deepEqual(specs(code), ['type-only:types-a', 'type-only:types-b', 'static:runtime-d', 'type-only:types-e']);
});

test('unknown dynamic specifiers are surfaced', () => {
  const code = `const p = require(name); const q = await import('./' + x);`;
  assert.deepEqual(specs(code), ['require-unknown:null', 'dynamic-unknown:null']);
});

test('template literal imports', () => {
  assert.deepEqual(specs('import(`lodash`);'), ['dynamic:lodash']);
});

test('import.meta is not an import', () => {
  assert.deepEqual(specs('const u = import.meta.url;'), []);
});

test('package name extraction', () => {
  assert.equal(packageName('lodash'), 'lodash');
  assert.equal(packageName('lodash/fp'), 'lodash');
  assert.equal(packageName('@scope/pkg/sub/path'), '@scope/pkg');
  assert.equal(packageName('node:fs'), null);
  assert.equal(packageName('./local'), null);
  assert.equal(packageName('#internal'), null);
});

test('line numbers are reported', () => {
  const code = 'const a = 1;\nconst b = 2;\nimport x from "x";\n';
  const [s] = extractSpecifiers(code, { file: 'src/a.js' });
  assert.equal(s.line, 3);
  assert.equal(s.loc, 'src/a.js:3:1');
});
