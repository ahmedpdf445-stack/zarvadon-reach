import test from 'node:test';
import assert from 'node:assert/strict';
import { classify, STATUS, symbolsIn, symbolEvidence } from '../src/classify.js';

function makeLock(spec) {
  const packages = new Map();
  const byName = new Map();
  for (const p of spec) {
    const rec = { name: p.name, version: p.version, path: `node_modules/${p.name}`, dev: Boolean(p.dev), dependents: [], deps: {} };
    packages.set(rec.path, rec);
    if (!byName.has(p.name)) byName.set(p.name, []);
    byName.get(p.name).push(rec);
  }
  for (const p of spec) {
    for (const d of p.dependents || []) {
      // p.dependents lists packages that depend on p
      packages.get(`node_modules/${p.name}`).dependents.push({ path: `node_modules/${d}`, name: d, version: '1.0.0', range: '*' });
    }
  }
  return { packages, byName, direct: new Map(spec.filter((p) => p.direct).map((p) => [p.name, { range: '*', dev: false }])) };
}

function makeGraph({ runtime = {}, testOnly = {}, all = {}, files = ['src/index.js'], dynamicUnknown = [] }) {
  return {
    files,
    runtimeSites: new Map(Object.entries(runtime)),
    testOnlySites: new Map(Object.entries(testOnly)),
    pkgSites: new Map(Object.entries(all)),
    dynamicUnknown,
  };
}

const site = (file, line = 1, kind = 'static', chain = ['src/index.js']) => ({ file, line, kind, chain });

test('a package imported from an entry point is REACHABLE with its path', () => {
  const lock = makeLock([{ name: 'lodash', version: '4.17.15', direct: true }]);
  const graph = makeGraph({ runtime: { lodash: [site('src/index.js', 3, 'static', ['src/index.js'])] } });
  const c = classify(lock, graph, 'lodash');
  assert.equal(c.status, STATUS.REACHABLE);
  assert.equal(c.confidence, 'high');
  assert.equal(c.evidence[0].file, 'src/index.js');
  assert.equal(c.evidence[0].line, 3);
});

test('a package only tests import is TEST_ONLY, not REACHABLE', () => {
  const lock = makeLock([{ name: 'supertest', version: '6.0.0', dev: true }]);
  const graph = makeGraph({ testOnly: { supertest: [site('test/api.test.js', 2)] } });
  assert.equal(classify(lock, graph, 'supertest').status, STATUS.TEST_ONLY);
});

test('a package imported only by a script outside the entry graph is SCRIPT_ONLY', () => {
  const lock = makeLock([{ name: 'tar', version: '6.1.0' }]);
  const graph = makeGraph({ all: { tar: [site('scripts/build.js', 2)] } });
  const c = classify(lock, graph, 'tar');
  assert.equal(c.status, STATUS.SCRIPT_ONLY);
  assert.match(c.reason, /no entry point reaches/);
});

test('a transitive dependency of a runtime package is REACHABLE_TRANSITIVE with a chain', () => {
  const lock = makeLock([
    { name: 'express', version: '4.16.0', direct: true },
    { name: 'qs', version: '6.5.1', dependents: ['express'] },
  ]);
  const graph = makeGraph({ runtime: { express: [site('src/index.js')] } });
  const c = classify(lock, graph, 'qs');
  assert.equal(c.status, STATUS.REACHABLE_TRANSITIVE);
  assert.equal(c.confidence, 'medium');
  assert.deepEqual(c.evidence[0].chain, ['qs@6.5.1', 'express@4.16.0']);
});

test('dev-only and never-imported are distinguished', () => {
  const lock = makeLock([{ name: 'mocha', version: '5.2.0', dev: true }, { name: 'left-pad', version: '1.0.0' }]);
  const graph = makeGraph({});
  assert.equal(classify(lock, graph, 'mocha').status, STATUS.DEV_ONLY);
  assert.equal(classify(lock, graph, 'left-pad').status, STATUS.NOT_IMPORTED);
});

test('computed requires lower confidence and are named as a caveat', () => {
  const lock = makeLock([{ name: 'left-pad', version: '1.0.0' }]);
  const graph = makeGraph({ dynamicUnknown: [{ file: 'src/index.js', line: 9 }] });
  const c = classify(lock, graph, 'left-pad');
  assert.equal(c.status, STATUS.NOT_IMPORTED);
  assert.equal(c.confidence, 'medium');
  assert.equal(c.caveats.length, 1);
});

test('no source files means UNKNOWN, not NOT_IMPORTED', () => {
  const lock = makeLock([{ name: 'x', version: '1.0.0' }]);
  assert.equal(classify(lock, makeGraph({ files: [] }), 'x').status, STATUS.UNKNOWN);
});

test('symbols are pulled from advisory prose and matched against importing files', () => {
  const advisory = { summary: 'Command Injection via `_.template`', details: 'Functions `template` and `zipObjectDeep` are affected. See https://example.com for `true` and `lodash`.' };
  const syms = symbolsIn(advisory, 'lodash');
  assert.ok(syms.includes('template'));
  assert.ok(syms.includes('zipObjectDeep'));
  assert.ok(!syms.includes('lodash'));
  assert.ok(!syms.includes('true'));
  const files = new Map([['src/a.js', '_.template(x)']]);
  const ev = symbolEvidence(syms, ['src/a.js'], (f) => files.get(f));
  assert.equal(ev.verdict, 'referenced');
  const ev2 = symbolEvidence(syms, ['src/a.js'], () => '_.map(x)');
  assert.equal(ev2.verdict, 'not-referenced');
  assert.equal(symbolEvidence([], [], () => '').verdict, 'not-listed');
});
