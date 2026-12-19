import test from 'node:test';
import assert from 'node:assert/strict';
import { firstUnaffected, remediation, directAncestors } from '../src/fix.js';

const advisory = {
  id: 'GHSA-test',
  affected: [{
    package: { ecosystem: 'npm', name: 'demo' },
    ranges: [
      { type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.2.0' }] },
      { type: 'SEMVER', events: [{ introduced: '2.0.0' }, { fixed: '2.4.1' }] },
    ],
  }],
};

function fakeRegistry(versions, latest = versions[versions.length - 1]) {
  return { packument: async () => ({ 'dist-tags': { latest }, versions: Object.fromEntries(versions.map((v) => [v, { dependencies: {} }])) }) };
}

test('first unaffected version respects every affected range', () => {
  const versions = ['1.0.0', '1.1.9', '1.2.0', '1.9.0', '2.0.0', '2.4.0', '2.4.1'];
  assert.equal(firstUnaffected(advisory, 'demo', versions, '1.0.0'), '1.2.0');
  assert.equal(firstUnaffected(advisory, 'demo', versions, '2.0.0'), '2.4.1');
  assert.equal(firstUnaffected(advisory, 'demo', versions, '2.4.1'), null);
});

test('remediation reports a blocking dependent instead of pretending the upgrade is clean', async () => {
  const lock = {
    direct: new Map(),
    packages: new Map([['node_modules/parent', { name: 'parent', version: '1.0.0', path: 'node_modules/parent', dependents: [], deps: {} }]]),
    byName: new Map(),
  };
  const pkg = { name: 'demo', version: '1.0.0', path: 'node_modules/demo', dependents: [{ name: 'parent', version: '1.0.0', range: '~1.0.0' }] };
  const r = await remediation({ advisory, name: 'demo', version: '1.0.0', lock, pkg, registry: fakeRegistry(['1.0.0', '1.2.0', '1.3.0']) });
  assert.equal(r.target, '1.2.0');
  assert.equal(r.bump, 'minor');
  assert.equal(r.blocking.length, 1);
  assert.ok(r.commands[0].includes('overrides'));
});

test('a direct dependency with no blockers gets a plain install command', async () => {
  const lock = { direct: new Map([['demo', { range: '^1.0.0', dev: false }]]), packages: new Map(), byName: new Map() };
  const pkg = { name: 'demo', version: '1.0.0', path: 'node_modules/demo', dependents: [{ name: 'root', version: '1.0.0', range: '^1.0.0' }] };
  const r = await remediation({ advisory, name: 'demo', version: '1.0.0', lock, pkg, registry: fakeRegistry(['1.0.0', '1.2.0']) });
  assert.equal(r.commands[0], 'npm install demo@1.2.0');
  assert.equal(r.blocking.length, 0);
});

test('no fix published is reported as such', async () => {
  const adv = { id: 'X', affected: [{ package: { ecosystem: 'npm', name: 'demo' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }] }] }] };
  const lock = { direct: new Map([['demo', {}]]), packages: new Map(), byName: new Map() };
  const pkg = { name: 'demo', version: '1.0.0', path: 'node_modules/demo', dependents: [] };
  const r = await remediation({ advisory: adv, name: 'demo', version: '1.0.0', lock, pkg, registry: fakeRegistry(['1.0.0', '1.1.0']) });
  assert.equal(r.target, null);
  assert.equal(r.status, 'no-fix-published');
});

test('directAncestors walks up to a declared dependency', () => {
  const lock = { direct: new Map([['express', {}]]), packages: new Map() };
  const qs = { name: 'qs', version: '6.5.1', path: 'node_modules/qs', dependents: [{ path: 'node_modules/body-parser', name: 'body-parser', range: '^6.5.1' }] };
  const bp = { name: 'body-parser', version: '1.18.2', path: 'node_modules/body-parser', dependents: [{ path: 'node_modules/express', name: 'express', range: '^1.18.0' }] };
  const ex = { name: 'express', version: '4.16.0', path: 'node_modules/express', dependents: [] };
  lock.packages.set(qs.path, qs);
  lock.packages.set(bp.path, bp);
  lock.packages.set(ex.path, ex);
  const out = directAncestors(lock, qs);
  assert.equal(out.length, 1);
  assert.deepEqual(out[0].path, ['express', 'body-parser', 'qs']);
});
