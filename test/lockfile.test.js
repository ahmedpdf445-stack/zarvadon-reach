import test from 'node:test';
import assert from 'node:assert/strict';
import { parseLockfile, resolveDepPath } from '../src/lockfile.js';

const lock = {
  lockfileVersion: 3,
  packages: {
    '': { name: 'app', version: '1.0.0', dependencies: { express: '^4.16.0', lodash: '^4.17.15' }, devDependencies: { jest: '^29.0.0' } },
    'node_modules/express': { version: '4.16.0', dependencies: { 'body-parser': '1.18.0', debug: '2.6.9' } },
    'node_modules/body-parser': { version: '1.18.0', dependencies: { debug: '2.6.9' } },
    'node_modules/debug': { version: '2.6.9', dependencies: { ms: '2.0.0' } },
    'node_modules/ms': { version: '2.0.0' },
    'node_modules/lodash': { version: '4.17.15' },
    'node_modules/jest': { version: '29.0.0', dev: true, dependencies: { 'jest-cli': '29.0.0' } },
    'node_modules/jest-cli': { version: '29.0.0', dev: true, dependencies: { debug: '4.3.0' } },
    'node_modules/jest-cli/node_modules/debug': { version: '4.3.0' },
  },
};

test('parses v3 packages with edges', () => {
  const p = parseLockfile(lock, lock.packages['']);
  assert.equal(p.packages.size, 8);
  assert.equal(p.byName.get('debug').length, 2);
  assert.equal(p.direct.get('express').dev, false);
  assert.equal(p.direct.get('jest').dev, true);
});

test('node resolution walks up to the root', () => {
  const p = parseLockfile(lock, lock.packages['']);
  assert.equal(resolveDepPath(p.packages, 'node_modules/body-parser', 'debug'), 'node_modules/debug');
  assert.equal(resolveDepPath(p.packages, 'node_modules/jest-cli', 'debug'), 'node_modules/jest-cli/node_modules/debug');
});

test('dependents are recorded with the declared range', () => {
  const p = parseLockfile(lock, lock.packages['']);
  const rootDebug = p.packages.get('node_modules/debug');
  assert.equal(rootDebug.dependents.length, 2);
  assert.ok(rootDebug.dependents.some((d) => d.name === 'body-parser' && d.range === '2.6.9'));
});

test('v1 nested lockfiles are converted', () => {
  const v1 = {
    lockfileVersion: 1,
    dependencies: {
      a: { version: '1.0.0', requires: { b: '^1.0.0' }, dependencies: { b: { version: '1.0.5' } } },
      b: { version: '1.2.0' },
    },
  };
  const p = parseLockfile(v1, { name: 'x', dependencies: { a: '1.0.0' } });
  assert.equal(p.packages.size, 3);
  assert.equal(resolveDepPath(p.packages, 'node_modules/a', 'b'), 'node_modules/a/node_modules/b');
});
