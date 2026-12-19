import test from 'node:test';
import assert from 'node:assert/strict';
import { parse, compare, satisfies, maxSatisfying, bumpType, versionsAfter } from '../src/semver.js';

test('parse and compare', () => {
  assert.deepEqual(parse('1.2.3').prerelease, []);
  assert.equal(parse('v2.0.0-beta.1').prerelease[0], 'beta');
  assert.equal(parse('nope'), null);
  assert.equal(compare('1.2.3', '1.2.4'), -1);
  assert.equal(compare('1.2.3-alpha', '1.2.3'), -1);
  assert.equal(compare('1.2.3-alpha.2', '1.2.3-alpha.10'), -1);
  assert.equal(compare('2.0.0', '2.0.0'), 0);
});

test('caret ranges', () => {
  assert.ok(satisfies('1.9.9', '^1.2.3'));
  assert.ok(!satisfies('2.0.0', '^1.2.3'));
  assert.ok(satisfies('0.2.5', '^0.2.3'));
  assert.ok(!satisfies('0.3.0', '^0.2.3'));
  assert.ok(satisfies('0.0.4', '^0.0.3') === false);
  assert.ok(satisfies('0.0.3', '^0.0.3'));
  assert.ok(!satisfies('0.0.4', '^0.0.3'));
});

test('tilde ranges', () => {
  assert.ok(satisfies('1.2.9', '~1.2.3'));
  assert.ok(!satisfies('1.3.0', '~1.2.3'));
  assert.ok(satisfies('1.9.0', '~1'));
  assert.ok(!satisfies('2.0.0', '~1'));
});

test('comparators, x-ranges, unions, hyphens', () => {
  assert.ok(satisfies('1.5.0', '>=1.2.0 <2.0.0'));
  assert.ok(!satisfies('2.0.0', '>=1.2.0 <2.0.0'));
  assert.ok(satisfies('1.9.0', '1.x'));
  assert.ok(satisfies('2.3.4', '1.2.3 || 2.3.4'));
  assert.ok(!satisfies('2.3.5', '1.2.3 || 2.3.4'));
  assert.ok(satisfies('1.5.0', '1.2.3 - 2.0.0'));
  assert.ok(satisfies('3.1.0', '*'));
  assert.ok(satisfies('3.1.0', ''));
});

test('prerelease gating', () => {
  assert.ok(!satisfies('2.0.0-beta.1', '>=1.0.0'));
  assert.ok(satisfies('2.0.0-beta.2', '>=2.0.0-beta.1'));
});

test('maxSatisfying and bumpType', () => {
  const vs = ['1.0.0', '1.2.0', '1.2.5', '2.0.0'];
  assert.equal(maxSatisfying(vs, '^1.0.0'), '1.2.5');
  assert.equal(bumpType('1.2.3', '1.2.4'), 'patch');
  assert.equal(bumpType('1.2.3', '1.3.0'), 'minor');
  assert.equal(bumpType('1.2.3', '2.0.0'), 'major');
  assert.deepEqual(versionsAfter(vs, '1.2.0'), ['1.2.5', '2.0.0']);
});
