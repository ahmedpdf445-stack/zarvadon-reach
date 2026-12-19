import test from 'node:test';
import assert from 'node:assert/strict';
import { cvssV3Score, severityOf } from '../src/severity.js';

test('CVSS v3.1 base score from vector', () => {
  assert.equal(cvssV3Score('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'), 9.8);
  assert.equal(cvssV3Score('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N'), 6.1);
  assert.equal(cvssV3Score('CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N'), 1.8);
  assert.equal(cvssV3Score('not-a-vector'), null);
});

test('severity falls back to the advisory label', () => {
  assert.equal(severityOf({ database_specific: { severity: 'MODERATE' } }).label, 'MODERATE');
  assert.equal(severityOf({ database_specific: { severity: 'HIGH' } }).rank, 3);
  assert.equal(severityOf({ severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }] }).label, 'CRITICAL');
  assert.equal(severityOf({}).label, 'UNKNOWN');
});
