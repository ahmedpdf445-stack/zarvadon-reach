import test from 'node:test';
import assert from 'node:assert/strict';
import axios from 'axios';

test('health endpoint', async () => {
  const res = await axios.get('http://localhost:3000/health');
  assert.equal(res.data.ok, true);
});
