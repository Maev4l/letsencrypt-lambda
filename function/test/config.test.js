import { afterEach, test } from 'node:test';
import assert from 'node:assert/strict';

import { loadDomains } from '../src/config.js';

const load = (overrides) => {
  process.env.DOMAINS_CONFIG = JSON.stringify([
    { common_name: 'example.com', hosted_zone_id: 'Z1', acm_regions: ['us-east-1'], ...overrides },
  ]);
  return loadDomains();
};

afterEach(() => {
  delete process.env.DOMAINS_CONFIG;
});

test('loadDomains accepts an entry without alternative_names', () => {
  assert.equal(load({})[0].common_name, 'example.com');
});

test('loadDomains keeps the configured alternative_names', () => {
  assert.deepEqual(load({ alternative_names: ['*.example.com'] })[0].alternative_names, [
    '*.example.com',
  ]);
});

test('loadDomains rejects alternative_names that is not a list', () => {
  assert.throws(() => load({ alternative_names: '*.example.com' }), /alternative_names.*example\.com/);
});

test('loadDomains rejects a blank alternative name', () => {
  assert.throws(() => load({ alternative_names: [''] }), /alternative_names.*example\.com/);
});
