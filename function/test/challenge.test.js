import { test } from 'node:test';
import assert from 'node:assert/strict';

import { createChallengeRecorder } from '../src/challenge.js';

const tick = () => new Promise((resolve) => setImmediate(resolve));

test('concurrent challenges on the same name end up in one record holding every value', async () => {
  const records = new Map();
  const record = createChallengeRecorder(async (name, values) => {
    await tick();
    records.set(name, values);
  });

  await Promise.all([record('example.com', 'apex'), record('example.com', 'wildcard')]);

  assert.deepEqual(records.get('example.com'), ['apex', 'wildcard']);
});

test('challenges on different names do not share values', async () => {
  const records = new Map();
  const record = createChallengeRecorder(async (name, values) => {
    records.set(name, values);
  });

  await Promise.all([record('example.com', 'a'), record('www.example.com', 'b')]);

  assert.deepEqual([...records], [
    ['example.com', ['a']],
    ['www.example.com', ['b']],
  ]);
});

test('a challenge is only reported ready once every pending value is written', async () => {
  let written = [];
  const record = createChallengeRecorder(async (_name, values) => {
    await tick();
    written = values;
  });

  const first = record('example.com', 'apex').then(() => written);
  record('example.com', 'wildcard');

  assert.deepEqual(await first, ['apex', 'wildcard']);
});

test('a failed write rejects its own challenge without blocking the next one', async () => {
  let calls = 0;
  const record = createChallengeRecorder(async () => {
    calls += 1;
    if (calls === 1) throw new Error('throttled');
  });

  const results = await Promise.allSettled([
    record('example.com', 'a'),
    record('www.example.com', 'b'),
  ]);

  assert.deepEqual(results.map((r) => r.status), ['rejected', 'fulfilled']);
});
