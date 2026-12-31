// Unless marked as made up, summary lines are shortened from real "Entire Gates" check runs of 2026-12-30/31.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { agentsForHead, classify, statusPerHead } from './check-entire-review.mjs';

const review = (overrides = {}) => ({
  user: { login: 'entire[bot]' },
  commit_id: 'head',
  submitted_at: '2026-12-31T10:00:00Z',
  body: '**Slop** reviewed this pull request on [Entire](https://entire.com) and found 1 finding',
  ...overrides,
});
const event = (name, created_at) => ({ event: name, created_at });

test('only an Entire review of the current head is proof', () => {
  assert.deepEqual(agentsForHead([review(), review()], 'head', []), ['Slop']);
  assert.deepEqual(agentsForHead([review({ commit_id: 'old' })], 'head', []), []);
  assert.deepEqual(agentsForHead([review({ user: { login: 'someone' } })], 'head', []), []);
  assert.deepEqual(agentsForHead([review({ body: 'Review skipped' })], 'head', []), []);
});

test('a review from before a retarget does not cover the new diff', () => {
  for (const name of ['base_ref_changed', 'automatic_base_change_succeeded']) {
    const before = event(name, '2026-12-31T09:00:00Z');
    const after = event(name, '2026-12-31T11:00:00Z');
    assert.deepEqual(agentsForHead([review()], 'head', [before]), ['Slop']);
    assert.deepEqual(agentsForHead([review()], 'head', [before, after]), []);
  }
  const label = event('labeled', '2026-12-31T11:00:00Z');
  assert.deepEqual(agentsForHead([review()], 'head', [label]), ['Slop']);
});

test('a posted review counts and names the agents without claiming full coverage', () => {
  const status = classify(['Code review', 'Slop'], '- ❌ **Findings**: failed — 2 low');
  assert.equal(status.state, 'success');
  assert.match(status.description, /^Reviewed by Code review, Slop; other agents/);
});

test('a posted review does not count while Entire is unfinished, skipped or failed', () => {
  const running = '- ⏳ **Findings**: pending — Waiting for the agent review of the current head';
  assert.equal(classify(['Slop'], running).state, 'pending');
  const draft = '- ⏳ **unassessed**: pending — PR #443 is a draft';
  assert.equal(classify(['Slop'], draft).state, 'pending');
  for (const summary of ['- **Findings**: skipped', '- **Findings**: error', undefined]) {
    assert.equal(classify(['Slop'], summary).state, 'failure', summary);
  }
});

test('without a posted review nothing is green', () => {
  const cases = [
    ['- ✅ **Findings**: passed — Agent review found no blocking issues', 'pending'],
    ['- ❌ **Findings**: failed — Unresolved findings: 2 low severity', 'pending'],
    ['- ⏳ **Findings**: pending — Free reviews resume later', 'pending'],
    ['- ⏳ **unassessed**: pending — PR #317 has no active assessed Change', 'pending'],
    ["- ⏭️ **Findings**: skipped — The free plan's review limit was reached", 'failure'],
    ['- ⚠️ **Findings**: error — The agent review run failed. Credit has run out', 'failure'],
    ['Entire gates do not apply to this pull request: no open trail tracks it.', 'failure'],
    ['- ❔ **Findings**: deferred — made up', 'failure'],
    [undefined, 'failure'],
    [null, 'failure'],
  ];
  for (const [summary, state] of cases) assert.equal(classify([], summary).state, state, summary);
});

test('a commit shared by two pull requests gets the worse result', () => {
  const good = { sha: 'a', status: { state: 'success' } };
  const bad = { sha: 'a', status: { state: 'failure' } };
  const other = { sha: 'b', status: { state: 'pending' } };
  for (const results of [
    [good, bad, other],
    [bad, good, other],
  ]) {
    const heads = statusPerHead(results);
    assert.equal(heads.get('a').state, 'failure');
    assert.equal(heads.get('b').state, 'pending');
  }
});
