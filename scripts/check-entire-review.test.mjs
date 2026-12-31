// Summaries below are copied from real "Entire Gates" check runs of 2026-12-30/31.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  STATUS_CONTEXT,
  classify,
  groupByHead,
  agentsForHead,
  needsUpdate,
  pickEntireRun,
  worst,
} from './check-entire-review.mjs';

const run = (findingsLine, extra = {}) => ({
  status: 'completed',
  output: {
    summary: `- ❌ **Approvals**: failed — No reviewers have approved this trail\n${findingsLine}\n- ✅ **Up to date**: passed — Up to date`,
  },
  ...extra,
});

test('a posted review of the head counts, with or without open findings', () => {
  const passed = run('- ✅ **Findings**: passed — Agent review found no blocking issues');
  const failed = run('- ❌ **Findings**: failed — Unresolved findings: 2 low severity');
  assert.equal(classify(passed, ['Code review']).state, 'success');
  assert.equal(classify(failed, ['Slop']).state, 'success');
});

test('a passed check without a posted review proves nothing for this pull request', () => {
  const passed = run('- ✅ **Findings**: passed — Agent review found no blocking issues');
  assert.equal(classify(passed, []).state, 'pending');
});

test('a commit shared by two pull requests gets the worse result', () => {
  const failed = run('- ❌ **Findings**: failed — Unresolved findings: 2 low severity');
  const results = [classify(failed, ['Slop']), classify(failed, [])];
  assert.equal(worst(results).state, 'pending');
  assert.equal(worst([...results, classify(undefined)]).state, 'failure');
  const pulls = [
    { number: 1, head: { sha: 'a' } },
    { number: 2, head: { sha: 'b' } },
    { number: 3, head: { sha: 'a' } },
  ];
  assert.deepEqual(
    [...groupByHead(pulls)],
    [
      ['a', [1, 3]],
      ['b', [2]],
    ]
  );
});

test('an unreviewed draft is not reviewed although Findings says passed', () => {
  const line = '- ✅ **Findings**: passed — No blocking findings';
  const draft = run(`${line}\n- ⏳ **unassessed**: pending — PR #443 is a draft`);
  assert.equal(classify(draft).state, 'pending');
  assert.equal(classify(run(line)).state, 'pending');
});

test('open findings carried over from an earlier commit do not prove a review', () => {
  const failed = run('- ❌ **Findings**: failed — Unresolved findings: 1 low, 2 medium severity');
  assert.equal(classify(failed, []).state, 'pending');
});

test('only agents that reviewed exactly the head commit are named', () => {
  const review = (login, commit_id, agent) => ({
    user: { login },
    commit_id,
    body: `**${agent}** reviewed this pull request on [Entire](https://entire.com)`,
  });
  const reviews = [
    review('entire[bot]', 'old', 'Code review'),
    review('someone', 'head', 'Security review'),
    review('entire[bot]', 'head', 'Slop'),
    review('entire[bot]', 'head', 'Slop'),
  ];
  assert.deepEqual(agentsForHead(reviews, 'head'), ['Slop']);
  assert.deepEqual(agentsForHead(reviews, 'new'), []);
});

test('a review from before a retarget does not cover the new diff', () => {
  const review = {
    user: { login: 'entire[bot]' },
    commit_id: 'head',
    submitted_at: '2026-12-31T10:00:00Z',
    body: '**Slop** reviewed this pull request',
  };
  const event = (name, created_at) => ({ event: name, created_at });
  const before = event('base_ref_changed', '2026-12-31T09:00:00Z');
  const after = event('base_ref_changed', '2026-12-31T11:00:00Z');
  assert.deepEqual(agentsForHead([review], 'head', [before]), ['Slop']);
  assert.deepEqual(agentsForHead([review], 'head', [before, after]), []);
  const automatic = event('automatic_base_change_succeeded', after.created_at);
  assert.deepEqual(agentsForHead([review], 'head', [automatic]), []);
  assert.deepEqual(agentsForHead([review], 'head', [event('labeled', after.created_at)]), ['Slop']);
});

test('the text names the agents and does not claim full coverage', () => {
  const failed = run('- ❌ **Findings**: failed — Unresolved findings: 2 low severity');
  assert.match(classify(failed, ['Slop']).description, /^Reviewed by Slop; other agents/);
});

test('a review skipped by the plan limit is not a review', () => {
  const skipped = run(
    "- ⏭️ **Findings**: skipped — The free plan's review limit was reached, so this review didn't run"
  );
  assert.equal(classify(skipped).state, 'failure');
  assert.match(classify(skipped).description, /skipped/);
});

test('a failed review run is not a review', () => {
  const error = run('- ⚠️ **Findings**: error — The agent review run failed. Credit has run out');
  assert.equal(classify(error).state, 'failure');
});

test('a waiting review is pending', () => {
  const waiting = run('- ⏳ **Findings**: pending — Free reviews resume later');
  assert.equal(classify(waiting).state, 'pending');
  assert.equal(classify({ status: 'in_progress', output: { summary: null } }).state, 'pending');
});

test('a neutral check without a trail is not a review', () => {
  const noTrail = {
    status: 'completed',
    conclusion: 'neutral',
    output: {
      summary:
        'Entire gates do not apply to this pull request: no open trail tracks its head branch.',
    },
  };
  assert.equal(classify(noTrail).state, 'failure');
  assert.match(classify(noTrail).description, /No Entire trail/);
});

test('missing or unknown results fail closed', () => {
  assert.equal(classify(undefined).state, 'failure');
  assert.equal(classify({ status: 'completed', conclusion: 'success' }).state, 'failure');
  assert.equal(classify(run('- ❔ **Findings**: deferred — new wording')).state, 'failure');
});

test('only the newest check from the Entire app is used', () => {
  const entire = (id) => ({ id, name: 'Entire Gates', app: { slug: 'entire' } });
  const foreign = { id: 9, name: 'Entire Gates', app: { slug: 'github-actions' } };
  assert.equal(pickEntireRun([entire(1), foreign, entire(3), entire(2)]).id, 3);
  assert.equal(pickEntireRun([foreign]), undefined);
});

test('an unchanged status is not posted again', () => {
  const next = { state: 'failure', description: 'x' };
  assert.equal(needsUpdate([], next), true);
  assert.equal(needsUpdate([{ context: 'other', ...next }], next), true);
  assert.equal(needsUpdate([{ context: STATUS_CONTEXT, ...next }], next), false);
  assert.equal(needsUpdate([{ context: STATUS_CONTEXT, state: 'success' }], next), true);
});
