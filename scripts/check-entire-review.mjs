#!/usr/bin/env node
// Did Entire actually review this pull request? "Entire Gates" does not block when a review
// was skipped (plan limit) and is neutral without a trail, so unreviewed code can look
// reviewed. This script tells the two apart. It says nothing about open findings or approval;
// that stays with "Entire Gates".
//
//   node scripts/check-entire-review.mjs <pr-number>   report only, exit 1 unless reviewed
//   node scripts/check-entire-review.mjs --all         set a commit status on every open PR
import { execFileSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';

const REPO = process.env.GITHUB_REPOSITORY ?? 'Late-bloomer420/miTch';
const STATUS_CONTEXT = 'Entire review ran';
// By a person, and by GitHub when the old base branch is merged and deleted.
const BASE_CHANGES = ['base_ref_changed', 'automatic_base_change_succeeded'];

/**
 * The only proof of a review: names of the Entire agents that posted one on this pull request
 * for its current head ("**Slop** reviewed this ..."). Retargeting changes the diff but not the
 * head, so reviews from before the last retarget do not count.
 */
export function agentsForHead(reviews, sha, events) {
  const retargets = events.filter(({ event }) => BASE_CHANGES.includes(event));
  const since = Math.max(0, ...retargets.map((event) => Date.parse(event.created_at)));
  const names = reviews
    .filter((review) => review.user?.login === 'entire[bot]' && review.commit_id === sha)
    .filter((review) => Date.parse(review.submitted_at) > since)
    .map((review) => /^\*\*([^*\n]{1,40})\*\* reviewed/.exec(review.body ?? '')?.[1])
    .filter(Boolean);
  return [...new Set(names)].sort();
}

/**
 * Turns the proof into a commit status. The "Entire Gates" summary alone is not
 * enough for green: its "passed" and "failed" can stem from an earlier commit.
 */
export function classify(agents, gatesSummary) {
  const summary = gatesSummary ?? '';
  const findings = /\*\*Findings\*\*:\s*(\w+)/.exec(summary)?.[1];
  if (findings === 'pending' || summary.includes('**unassessed**')) {
    return { state: 'pending', description: 'Entire review has not finished' };
  }
  if (findings !== 'passed' && findings !== 'failed') {
    const reason = { skipped: 'review skipped', error: 'review failed to run' }[findings];
    return {
      state: 'failure',
      description: `Unreviewed: ${reason ?? 'no Entire trail or result'}`,
    };
  }
  if (agents.length === 0) {
    return { state: 'pending', description: 'No review posted for this diff: see trail' };
  }
  const names = agents.join(', ').slice(0, 100); // GitHub allows 140 characters in total.
  return { state: 'success', description: `Reviewed by ${names}; other agents: see trail` };
}

/** A status belongs to a commit, so it may only be as good as the worst pull request using it. */
export function statusPerHead(results) {
  const rank = { failure: 0, pending: 1, success: 2 };
  const heads = new Map();
  for (const { sha, status } of results) {
    const current = heads.get(sha);
    if (!current || rank[status.state] < rank[current.state]) heads.set(sha, status);
  }
  return heads;
}

function gh(path, ...args) {
  const options = { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 };
  return JSON.parse(execFileSync('gh', ['api', `repos/${REPO}/${path}`, ...args], options));
}

function ghPages(path) {
  const all = [];
  for (let page = 1; ; page += 1) {
    const items = gh(`${path}${path.includes('?') ? '&' : '?'}per_page=100&page=${page}`);
    all.push(...items);
    if (items.length < 100) return all;
  }
}

function check({ number, head: { sha } }) {
  const reviews = ghPages(`pulls/${number}/reviews`);
  const agents = agentsForHead(reviews, sha, ghPages(`issues/${number}/events`));
  const runs = gh(`commits/${sha}/check-runs?check_name=Entire%20Gates`).check_runs;
  const gates = runs.filter((run) => run.app?.slug === 'entire').sort((a, b) => b.id - a.id)[0];
  const status = classify(agents, gates?.output?.summary);
  console.log(`#${number} ${sha.slice(0, 8)} ${status.state}: ${status.description}`);
  return { sha, status };
}

function setStatus(sha, { state, description }) {
  // GitHub accepts at most 1000 statuses per commit and context, so only post changes.
  const current = gh(`commits/${sha}/status?per_page=100`).statuses.find(
    ({ context }) => context === STATUS_CONTEXT
  );
  if (current?.state === state && current.description === description) return;
  const fields = { state, description, context: STATUS_CONTEXT };
  gh(`statuses/${sha}`, ...Object.entries(fields).flatMap(([k, v]) => ['-f', `${k}=${v}`]));
}

function main(argument = '') {
  if (argument === '--all') {
    // A failed request stops the run and turns the job red; the next run starts over.
    const results = ghPages('pulls?state=open').map(check);
    for (const [sha, status] of statusPerHead(results)) setStatus(sha, status);
  } else if (/^\d+$/.test(argument)) {
    if (check(gh(`pulls/${argument}`)).status.state !== 'success') process.exitCode = 1;
  } else {
    console.error('Usage: check-entire-review.mjs <pr-number> | --all');
    process.exitCode = 2;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main(process.argv[2]);
}
