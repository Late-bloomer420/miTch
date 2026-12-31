#!/usr/bin/env node
// Did Entire actually review this commit? The "Entire Gates" check does not block when a
// review was skipped (plan limit) and is neutral when no trail exists, so unreviewed code
// can look the same as reviewed code. This script tells the two apart. It says nothing
// about whether findings are resolved or approved; that stays with "Entire Gates".
//
//   node scripts/check-entire-review.mjs <pr-number>     report only, exit 1 unless reviewed
//   node scripts/check-entire-review.mjs --post-status   in CI: status for the commit in the event
//   node scripts/check-entire-review.mjs --sweep         in CI: status for every open pull request
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

export const STATUS_CONTEXT = 'Entire review ran';
const CHECK_NAME = 'Entire Gates';
const APP_SLUG = 'entire';
const APP_LOGIN = 'entire[bot]';
// By a person, and by GitHub when the old base branch is merged and deleted.
const BASE_CHANGES = ['base_ref_changed', 'automatic_base_change_succeeded'];

/**
 * Maps an "Entire Gates" check run to a commit status. Anything unknown is a failure.
 * `agents`: Entire agents that posted a review for exactly this commit on the pull request in
 * question. Only that is proof: the check belongs to a commit, which several pull requests with
 * different diffs can share, and its wording does not name the commit it is about.
 */
export function classify(checkRun, agents = []) {
  if (!checkRun) return { state: 'failure', description: 'No Entire Gates check on this commit' };

  const summary = checkRun.output?.summary ?? '';
  const findings = /\*\*Findings\*\*:\s*(\w+)/.exec(summary)?.[1];

  // Entire reports "Findings: passed — No blocking findings" for a draft it never reviewed and
  // marks it "unassessed". Seen on #443, 2026-12-31.
  if (/\*\*unassessed\*\*/.test(summary)) {
    return { state: 'pending', description: 'Entire has not assessed this commit (draft?)' };
  }
  // The check does not say which agents were skipped, so the text must not claim full coverage.
  if (agents.length > 0 && (findings === 'passed' || findings === 'failed')) {
    return {
      state: 'success',
      description: `Reviewed by ${agents.join(', ')}; other agents: see trail`,
    };
  }
  // Entire posts no review when it finds nothing, so a clean result cannot be confirmed here.
  if (findings === 'passed') {
    return { state: 'pending', description: 'No findings, but no posted review: confirm in trail' };
  }
  // Open findings carry over to a new push before (or without) a review of that push, so
  // "failed" alone proves nothing about this commit. Seen on #376, 2026-12-30.
  if (findings === 'failed') {
    return { state: 'pending', description: 'Open findings, but no review of this commit seen' };
  }
  if (findings === 'pending' || (!findings && checkRun.status !== 'completed')) {
    return { state: 'pending', description: 'Entire review has not finished' };
  }
  if (findings === 'skipped') {
    return { state: 'failure', description: 'Entire skipped the review: this code is unreviewed' };
  }
  if (findings === 'error') {
    return {
      state: 'failure',
      description: 'Entire review failed to run: this code is unreviewed',
    };
  }
  if (/no open trail/i.test(summary)) {
    return { state: 'failure', description: 'No Entire trail: this code is unreviewed' };
  }
  return { state: 'failure', description: 'Entire review result not recognised' };
}

/** Newest Entire Gates run; ignores same-named checks from other apps. */
export function pickEntireRun(checkRuns) {
  return checkRuns
    .filter((run) => run.app?.slug === APP_SLUG && run.name === CHECK_NAME)
    .sort((a, b) => b.id - a.id)[0];
}

/** Names of the Entire agents that posted a review for `sha` ("**Slop** reviewed this ..."). */
export function agentsForHead(reviews, sha, events = []) {
  // Retargeting changes the diff but not the head, so earlier reviews no longer cover it.
  const retargets = events.filter(({ event }) => BASE_CHANGES.includes(event));
  const since = Math.max(0, ...retargets.map((event) => Date.parse(event.created_at)));
  const names = reviews
    .filter((review) => review.user?.login === APP_LOGIN && review.commit_id === sha)
    .filter((review) => since === 0 || Date.parse(review.submitted_at) > since)
    .map(
      (review) => /^\*\*([^*\n]{1,40})\*\* reviewed/.exec(review.body ?? '')?.[1] ?? 'unnamed agent'
    );
  return [...new Set(names)].sort();
}

/** A status belongs to a commit, so it may only be as good as the worst pull request using it. */
export function worst(results) {
  const rank = { failure: 0, pending: 1, success: 2 };
  return [...results].sort((a, b) => rank[a.state] - rank[b.state])[0];
}

/** Map of head SHA to the pull request numbers that share it. */
export function groupByHead(pullRequests) {
  const groups = new Map();
  for (const { number, head } of pullRequests) {
    groups.set(head.sha, [...(groups.get(head.sha) ?? []), number]);
  }
  return groups;
}

/** Re-posting an unchanged status could make Entire re-evaluate and trigger us again. */
export function needsUpdate(statuses, next) {
  const current = statuses.find((status) => status.context === STATUS_CONTEXT);
  return current?.state !== next.state || current?.description !== next.description;
}

function gh(path, ...args) {
  return JSON.parse(
    execFileSync('gh', ['api', path, ...args], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 })
  );
}

function fetchEntireRun(repo, sha) {
  const query = `check_name=${encodeURIComponent(CHECK_NAME)}&per_page=100`;
  return pickEntireRun(gh(`repos/${repo}/commits/${sha}/check-runs?${query}`).check_runs);
}

function ghPages(path) {
  const all = [];
  for (let page = 1; ; page += 1) {
    const items = gh(`${path}${path.includes('?') ? '&' : '?'}per_page=100&page=${page}`);
    all.push(...items);
    if (items.length < 100) return all;
  }
}

function fetchAgents(repo, pullNumber, sha) {
  return agentsForHead(
    ghPages(`repos/${repo}/pulls/${pullNumber}/reviews`),
    sha,
    ghPages(`repos/${repo}/issues/${pullNumber}/events`)
  );
}

function updateStatus(repo, sha, pullNumbers) {
  // Read the current run instead of the event payload: events can arrive out of order.
  const run = fetchEntireRun(repo, sha);
  const result = worst(pullNumbers.map((number) => classify(run, fetchAgents(repo, number, sha))));
  console.log(`${sha} (#${pullNumbers.join(', #')}): ${result.state} (${result.description})`);
  if (!needsUpdate(gh(`repos/${repo}/commits/${sha}/status?per_page=100`).statuses, result)) return;
  const fields = { ...result, context: STATUS_CONTEXT };
  if (run?.html_url) fields.target_url = run.html_url;
  gh(
    `repos/${repo}/statuses/${sha}`,
    ...Object.entries(fields).flatMap(([key, value]) => ['-f', `${key}=${value}`])
  );
}

/**
 * With `onlySha`, handles that commit. Without it, sweeps all open pull requests, which covers what
 * no check event reports: no Entire check at all, and late reviews. The event payload is not used
 * for the pull request list because it omits forks.
 */
function updateOpenPullRequests(onlySha) {
  const repo = process.env.GITHUB_REPOSITORY;
  for (const [sha, pullNumbers] of groupByHead(ghPages(`repos/${repo}/pulls?state=open`))) {
    if (onlySha && sha !== onlySha) continue;
    try {
      updateStatus(repo, sha, pullNumbers);
    } catch (error) {
      console.error(`${sha}: ${error.message}`);
      process.exitCode = 1;
    }
  }
}

function report(pullNumber) {
  const repo = process.env.GITHUB_REPOSITORY ?? 'Late-bloomer420/miTch';
  const sha = gh(`repos/${repo}/pulls/${pullNumber}`).head.sha;
  const { state, description } = classify(
    fetchEntireRun(repo, sha),
    fetchAgents(repo, pullNumber, sha)
  );
  console.log(`PR #${pullNumber} ${sha.slice(0, 8)}: ${description}`);
  if (state !== 'success') process.exitCode = 1;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [argument] = process.argv.slice(2);
  if (argument === '--post-status') {
    const event = JSON.parse(readFileSync(process.env.GITHUB_EVENT_PATH, 'utf8'));
    updateOpenPullRequests(event.check_run.head_sha);
  } else if (argument === '--sweep') updateOpenPullRequests();
  else if (/^\d+$/.test(argument ?? '')) report(argument);
  else {
    console.error('Usage: check-entire-review.mjs <pr-number> | --post-status | --sweep');
    process.exitCode = 2;
  }
}
