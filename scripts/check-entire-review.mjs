#!/usr/bin/env node
// Did Entire actually review this commit? The "Entire Gates" check does not block when a
// review was skipped (plan limit) and is neutral when no trail exists, so unreviewed code
// can look the same as reviewed code. This script tells the two apart. It says nothing
// about whether findings are resolved or approved; that stays with "Entire Gates".
//
//   node scripts/check-entire-review.mjs <pr-number>     report only, exit 1 unless reviewed
//   node scripts/check-entire-review.mjs --post-status   in CI: set a commit status
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

export const STATUS_CONTEXT = 'Entire review ran';
const CHECK_NAME = 'Entire Gates';
const APP_SLUG = 'entire';
const APP_LOGIN = 'entire[bot]';

/**
 * Maps an "Entire Gates" check run to a commit status. Anything unknown is a failure.
 * `agents`: Entire agents that posted a review for exactly this commit.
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
  if (findings === 'passed' && /\*\*Findings\*\*:\s*passed — Agent review found/.test(summary)) {
    return { state: 'success', description: 'Entire review passed; agents run: see trail' };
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
export function agentsForHead(reviews, sha) {
  const names = reviews
    .filter((review) => review.user?.login === APP_LOGIN && review.commit_id === sha)
    .map(
      (review) => /^\*\*([^*\n]{1,40})\*\* reviewed/.exec(review.body ?? '')?.[1] ?? 'unnamed agent'
    );
  return [...new Set(names)].sort();
}

/** Re-posting an unchanged status could make Entire re-evaluate and trigger us again. */
export function needsUpdate(statuses, next) {
  const current = statuses.find((status) => status.context === STATUS_CONTEXT);
  return current?.state !== next.state || current?.description !== next.description;
}

function gh(path, ...args) {
  return JSON.parse(execFileSync('gh', ['api', path, ...args], { encoding: 'utf8' }));
}

function fetchEntireRun(repo, sha) {
  const query = `check_name=${encodeURIComponent(CHECK_NAME)}&per_page=100`;
  return pickEntireRun(gh(`repos/${repo}/commits/${sha}/check-runs?${query}`).check_runs);
}

function fetchAgents(repo, pullNumber, sha) {
  const all = [];
  for (let page = 1; ; page += 1) {
    const reviews = gh(`repos/${repo}/pulls/${pullNumber}/reviews?per_page=100&page=${page}`);
    all.push(...reviews);
    if (reviews.length < 100) return agentsForHead(all, sha);
  }
}

function postStatus() {
  const repo = process.env.GITHUB_REPOSITORY;
  const event = JSON.parse(readFileSync(process.env.GITHUB_EVENT_PATH, 'utf8'));
  const { head_sha: sha, pull_requests: pullRequests } = event.check_run;
  if (pullRequests.length === 0) {
    console.log('No open pull request for this commit, nothing to report.');
    return;
  }
  // Read the current run instead of the event payload: events can arrive out of order.
  const run = fetchEntireRun(repo, sha);
  const agents = pullRequests.flatMap(({ number }) => fetchAgents(repo, number, sha));
  const result = classify(run, [...new Set(agents)]);
  console.log(`${sha}: ${result.state} (${result.description})`);
  if (!needsUpdate(gh(`repos/${repo}/commits/${sha}/status?per_page=100`).statuses, result)) return;
  const fields = { ...result, context: STATUS_CONTEXT };
  if (run?.html_url) fields.target_url = run.html_url;
  gh(
    `repos/${repo}/statuses/${sha}`,
    ...Object.entries(fields).flatMap(([key, value]) => ['-f', `${key}=${value}`])
  );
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
  if (argument === '--post-status') postStatus();
  else if (/^\d+$/.test(argument ?? '')) report(argument);
  else {
    console.error('Usage: check-entire-review.mjs <pr-number> | --post-status');
    process.exitCode = 2;
  }
}
