---
name: mitch-pr-review
description: Use before every push to a miTch pull request, including pull requests that target another feature branch, and before merging any pull request, into another branch or into master. Runs the Security Agent and the miTch Privacy & Protocol Invariant Guardian on the diff, so findings are fixed before Entire or GitHub sees them.
---

# miTch PR review

Two read-only review agents run on every pull request before it is pushed. They come on top of
Entire and never replace "Entire Gates".

## Before a push

This includes the push that opens the pull request. A merge into the branch of an open pull request
counts as a push to it, so review the merged result before it lands there.

1. Commit, then fetch the target branch and fix the range: `base` is
   `git merge-base origin/<target branch> HEAD`, `head` is the commit to push. For a pull request
   into another feature branch, the target is that branch, not `master`.
2. Run both agents in parallel, each in its own context, with the prompt file plus the base, the
   head and the repository path. If the change edits a prompt file, use the version at the base; if
   the file is new, use the new version and say so in the result.
   - [`references/security-agent.md`](references/security-agent.md)
   - [`references/privacy-guardian.md`](references/privacy-guardian.md)

   A tool without subagents runs the two prompts one after the other. The agents may concentrate on
   the commits since the last head that both of them reviewed, and read the whole diff where those
   commits touch it. If there is no such head, history was rewritten or the base changed,
   they review the whole diff.

3. Check each finding against the code. Fix it, with a test that fails on the old code where the
   behavior can be tested, or reject it with a reason. Only the owner decides to leave a confirmed
   finding open.
4. Every fix makes a new head. Run both agents again on it, whatever kind of file changed. Push only
   a commit that both agents reviewed and whose findings are all fixed, rejected or left open by the
   owner. If an agent cannot run, do not push; tell the owner.
5. Record the result in the pull request body under "Eigenprüfung", right after the push: base and
   head SHA, each agent's signal, and what was fixed, rejected or left open. Do not paste raw
   transcripts. Report an exploitable problem that is not fixed yet to the owner privately (see
   `SECURITY.md`); the pull request then says only that one item was reported privately.

Entire does not review drafts. Mark the pull request ready once CI is green, then wait for Entire's
result.

Do not switch the target branch of an open pull request: CI and Entire results would still belong to
the old one. Close it and open a new pull request against the new target. Do the same when GitHub
switched it automatically because the parent branch was merged and deleted.

## Before any merge

"Eigenprüfung" must name exactly the current head commit and the current base. Commits made on
GitHub, such as "Update branch" or an accepted suggestion, skip the steps above; run them first.

## Before merging into another pull request's branch

Merging a fix into another branch closes its trail, so an unfinished review is lost. All of these
must also hold for the current head commit:

- CI is green.
- "Entire Gates" is green, including the owner's approval. This alone is not enough: the gate does
  not block on a skipped review and is neutral without a trail.
- The owner confirmed that the trail shows a completed run of every enabled Entire agent on this
  commit. GitHub cannot show this: the agents finish at different times, a review from one says
  nothing about the others, and an agent that finds nothing posts nothing.
- The owner gave the instruction to merge.

If one does not hold, stop and tell the owner.
