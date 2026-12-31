---
name: mitch-pr-review
description: Use before every push to a miTch pull request, including pull requests that target another feature branch, and before merging one pull request into another's branch. Runs the Security Agent and the miTch Privacy & Protocol Invariant Guardian on the diff, so findings are fixed before Entire or GitHub sees them.
---

# miTch PR review

Two read-only review agents run on every pull request before it is pushed. They come on top of
Entire and never replace "Entire Gates".

## Before a push

1. Fix the range: `base` is `git merge-base <target branch> HEAD`, `head` is the commit to push.
   For a pull request into another feature branch, the target is that branch, not `master`.
2. Run both agents in parallel, each in its own context, with the prompt file as written plus the
   base, the head and the repository path:
   - [`references/security-agent.md`](references/security-agent.md)
   - [`references/privacy-guardian.md`](references/privacy-guardian.md)

   A tool without subagents runs the two prompts one after the other. For a later push to the same
   pull request, review the new commits, and read the whole diff where they touch it.

3. Check each finding against the code. Fix the confirmed ones with a test that fails on the old
   code. Give a reason for each one you reject.
4. If a fix changed code, run the affected agent again on the new head.
5. Record the result in the pull request body under "Eigenprüfung": base and head SHA, each
   agent's signal, and what was fixed, rejected or left open. Do not paste raw transcripts. Describe
   an exploitable problem that is already on `master` to the owner privately (see `SECURITY.md`),
   not in the pull request.

Entire does not review drafts. Mark the pull request ready once both agents and CI are clean, then
wait for Entire's result.

If an agent did not run, write "nicht gelaufen" and why. Never report it as passed.

## Before merging into another pull request's branch

Merging a fix into another branch closes its trail, so an unfinished review is lost. First run:

```bash
node scripts/check-entire-review.mjs <pr-number>
```

Exit code 0 means only that at least one Entire agent posted a review of the current head; the
trail shows which agents were skipped. If it says "No findings, but no posted review", ask the
owner to confirm in the trail that the agents ran on this commit.

Also required: green CI, "Entire Gates" green including the owner's approval, and the owner's
instruction to merge. "Skipped", "neutral" and "no trail" do not count as reviewed: stop and tell
the owner.
