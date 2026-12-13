<!--
Title: `type(scope): what changed`, for example `fix(decision): classify Skill as a delegate`.
type is one of feat, fix, docs, chore, ci, test, build, perf, refactor, revert; the scope is optional.
The title becomes the commit message when this is merged, and a check enforces the format.
-->

## What changed

## How you checked it

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --all-targets --all-features -- -D warnings`
- [ ] `cargo nextest run`

## Related issue

Fixes #
