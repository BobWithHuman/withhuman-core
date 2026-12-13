# Contributing to WithHuman

We welcome bug reports, documentation improvements, and code contributions.

## Where to start

Issues labelled [`good first issue`](https://github.com/BobWithHuman/withhuman-core/issues?q=is%3Aopen+label%3A%22good+first+issue%22)
are small and say which files to touch. Most of them fall into one of these:

| You want to | Read | Label |
|---|---|---|
| Support a coding agent we don't cover | [Adding an agent](docs/contributing/new-agent.md) | `agent` |
| Run the engine with your own decision model | [Adding a decision model](docs/contributing/decision-model.md) | `decision model` |
| Mask a kind of secret the engine misses | [Adding a secret pattern](docs/contributing/secret-masking.md) | `masking` |
| Fix how a tool is classified | [Classifying tools](docs/contributing/tool-categories.md) | `tool categories` |

A wrong verdict is worth reporting even without a fix: use the **Wrong verdict** issue form and
include the call and what the agent read before it. Questions go to
[Discussions](https://github.com/BobWithHuman/withhuman-core/discussions), and the
[roadmap](https://github.com/orgs/BobWithHuman/projects) shows what we are working on.

## Contributions

Submit changes through a GitHub pull request. If you plan to work on an
existing issue, leave a comment so others know you're working on it. For a
larger change, open an issue first to discuss the approach with the maintainers.

## Pull Request Checklist

- Branch from `main` and rebase onto the latest `main` if you need to resolve
  conflicts.
- Keep the pull request focused and group related changes into small commits.
- Use the title format `type(scope): summary`, for example
  `fix(client): handle missing hook configuration`. The scope is optional.
  CI accepts `feat`, `fix`, `docs`, `chore`, `ci`, `test`, `build`,
  `perf`, `refactor`, and `revert`.
- Fill in the pull request template with what changed, how you verified it,
  and any related issue. Use `Fixes #123` if the pull request closes an issue.
- Add or update tests that cover the bug or feature. For Rust changes, run
  the relevant checks from the repository root.

  ```sh
  cargo fmt --all -- --check
  cargo clippy --all-targets --all-features -- -D warnings
  cargo nextest run --no-tests=pass --test-threads=1
  ```

  The test command requires `cargo-nextest`. See the [CI workflow] for
  PostgreSQL and Redis setup for integration tests and checks for other
  parts of the repository.

- If you need a review or help with a failing check, ask in the pull request
  and include the relevant context.

## Conduct

Follow the [Code of Conduct] when participating in project spaces.

## Communication

Use [GitHub Issues] for bug reports, feature requests, and discussions about
proposed changes. When reporting a bug, include the version or commit you
used, steps to reproduce it, and what you expected to happen.

[CI workflow]: .github/workflows/ci.yml
[Code of Conduct]: CODE_OF_CONDUCT.md
[GitHub Issues]: https://github.com/BobWithHuman/withhuman-core/issues