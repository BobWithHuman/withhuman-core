# Adding a secret pattern

Before anything is stored or sent to the decision model, the engine finds secrets and personal
data in prompts, tool input and tool output and masks them. A key that has no pattern goes into
the graph as plain text, so every pattern added closes a real gap.

The patterns live in `crates/common/src/tokens.rs`:

| Function | Finds |
|---|---|
| `credentials` | JWTs, provider keys with a fixed prefix (`AKIA…`, `ghp_…`, `sk-…`), `api_key=…` style assignments, passwords |
| `endpoints` | URLs, and the password inside a URL or a `password=` parameter |
| `private_keys` | PEM private key blocks |
| `personal_ids`, `financial_ids`, `device_ids` | Resident numbers, card and account numbers, IMEI and similar |

Most new provider tokens go into the `prefixed` expression in `credentials`. It is one
alternation; add yours as another branch.

## How to add one

1. Find the token's documented format. Link the provider's page in the PR.
2. Match as tightly as the format allows: the fixed prefix and the exact length or character set.
   A loose pattern masks ordinary text and makes the graph harder to read.
3. Add a test in `crates/common/tests/tokens.rs` with a made-up value of the right shape. Assert it
   is found as `api_key` (or the kind you used) and that the raw value is gone from the output.
4. Add a near miss too: the same prefix with the wrong length, or the prefix in a normal word.
   It should not match.

```sh
cargo nextest run -p withhuman-common
```

Use fake values that only look real. Never paste a working key, even a revoked one.
