# Contributing

Thanks for helping! Issues and PRs are welcome. New rules, false-positive reports and directive-table updates are especially useful.

## Development

```sh
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test
cargo run -- --no-config tests/fixtures      # try it on the fixtures
cargo run -- explain SD206
```

All three checks must pass. CI runs them on Linux, macOS and Windows, checks the MSRV (Rust 1.88), and runs the freshly built binary on the clean fixtures and on the unit files of an Ubuntu runner.

## Project layout

| Path | What |
|------|------|
| `src/parser.rs` | systemd INI syntax parser (sections, continuations, comments) with positions |
| `src/directives.rs` | **generated** directive tables (do not edit by hand) |
| `src/data.rs` | file types, enum values, deprecation replacements, time-span grammar |
| `src/rules.rs` | rule catalogue (`RULES`) and all checks |
| `src/lib.rs` | `lint_str`, inline ignores, file discovery |
| `src/config.rs` | `.systemdguard.conf` |
| `src/output.rs` | human / json / sarif / github formatters, `rules` and `explain` |
| `scripts/gen_directives.py` | regenerates `src/directives.rs` from a systemd checkout |
| `tests/fixtures/` | `good/` (must stay clean), `bad/`, `network/`, `dropin/`, `ignored/`, `templates/` |

## Adding a rule

1. If the rule is not obvious, open a "New rule" issue first so we can agree on scope and severity.
2. Append an entry to `RULES` in `src/rules.rs` with the next free ID in its group (`SD0xx` syntax/schema, `SD1xx` values and exec, `SD2xx` semantics, `SD3xx` hardening and security, `SD4xx` networkd). IDs are stable: they are never reused or renumbered.
3. Implement the check. Report the most specific line and column, so that positions and inline ignores are precise.
4. Add a fixture that triggers the rule and a focused test in `tests/lint.rs`, and keep `tests/fixtures/good/` clean.
5. Run `UPDATE_DOCS=1 cargo test --test docs` to regenerate `docs/rules.md`, then update `CHANGELOG.md`.

Keep false positives low. When in doubt, use `info` severity. Base facts on systemd's man pages or source and link them in the PR. Before opening the PR, it helps to run the binary on a real system: `cargo run -- --no-hardening /lib/systemd/system /usr/lib/systemd/network`.

## Updating the directive tables

```sh
git clone --depth 1 https://github.com/systemd/systemd /tmp/systemd
python3 scripts/gen_directives.py /tmp/systemd "$(git -C /tmp/systemd rev-parse HEAD)" > src/directives.rs
cargo fmt && cargo test
```

## Commits and PRs

- Keep PRs small and focused with a clear description, and fill in the PR template.
- Conventional-ish commit subjects (`feat:`, `fix:`, `docs:`, `ci:`) are appreciated.
- By contributing you agree that your work is licensed under the MIT license.
