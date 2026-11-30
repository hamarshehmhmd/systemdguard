# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-11-30

### Added

- First release: an offline linter for systemd unit files (`.service`, `.socket`, `.timer`, `.path`, `.mount`, `.automount`, `.swap`, `.slice`, `.scope`, `.target`), drop-ins (`*.d/*.conf`) and systemd-networkd / udev `.network`, `.netdev` and `.link` files.
- 35 rules covering syntax, schema, values, `Exec*=` pitfalls, load-refusing semantics, ordering mistakes, networkd `[Match]`/`[NetDev]` requirements, hardening advice and inline secrets.
- Directive tables (2,471 section/key pairs) generated from systemd's gperf sources by `scripts/gen_directives.py`.
- Output formats: human, JSON, SARIF 2.1.0 and GitHub annotations. Inline `# systemdguard: ignore` comments and a `.systemdguard.conf` config file.
- Composite GitHub Action with checksum-verified binary download and optional SARIF upload, plus a pre-commit hook.
- Prebuilt binaries for Linux (x86_64 gnu/musl, aarch64), macOS (x86_64, arm64) and Windows (x86_64).

[Unreleased]: https://github.com/hamarshehmhmd/systemdguard/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/hamarshehmhmd/systemdguard/releases/tag/v0.1.0
