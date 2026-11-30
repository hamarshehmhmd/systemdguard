# systemdguard

[![CI](https://github.com/hamarshehmhmd/systemdguard/actions/workflows/ci.yml/badge.svg)](https://github.com/hamarshehmhmd/systemdguard/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/hamarshehmhmd/systemdguard)](https://github.com/hamarshehmhmd/systemdguard/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**A fast, offline linter for systemd unit files, drop-ins and systemd-networkd `.network` / `.netdev` / `.link` files.** One static binary. It runs on macOS, Windows and minimal CI containers, with no systemd needed. Output formats: human, JSON, SARIF (GitHub code scanning) and GitHub annotations.

systemd is forgiving in the worst way. A typo such as `Enviroment=`, `WantedBy=` under `[Unit]`, `RestartSec=5S`, a `# comment` at the end of an `ExecStart=` line, or `date +%Y` inside a command does not fail anything. systemd logs a line on the target host and carries on, so the setting quietly does nothing. You find out in production.

`systemd-analyze verify` only runs on a Linux host that has systemd as PID 1. It needs the referenced binaries to exist, passes unknown keys with a warning, and has no check for `.network` files at all ([systemd#31984](https://github.com/systemd/systemd/issues/31984), [systemd#11651](https://github.com/systemd/systemd/issues/11651)). systemdguard checks the files themselves, wherever they live: in your repo, your Ansible role, your Debian packaging, or your Yocto layer.

```text
$ systemdguard deploy/
deploy/app.service:4:10  warning  SD206  Requires=redis.service without After=redis.service; both units start in parallel
deploy/app.service:6:1   error    SD006  WantedBy= belongs in [Install], not [Unit]; systemd ignores it here
deploy/app.service:8:1   error    SD002  unknown section [Sevice] in a .service file; did you mean [Service]?
deploy/app.service:14:11 error    SD104  ExecStart= command `./bin/server` is a relative path; systemd requires an absolute path (or a bare program name)
deploy/app.service:14:31 warning  SD007  `# start the server` after ExecStart= is not a comment; systemd makes it part of the value
deploy/app.service:17:12 error    SD102  RestartSec= expects a time span such as `30s`, `5min` or `1h 30min`, got `5S`
deploy/app.service:22:1  error    SD003  unknown directive Enviroment= in [Service]; did you mean Environment=?
deploy/app.service:26:50 warning  SD107  `%Y` in ExecStartPre= is expanded by systemd as a unit specifier, not by date(1); write `%%Y`
```

## What it checks

There are 35 rules ([full reference](docs/rules.md)):

- **Schema.** Every section and directive is checked against tables **generated from systemd's own source** (`load-fragment-gperf`, `networkd-network-gperf`, `netdev-gperf`, `link-config-gperf`), giving 2,400+ directives. The checks cover unknown sections and keys with "did you mean" hints, case mistakes, directives in the wrong section, and deprecated settings with their replacements (`MemoryLimit=` → `MemoryMax=`, `CPUShares=` → `CPUWeight=`, `[DHCP]` → `[DHCPv4]`, ...).
- **Values.** Booleans, time spans (`5S` and `5mins` are invalid), enums (`Type=`, `Restart=`, `KillMode=`, `StandardOutput=`, ...), unknown `%` specifiers and `Environment=` syntax.
- **`Exec*=` lines.** Relative command paths, shell syntax used without a shell (`|`, `&&`, `>`, `$(...)`), and `date +%Y` formats that systemd expands as specifiers.
- **Semantics that make systemd refuse the unit.** A missing `ExecStart=`, several `ExecStart=` lines outside `Type=oneshot`, `Type=oneshot` with `Restart=always`, `Type=dbus` without `BusName=`, timers without a trigger, sockets without `Listen*=`, and path units with nothing to watch.
- **Classic mistakes.** `Requires=` without `After=`, `After=network-online.target` without `Wants=`, trigger units that cannot be enabled, and drop-ins that add an `ExecStart=` without resetting it first.
- **networkd.** An empty `[Match]` section (networkd ignores such files), and `.netdev` files without `Name=`/`Kind=`.
- **Hardening and secrets.** Info-level advice that never fails CI by default: running as root, missing `NoNewPrivileges=`, `ProtectSystem=`, `PrivateTmp=` and `ProtectHome=`. Plus a warning for secrets set inline with `Environment=`, which any local user can read via `systemctl show`.

It was checked against the 245 unit and network files shipped by systemd 257 and Debian 13 (trixie), the 460 unit files on GitHub's `ubuntu-latest` runner (checked in CI on every push), and units from Docker, containerd, Caddy, Tailscale, Grafana, Vault, Syncthing and node_exporter. That run found **zero false-positive errors**. The only warnings were real deprecations and one missing `Wants=network-online.target` pattern.

## Install

**Prebuilt binaries** for Linux (x86_64 glibc and musl, aarch64), macOS (Intel and Apple silicon) and Windows are attached to every [release](https://github.com/hamarshehmhmd/systemdguard/releases), along with `SHA256SUMS`:

```sh
v=v0.1.0; t=x86_64-unknown-linux-musl
curl -sSLO "https://github.com/hamarshehmhmd/systemdguard/releases/download/$v/systemdguard-$v-$t.tar.gz"
tar xzf "systemdguard-$v-$t.tar.gz" && sudo mv "systemdguard-$v-$t/systemdguard" /usr/local/bin/
```

**From source** (Rust 1.88+):

```sh
cargo install --git https://github.com/hamarshehmhmd/systemdguard --tag v0.1.0
```

## Usage

```sh
systemdguard                         # lint every unit/network file under the current directory
systemdguard deploy/ roles/*/files   # files or directories
systemdguard --type service app.service.in   # templates with unusual names
systemdguard --format sarif > systemdguard.sarif
systemdguard --fail-on error         # only errors fail (default: warning)
systemdguard --no-hardening          # skip the SD301-SD305 hardening advice
systemdguard rules                   # list rules
systemdguard explain SD206           # rule details and fix
```

Directory scans pick up `*.service`, `*.socket`, `*.timer`, `*.path`, `*.mount`, `*.automount`, `*.swap`, `*.slice`, `*.scope` and `*.target` files. They also find drop-ins (`foo.service.d/*.conf`) and `*.network`, `*.netdev` and `*.link` files, and skip `.git`, `node_modules`, `target` and `vendor`. Drop-ins are partial by design, so the "is this unit complete?" checks are skipped for them.

Exit codes: `0` means no findings at or above `--fail-on`, `1` means findings, and `2` means a usage, configuration or I/O error.

### Suppressing findings

```ini
# systemdguard: ignore SD301 SD303
[Service]
ExecStart=/usr/bin/legacy-daemon
# systemdguard: ignore SD004
MemoryLimit=1G
```

A comment applies to the next line. Placed above a `[Section]` header, it covers the whole section. `# systemdguard: ignore-file` skips the file.

### Configuration

`.systemdguard.conf` in the working directory uses systemd's own syntax:

```ini
[systemdguard]
FailOn=warning
Ignore=SD212 SD301
IgnorePaths=examples/** vendor/**

[Severity]
SD206=error
SD302=warning
```

## GitHub Action

```yaml
- uses: hamarshehmhmd/systemdguard@v0.1.0
  with:
    paths: deploy/           # default: repository root
    fail-on: warning
    upload-sarif: "true"     # optional: send findings to code scanning (needs security-events: write)
```

The action downloads the release binary for the runner and verifies it against `SHA256SUMS`. With `format: github` (the default), findings appear as inline PR annotations.

## pre-commit

```yaml
- repo: https://github.com/hamarshehmhmd/systemdguard
  rev: v0.1.0
  hooks:
    - id: systemdguard
```

The hook builds from source with cargo, so a Rust toolchain is needed.

## How it compares

| | systemdguard | `systemd-analyze verify` | [systemdlint](https://github.com/priv-kweihmann/systemdlint) |
|---|---|---|---|
| Runs without systemd (macOS, Windows, containers) | ✅ | ❌ | ✅ |
| `.network` / `.netdev` / `.link` | ✅ | ❌ | ❌ |
| Directive tables generated from systemd source | ✅ | ✅ | hand-maintained |
| SARIF / GitHub annotations | ✅ | ❌ | ❌ |
| Single static binary, no runtime | ✅ | n/a | Python |
| Needs referenced binaries to exist | no | yes | no |

`systemd-analyze verify` remains the authority on a real host. systemdguard is the fast pre-merge gate that catches mistakes before they get there.

## Limitations

- The directive tables track systemd `main`, so a key that systemdguard accepts may still be too new for the systemd on your target distro. Version-aware checks are on the roadmap.
- `OnCalendar=` expressions, `ListenStream=` addresses and most networkd values are not validated yet. Contributions are welcome; see the [good first issues](https://github.com/hamarshehmhmd/systemdguard/labels/good%20first%20issue).
- Podman Quadlet files (`.container`, `.volume`, ...) are not supported yet.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). New rules, false-positive reports and directive-table updates are especially welcome. Please follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## License

[MIT](LICENSE) © Mohammad Hamarsheh. The directive tables in `src/directives.rs` contain only key names and parser kinds extracted from systemd (LGPL-2.1-or-later). They are facts about systemd's configuration interface; no systemd code is included.
