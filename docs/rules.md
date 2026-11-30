# systemdguard rules

<!-- Generated from src/rules.rs by `UPDATE_DOCS=1 cargo test --test docs`. Do not edit by hand. -->

Severity is the default; override it per rule in `.systemdguard.conf` (`[Severity]` section). Suppress a finding with a `# systemdguard: ignore SDxxx` comment on the line above (above a `[Section]` header it covers the whole section), or `# systemdguard: ignore-file`.

| ID | Name | Severity | Category |
|---|---|---|---|
| [SD001](#sd001) | `syntax-error` | error | syntax |
| [SD002](#sd002) | `unknown-section` | error | schema |
| [SD003](#sd003) | `unknown-directive` | error | schema |
| [SD004](#sd004) | `deprecated-directive` | warning | deprecation |
| [SD005](#sd005) | `duplicate-directive` | warning | correctness |
| [SD006](#sd006) | `directive-in-wrong-section` | error | schema |
| [SD007](#sd007) | `trailing-comment` | warning | correctness |
| [SD101](#sd101) | `invalid-boolean` | error | value |
| [SD102](#sd102) | `invalid-timespan` | error | value |
| [SD103](#sd103) | `invalid-enum-value` | error | value |
| [SD104](#sd104) | `relative-exec-path` | error | exec |
| [SD105](#sd105) | `exec-shell-syntax` | warning | exec |
| [SD106](#sd106) | `invalid-specifier` | error | value |
| [SD107](#sd107) | `strftime-specifier` | warning | exec |
| [SD108](#sd108) | `invalid-environment` | error | value |
| [SD201](#sd201) | `service-missing-execstart` | error | semantics |
| [SD202](#sd202) | `multiple-execstart` | error | semantics |
| [SD203](#sd203) | `oneshot-restart` | error | semantics |
| [SD204](#sd204) | `dbus-missing-busname` | error | semantics |
| [SD205](#sd205) | `forking-without-pidfile` | info | semantics |
| [SD206](#sd206) | `dependency-without-ordering` | warning | semantics |
| [SD207](#sd207) | `network-online-not-wanted` | warning | semantics |
| [SD208](#sd208) | `not-installable` | info | semantics |
| [SD209](#sd209) | `timer-without-trigger` | error | semantics |
| [SD210](#sd210) | `socket-without-listen` | error | semantics |
| [SD211](#sd211) | `path-without-trigger` | error | semantics |
| [SD212](#sd212) | `missing-description` | info | style |
| [SD301](#sd301) | `runs-as-root` | info | hardening |
| [SD302](#sd302) | `no-new-privileges-missing` | info | hardening |
| [SD303](#sd303) | `protect-system-missing` | info | hardening |
| [SD304](#sd304) | `private-tmp-missing` | info | hardening |
| [SD305](#sd305) | `protect-home-missing` | info | hardening |
| [SD306](#sd306) | `secret-in-environment` | warning | security |
| [SD401](#sd401) | `match-section-empty` | error | network |
| [SD402](#sd402) | `netdev-missing-name-kind` | error | network |

## SD001

**syntax-error** · error · syntax

A line systemd cannot parse: a malformed section header, a line without `=`, or an assignment before the first section. systemd logs a warning and silently ignores the line.

**Fix:** Fix the line; every assignment must be `Key=Value` inside a `[Section]`

## SD002

**unknown-section** · error · schema

The section is not valid for this file type (often a typo such as `[Sevice]`), so systemd ignores every setting in it.

**Fix:** Rename the section (see the suggestion), or prefix custom sections with `X-`

## SD003

**unknown-directive** · error · schema

The directive is not known to systemd in this section (typo, wrong case, or a setting from another tool). systemd only logs `Unknown key name` and ignores it, so the setting silently has no effect.

**Fix:** Fix the spelling (keys are case-sensitive), or prefix custom keys with `X-`

## SD004

**deprecated-directive** · warning · deprecation

The directive is deprecated or a legacy alias (for example cgroup-v1 `MemoryLimit=`, `CPUShares=`, `StartLimitInterval=` in `[Service]`). Some are ignored entirely on current systemd.

**Fix:** Use the replacement named in the message

## SD005

**duplicate-directive** · warning · correctness

A single-value directive is assigned more than once in the same section; only the last assignment takes effect, which usually hides a mistake.

**Fix:** Remove the earlier assignment

## SD006

**directive-in-wrong-section** · error · schema

The directive exists, but in a different section of this file type (for example `WantedBy=` under `[Unit]`, or `After=` under `[Service]`). systemd ignores it where it is.

**Fix:** Move the line to the section named in the message

## SD007

**trailing-comment** · warning · correctness

systemd has no trailing comments: ` # text` after a value becomes part of the value (for `ExecStart=` it is passed to the program as arguments).

**Fix:** Put the comment on its own line above the setting

## SD101

**invalid-boolean** · error · value

A boolean directive has a value systemd does not accept, so the assignment is ignored.

**Fix:** Use one of yes/no, true/false, on/off, 1/0

## SD102

**invalid-timespan** · error · value

A time-span directive has a value systemd cannot parse (units are case-sensitive: `5s`, `2min`, `1h 30min`; `5S` or `5mins` are invalid).

**Fix:** Use a number with a systemd time unit (us, ms, s, min, h, d, w, M, y) or `infinity`

## SD103

**invalid-enum-value** · error · value

An enumerated directive (`Type=`, `Restart=`, `KillMode=`, `ProtectSystem=`, `StandardOutput=`, ...) has a value systemd does not accept.

**Fix:** Use one of the values listed in the message

## SD104

**relative-exec-path** · error · exec

The command in an `Exec*=` line is a relative path such as `./run.sh` or `bin/app`. systemd only accepts absolute paths or bare program names, so the unit fails to load.

**Fix:** Use an absolute path, e.g. `/opt/app/bin/app`, optionally with `WorkingDirectory=`

## SD105

**exec-shell-syntax** · warning · exec

An `Exec*=` line uses shell syntax (pipes, `&&`, redirections, `$(...)`), but systemd does not run commands through a shell; the operators are passed as literal arguments.

**Fix:** Wrap the command in `/bin/sh -c '...'`, or move the logic into a script

## SD106

**invalid-specifier** · error · value

A `%` specifier that systemd does not know; the unit fails to load with `Failed to resolve unit specifiers`.

**Fix:** Use a documented specifier (see systemd.unit(5)) or write `%%` for a literal percent sign

## SD107

**strftime-specifier** · warning · exec

A `date +%Y`-style format in an `Exec*=` line: systemd expands `%Y`, `%H`, `%m`, ... as unit specifiers before the command runs, so the program never sees the format.

**Fix:** Escape each percent sign as `%%`, e.g. `date +%%Y-%%m-%%d`

## SD108

**invalid-environment** · error · value

An `Environment=` word is not a valid `NAME=value` assignment (missing `=`, or an invalid variable name); systemd ignores it.

**Fix:** Write `Environment=NAME=value`, quoting assignments that contain spaces: `Environment="A=1 2"`

## SD201

**service-missing-execstart** · error · semantics

The service has no usable `ExecStart=`: either none at all with a non-oneshot `Type=`, or no `ExecStart=`, `ExecStop=` and `SuccessAction=`. systemd refuses to load it.

**Fix:** Add `ExecStart=`, or use `Type=oneshot` with the commands you need

## SD202

**multiple-execstart** · error · semantics

More than one `ExecStart=` is only allowed for `Type=oneshot`; systemd refuses to load the service.

**Fix:** Keep a single `ExecStart=` (move setup steps to `ExecStartPre=`), or use `Type=oneshot`. In drop-ins, reset with an empty `ExecStart=` first

## SD203

**oneshot-restart** · error · semantics

`Restart=always` or `Restart=on-success` is not allowed for `Type=oneshot` services; systemd refuses to load the unit.

**Fix:** Use `Restart=on-failure`, or a timer for periodic runs

## SD204

**dbus-missing-busname** · error · semantics

`Type=dbus` requires `BusName=`; systemd refuses to load the service without it.

**Fix:** Add `BusName=` with the well-known D-Bus name the service acquires

## SD205

**forking-without-pidfile** · info · semantics

`Type=forking` without `PIDFile=` makes systemd guess the main PID, which can pick the wrong process.

**Fix:** Add `PIDFile=`, or run the daemon in the foreground with `Type=simple`/`exec`/`notify`

## SD206

**dependency-without-ordering** · warning · semantics

`Requires=`/`BindsTo=`/`Requisite=` only pull a unit in; without `After=` both units start in parallel, so the dependency may not be up yet.

**Fix:** Add the same unit to `After=` (or `Before=` if this unit must start first)

## SD207

**network-online-not-wanted** · warning · semantics

`After=network-online.target` only orders; without `Wants=network-online.target` the target is usually never started, so the unit does not actually wait for the network.

**Fix:** Add `Wants=network-online.target` next to the `After=` line

## SD208

**not-installable** · info · semantics

This timer/socket/path unit has no `[Install]` section with `WantedBy=` (or similar), so `systemctl enable` does nothing and it never triggers after boot.

**Fix:** Add `[Install]` with `WantedBy=timers.target` (timers), `sockets.target` (sockets) or `paths.target` (paths)

## SD209

**timer-without-trigger** · error · semantics

The timer has no `OnCalendar=`, `OnActiveSec=`, `OnBootSec=`, `OnStartupSec=`, `OnUnitActiveSec=`, `OnUnitInactiveSec=`, `OnClockChange=` or `OnTimezoneChange=`; systemd refuses to load it.

**Fix:** Add at least one trigger, e.g. `OnCalendar=daily`

## SD210

**socket-without-listen** · error · semantics

The socket unit has no `Listen*=` directive; systemd refuses to load it.

**Fix:** Add `ListenStream=`, `ListenDatagram=`, ... with the address to listen on

## SD211

**path-without-trigger** · error · semantics

The path unit has no `PathExists=`, `PathExistsGlob=`, `PathChanged=`, `PathModified=` or `DirectoryNotEmpty=`; systemd refuses to load it.

**Fix:** Add the path condition to watch

## SD212

**missing-description** · info · style

The unit has no `Description=`; `systemctl status` and the journal then show only the file name.

**Fix:** Add `Description=` under `[Unit]`

## SD301

**runs-as-root** · info · hardening

The service sets neither `User=` nor `DynamicUser=yes`, so it runs as root.

**Fix:** Set `User=` to an unprivileged account, or `DynamicUser=yes`

## SD302

**no-new-privileges-missing** · info · hardening

`NoNewPrivileges=yes` is not set, so the service and its children can gain privileges via setuid binaries or file capabilities.

**Fix:** Add `NoNewPrivileges=yes`

## SD303

**protect-system-missing** · info · hardening

`ProtectSystem=` is not set (or is off), so the service can write to /usr, /boot and /etc.

**Fix:** Add `ProtectSystem=strict` (with `ReadWritePaths=` for what it needs) or `ProtectSystem=full`

## SD304

**private-tmp-missing** · info · hardening

`PrivateTmp=yes` is not set, so the service shares /tmp with every other process (symlink and race attacks, data leaks).

**Fix:** Add `PrivateTmp=yes`

## SD305

**protect-home-missing** · info · hardening

`ProtectHome=` is not set, so the service can read users' home directories.

**Fix:** Add `ProtectHome=yes` (or `read-only`/`tmpfs`)

## SD306

**secret-in-environment** · warning · security

A secret-looking variable (`*PASSWORD*`, `*TOKEN*`, `*SECRET*`, `*API_KEY*`, ...) is set inline with `Environment=`. Unit files are world-readable and `systemctl show` exposes the value to every local user.

**Fix:** Use `LoadCredential=`/`SetCredentialEncrypted=` or an `EnvironmentFile=` readable only by root

## SD401

**match-section-empty** · error · network

The `.network`/`.link` file has no settings in `[Match]`. systemd-networkd/udev ignore such files entirely.

**Fix:** Add a match such as `Name=eth0`; to match every interface use `Name=*` (.network) or `OriginalName=*` (.link)

## SD402

**netdev-missing-name-kind** · error · network

The `.netdev` file lacks `Name=` or `Kind=` in `[NetDev]`; systemd-networkd ignores it.

**Fix:** Set both `Name=` and `Kind=` (e.g. `Kind=bridge`) in `[NetDev]`
