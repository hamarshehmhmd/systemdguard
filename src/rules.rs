//! Rule catalogue and checks.

use crate::config::Config;
use crate::data::{self, FileType};
use crate::parser::{Document, Entry};
use crate::{Finding, Severity};

/// Static metadata for a rule.
#[derive(Debug, Clone, Copy)]
pub struct Rule {
    pub id: &'static str,
    pub name: &'static str,
    pub severity: Severity,
    pub category: &'static str,
    pub description: &'static str,
    pub fix: &'static str,
}

macro_rules! rule {
    ($id:literal, $name:literal, $sev:ident, $cat:literal, $desc:literal, $fix:literal) => {
        Rule {
            id: $id,
            name: $name,
            severity: Severity::$sev,
            category: $cat,
            description: $desc,
            fix: $fix,
        }
    };
}

/// Every rule, in ID order.
pub const RULES: &[Rule] = &[
    rule!(
        "SD001",
        "syntax-error",
        Error,
        "syntax",
        "A line systemd cannot parse: a malformed section header, a line without `=`, or an assignment before the first section. systemd logs a warning and silently ignores the line.",
        "Fix the line; every assignment must be `Key=Value` inside a `[Section]`"
    ),
    rule!(
        "SD002",
        "unknown-section",
        Error,
        "schema",
        "The section is not valid for this file type (often a typo such as `[Sevice]`), so systemd ignores every setting in it.",
        "Rename the section (see the suggestion), or prefix custom sections with `X-`"
    ),
    rule!(
        "SD003",
        "unknown-directive",
        Error,
        "schema",
        "The directive is not known to systemd in this section (typo, wrong case, or a setting from another tool). systemd only logs `Unknown key name` and ignores it, so the setting silently has no effect.",
        "Fix the spelling (keys are case-sensitive), or prefix custom keys with `X-`"
    ),
    rule!(
        "SD004",
        "deprecated-directive",
        Warning,
        "deprecation",
        "The directive is deprecated or a legacy alias (for example cgroup-v1 `MemoryLimit=`, `CPUShares=`, `StartLimitInterval=` in `[Service]`). Some are ignored entirely on current systemd.",
        "Use the replacement named in the message"
    ),
    rule!(
        "SD005",
        "duplicate-directive",
        Warning,
        "correctness",
        "A single-value directive is assigned more than once in the same section; only the last assignment takes effect, which usually hides a mistake.",
        "Remove the earlier assignment"
    ),
    rule!(
        "SD006",
        "directive-in-wrong-section",
        Error,
        "schema",
        "The directive exists, but in a different section of this file type (for example `WantedBy=` under `[Unit]`, or `After=` under `[Service]`). systemd ignores it where it is.",
        "Move the line to the section named in the message"
    ),
    rule!(
        "SD007",
        "trailing-comment",
        Warning,
        "correctness",
        "systemd has no trailing comments: ` # text` after a value becomes part of the value (for `ExecStart=` it is passed to the program as arguments).",
        "Put the comment on its own line above the setting"
    ),
    rule!(
        "SD101",
        "invalid-boolean",
        Error,
        "value",
        "A boolean directive has a value systemd does not accept, so the assignment is ignored.",
        "Use one of yes/no, true/false, on/off, 1/0"
    ),
    rule!(
        "SD102",
        "invalid-timespan",
        Error,
        "value",
        "A time-span directive has a value systemd cannot parse (units are case-sensitive: `5s`, `2min`, `1h 30min`; `5S` or `5mins` are invalid).",
        "Use a number with a systemd time unit (us, ms, s, min, h, d, w, M, y) or `infinity`"
    ),
    rule!(
        "SD103",
        "invalid-enum-value",
        Error,
        "value",
        "An enumerated directive (`Type=`, `Restart=`, `KillMode=`, `ProtectSystem=`, `StandardOutput=`, ...) has a value systemd does not accept.",
        "Use one of the values listed in the message"
    ),
    rule!(
        "SD104",
        "relative-exec-path",
        Error,
        "exec",
        "The command in an `Exec*=` line is a relative path such as `./run.sh` or `bin/app`. systemd only accepts absolute paths or bare program names, so the unit fails to load.",
        "Use an absolute path, e.g. `/opt/app/bin/app`, optionally with `WorkingDirectory=`"
    ),
    rule!(
        "SD105",
        "exec-shell-syntax",
        Warning,
        "exec",
        "An `Exec*=` line uses shell syntax (pipes, `&&`, redirections, `$(...)`), but systemd does not run commands through a shell; the operators are passed as literal arguments.",
        "Wrap the command in `/bin/sh -c '...'`, or move the logic into a script"
    ),
    rule!(
        "SD106",
        "invalid-specifier",
        Error,
        "value",
        "A `%` specifier that systemd does not know; the unit fails to load with `Failed to resolve unit specifiers`.",
        "Use a documented specifier (see systemd.unit(5)) or write `%%` for a literal percent sign"
    ),
    rule!(
        "SD107",
        "strftime-specifier",
        Warning,
        "exec",
        "A `date +%Y`-style format in an `Exec*=` line: systemd expands `%Y`, `%H`, `%m`, ... as unit specifiers before the command runs, so the program never sees the format.",
        "Escape each percent sign as `%%`, e.g. `date +%%Y-%%m-%%d`"
    ),
    rule!(
        "SD108",
        "invalid-environment",
        Error,
        "value",
        "An `Environment=` word is not a valid `NAME=value` assignment (missing `=`, or an invalid variable name); systemd ignores it.",
        "Write `Environment=NAME=value`, quoting assignments that contain spaces: `Environment=\"A=1 2\"`"
    ),
    rule!(
        "SD201",
        "service-missing-execstart",
        Error,
        "semantics",
        "The service has no usable `ExecStart=`: either none at all with a non-oneshot `Type=`, or no `ExecStart=`, `ExecStop=` and `SuccessAction=`. systemd refuses to load it.",
        "Add `ExecStart=`, or use `Type=oneshot` with the commands you need"
    ),
    rule!(
        "SD202",
        "multiple-execstart",
        Error,
        "semantics",
        "More than one `ExecStart=` is only allowed for `Type=oneshot`; systemd refuses to load the service.",
        "Keep a single `ExecStart=` (move setup steps to `ExecStartPre=`), or use `Type=oneshot`. In drop-ins, reset with an empty `ExecStart=` first"
    ),
    rule!(
        "SD203",
        "oneshot-restart",
        Error,
        "semantics",
        "`Restart=always` or `Restart=on-success` is not allowed for `Type=oneshot` services; systemd refuses to load the unit.",
        "Use `Restart=on-failure`, or a timer for periodic runs"
    ),
    rule!(
        "SD204",
        "dbus-missing-busname",
        Error,
        "semantics",
        "`Type=dbus` requires `BusName=`; systemd refuses to load the service without it.",
        "Add `BusName=` with the well-known D-Bus name the service acquires"
    ),
    rule!(
        "SD205",
        "forking-without-pidfile",
        Info,
        "semantics",
        "`Type=forking` without `PIDFile=` makes systemd guess the main PID, which can pick the wrong process.",
        "Add `PIDFile=`, or run the daemon in the foreground with `Type=simple`/`exec`/`notify`"
    ),
    rule!(
        "SD206",
        "dependency-without-ordering",
        Warning,
        "semantics",
        "`Requires=`/`BindsTo=`/`Requisite=` only pull a unit in; without `After=` both units start in parallel, so the dependency may not be up yet.",
        "Add the same unit to `After=` (or `Before=` if this unit must start first)"
    ),
    rule!(
        "SD207",
        "network-online-not-wanted",
        Warning,
        "semantics",
        "`After=network-online.target` only orders; without `Wants=network-online.target` the target is usually never started, so the unit does not actually wait for the network.",
        "Add `Wants=network-online.target` next to the `After=` line"
    ),
    rule!(
        "SD208",
        "not-installable",
        Info,
        "semantics",
        "This timer/socket/path unit has no `[Install]` section with `WantedBy=` (or similar), so `systemctl enable` does nothing and it never triggers after boot.",
        "Add `[Install]` with `WantedBy=timers.target` (timers), `sockets.target` (sockets) or `paths.target` (paths)"
    ),
    rule!(
        "SD209",
        "timer-without-trigger",
        Error,
        "semantics",
        "The timer has no `OnCalendar=`, `OnActiveSec=`, `OnBootSec=`, `OnStartupSec=`, `OnUnitActiveSec=`, `OnUnitInactiveSec=`, `OnClockChange=` or `OnTimezoneChange=`; systemd refuses to load it.",
        "Add at least one trigger, e.g. `OnCalendar=daily`"
    ),
    rule!(
        "SD210",
        "socket-without-listen",
        Error,
        "semantics",
        "The socket unit has no `Listen*=` directive; systemd refuses to load it.",
        "Add `ListenStream=`, `ListenDatagram=`, ... with the address to listen on"
    ),
    rule!(
        "SD211",
        "path-without-trigger",
        Error,
        "semantics",
        "The path unit has no `PathExists=`, `PathExistsGlob=`, `PathChanged=`, `PathModified=` or `DirectoryNotEmpty=`; systemd refuses to load it.",
        "Add the path condition to watch"
    ),
    rule!(
        "SD212",
        "missing-description",
        Info,
        "style",
        "The unit has no `Description=`; `systemctl status` and the journal then show only the file name.",
        "Add `Description=` under `[Unit]`"
    ),
    rule!(
        "SD301",
        "runs-as-root",
        Info,
        "hardening",
        "The service sets neither `User=` nor `DynamicUser=yes`, so it runs as root.",
        "Set `User=` to an unprivileged account, or `DynamicUser=yes`"
    ),
    rule!(
        "SD302",
        "no-new-privileges-missing",
        Info,
        "hardening",
        "`NoNewPrivileges=yes` is not set, so the service and its children can gain privileges via setuid binaries or file capabilities.",
        "Add `NoNewPrivileges=yes`"
    ),
    rule!(
        "SD303",
        "protect-system-missing",
        Info,
        "hardening",
        "`ProtectSystem=` is not set (or is off), so the service can write to /usr, /boot and /etc.",
        "Add `ProtectSystem=strict` (with `ReadWritePaths=` for what it needs) or `ProtectSystem=full`"
    ),
    rule!(
        "SD304",
        "private-tmp-missing",
        Info,
        "hardening",
        "`PrivateTmp=yes` is not set, so the service shares /tmp with every other process (symlink and race attacks, data leaks).",
        "Add `PrivateTmp=yes`"
    ),
    rule!(
        "SD305",
        "protect-home-missing",
        Info,
        "hardening",
        "`ProtectHome=` is not set, so the service can read users' home directories.",
        "Add `ProtectHome=yes` (or `read-only`/`tmpfs`)"
    ),
    rule!(
        "SD306",
        "secret-in-environment",
        Warning,
        "security",
        "A secret-looking variable (`*PASSWORD*`, `*TOKEN*`, `*SECRET*`, `*API_KEY*`, ...) is set inline with `Environment=`. Unit files are world-readable and `systemctl show` exposes the value to every local user.",
        "Use `LoadCredential=`/`SetCredentialEncrypted=` or an `EnvironmentFile=` readable only by root"
    ),
    rule!(
        "SD401",
        "match-section-empty",
        Error,
        "network",
        "The `.network`/`.link` file has no settings in `[Match]`. systemd-networkd/udev ignore such files entirely.",
        "Add a match such as `Name=eth0`; to match every interface use `Name=*` (.network) or `OriginalName=*` (.link)"
    ),
    rule!(
        "SD402",
        "netdev-missing-name-kind",
        Error,
        "network",
        "The `.netdev` file lacks `Name=` or `Kind=` in `[NetDev]`; systemd-networkd ignores it.",
        "Set both `Name=` and `Kind=` (e.g. `Kind=bridge`) in `[NetDev]`"
    ),
];

/// Look up a rule by ID (case-insensitive).
pub fn rule(id: &str) -> Option<&'static Rule> {
    RULES.iter().find(|r| r.id.eq_ignore_ascii_case(id))
}

/// Context describing the file being linted.
#[derive(Debug, Clone, Copy)]
pub struct Target {
    pub ftype: FileType,
    /// A drop-in (`foo.service.d/*.conf`): partial, so completeness checks are skipped.
    pub dropin: bool,
    /// A user unit (`~/.config/systemd/user`, `.../systemd/user/...`).
    pub user_unit: bool,
}

struct Ctx<'a> {
    doc: &'a Document,
    t: Target,
    out: Vec<Finding>,
}

impl Ctx<'_> {
    fn push_warning(&mut self, id: &'static str, line: usize, column: usize, message: String) {
        self.push(id, line, column, message);
        if let Some(f) = self.out.last_mut() {
            f.severity = Severity::Warning;
        }
    }

    fn push(&mut self, id: &'static str, line: usize, column: usize, message: String) {
        let r = rule(id).expect("known rule");
        self.out.push(Finding {
            rule: r.id,
            severity: r.severity,
            message,
            line: line.max(1),
            column: column.max(1),
        });
    }
}

/// Run every rule against a parsed document.
pub fn check(doc: &Document, t: Target, _cfg: &Config) -> Vec<Finding> {
    let mut c = Ctx {
        doc,
        t,
        out: Vec::new(),
    };
    for e in &doc.errors {
        c.push("SD001", e.line, e.column, e.message.clone());
    }
    schema(&mut c);
    if t.ftype.is_unit() {
        units(&mut c);
    } else {
        network(&mut c);
    }
    c.out
}

fn is_scalar(key: &str, parser: &str) -> bool {
    matches!(
        parser,
        "bool"
            | "tristate"
            | "sec"
            | "sec_fix_0"
            | "service_timeout"
            | "service_type"
            | "service_restart"
            | "service_restart_mode"
            | "service_exit_type"
            | "kill_mode"
            | "notify_access"
            | "oom_policy"
            | "protect_system"
            | "protect_home"
            | "private_tmp"
            | "user_group_compat"
            | "working_directory"
            | "exec_output"
            | "exec_input"
            | "pid_file"
            | "bus_name"
    ) || key == "Description"
}

/// Section/key validity and per-value checks.
fn schema(c: &mut Ctx) {
    let ft = c.t.ftype;
    let valid = ft.sections();
    let doc = c.doc;
    for s in &doc.sections {
        if s.name.starts_with("X-") {
            continue;
        }
        if !valid.contains(&s.name.as_str()) {
            let hint = data::suggest(&s.name, valid.iter().copied())
                .map(|x| format!("; did you mean [{x}]?"))
                .unwrap_or_else(|| format!("; valid sections: {}", short_list(&valid)));
            c.push(
                "SD002",
                s.line,
                1,
                format!(
                    "unknown section [{}] in a .{} file{hint}",
                    s.name,
                    ft.extension()
                ),
            );
            continue;
        }
        let mut seen: Vec<(&str, &Entry)> = Vec::new();
        for e in &s.entries {
            if e.key.starts_with("X-") {
                continue;
            }
            let Some(info) = data::directive(ft, &s.name, &e.key) else {
                let other = valid
                    .iter()
                    .find(|sec| **sec != s.name && data::directive(ft, sec, &e.key).is_some());
                if let Some(other) = other {
                    c.push(
                        "SD006",
                        e.line,
                        1,
                        format!(
                            "{}= belongs in [{other}], not [{}]; systemd ignores it here",
                            e.key, s.name
                        ),
                    );
                } else {
                    let keys = data::keys_in(ft, &s.name);
                    let hint = data::suggest(&e.key, keys.iter().copied())
                        .map(|x| {
                            if x.eq_ignore_ascii_case(&e.key) {
                                format!("; keys are case-sensitive, did you mean {x}=?")
                            } else {
                                format!("; did you mean {x}=?")
                            }
                        })
                        .unwrap_or_default();
                    c.push(
                        "SD003",
                        e.line,
                        1,
                        format!("unknown directive {}= in [{}]{hint}", e.key, s.name),
                    );
                }
                continue;
            };
            if info.legacy || data::extra_deprecated(&s.name, &e.key) {
                let repl = data::replacement(&s.name, &e.key)
                    .map(|r| format!("; {r}"))
                    .unwrap_or_default();
                let ignored = if info.parser == "warn_compat" {
                    " and is ignored by recent systemd releases"
                } else {
                    ""
                };
                c.push(
                    "SD004",
                    e.line,
                    1,
                    format!("{}= in [{}] is deprecated{ignored}{repl}", e.key, s.name),
                );
            }
            if is_scalar(&e.key, info.parser) && !e.value.is_empty() {
                if let Some((_, prev)) = seen
                    .iter()
                    .find(|(k, p)| *k == e.key && !p.value.is_empty())
                {
                    c.push(
                        "SD005",
                        prev.line,
                        1,
                        format!(
                            "{}= is set again on line {}; only the last value (`{}`) takes effect",
                            e.key, e.line, e.value
                        ),
                    );
                }
                seen.push((&e.key, e));
            }
            values(c, &s.name, e, info.parser);
        }
    }
}

fn short_list(v: &[&str]) -> String {
    if v.len() > 8 {
        format!("{}, ...", v[..8].join(", "))
    } else {
        v.join(", ")
    }
}

/// Split a value into words the way systemd's extract_first_word() does
/// (double/single quotes, backslash escapes). Returns (word, was_quoted, start).
pub fn words(v: &str) -> Vec<(String, bool, usize)> {
    let mut out = Vec::new();
    let chars: Vec<(usize, char)> = v.char_indices().collect();
    let mut i = 0;
    while i < chars.len() {
        while i < chars.len() && chars[i].1.is_whitespace() {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        let start = chars[i].0;
        let mut w = String::new();
        let mut quoted = false;
        let mut quote: Option<char> = None;
        while i < chars.len() {
            let ch = chars[i].1;
            match quote {
                Some(q) if ch == q => quote = None,
                Some(_) if ch == '\\' && i + 1 < chars.len() => {
                    i += 1;
                    w.push(chars[i].1);
                }
                Some(_) => w.push(ch),
                None if ch == '"' || ch == '\'' => {
                    quote = Some(ch);
                    quoted = true;
                }
                None if ch == '\\' && i + 1 < chars.len() => {
                    i += 1;
                    w.push(chars[i].1);
                }
                None if ch.is_whitespace() => break,
                None => w.push(ch),
            }
            i += 1;
        }
        out.push((w, quoted, start));
    }
    out
}

/// Byte offset of an unquoted ` # comment` in a value, if any.
fn trailing_comment(v: &str) -> Option<usize> {
    let b = v.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = 0;
    while i < b.len() {
        let ch = b[i];
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => {}
            None if ch == b'"' || ch == b'\'' => quote = Some(ch),
            None if ch == b'\\' => i += 1,
            None if ch == b'#'
                && i > 0
                && b[i - 1].is_ascii_whitespace()
                && (i + 1 == b.len() || b[i + 1].is_ascii_whitespace()) =>
            {
                return Some(i);
            }
            None => {}
        }
        i += 1;
    }
    None
}

fn supports_specifiers(parser: &str) -> bool {
    matches!(
        parser,
        "exec" | "environ" | "unit_env_file" | "working_directory" | "pid_file"
    ) || parser.contains("printf")
}

const STRFTIME: &str = "aAbBCdDeFgGhHIjklmMnpPrRsStTuUVwWxXyYzZ";

fn values(c: &mut Ctx, section: &str, e: &Entry, parser: &str) {
    let v = e.value.as_str();
    if v.is_empty() {
        return;
    }
    let col = e.value_column;
    if let Some(off) = trailing_comment(v) {
        c.push(
            "SD007",
            e.line,
            col + off,
            format!(
                "`{}` after {}= is not a comment; systemd makes it part of the value",
                v[off..].trim(),
                e.key
            ),
        );
    }
    if matches!(parser, "bool" | "tristate" | "sr_iov_boolean") && !data::is_bool(v) {
        c.push(
            "SD101",
            e.line,
            col,
            format!(
                "{}= expects a boolean (yes/no, true/false, on/off, 1/0), got `{v}`",
                e.key
            ),
        );
    }
    let timer_span = section == "Timer" && parser == "timer" && e.key != "OnCalendar";
    if (data::is_timespan_parser(parser) || timer_span)
        && !v.contains('%')
        && !v.contains('$')
        && !data::is_timespan(v)
    {
        c.push(
            "SD102",
            e.line,
            col,
            format!(
                "{}= expects a time span such as `30s`, `5min` or `1h 30min`, got `{v}`",
                e.key
            ),
        );
    }
    if c.t.ftype.is_unit() {
        enum_check(c, section, e);
    }
    if c.t.ftype.is_unit() && supports_specifiers(parser) {
        let chars: Vec<char> = v.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            if chars[i] == '%' {
                match chars.get(i + 1) {
                    Some(n) if data::SPECIFIERS.contains(*n) => i += 1,
                    Some(n) => {
                        c.push(
                            "SD106",
                            e.line,
                            col + i,
                            format!("unknown specifier `%{n}` in {}=; write `%%` for a literal percent sign", e.key),
                        );
                        i += 1;
                    }
                    None => c.push(
                        "SD106",
                        e.line,
                        col + i,
                        format!(
                            "dangling `%` at the end of {}=; write `%%` for a literal percent sign",
                            e.key
                        ),
                    ),
                }
            }
            i += 1;
        }
    }
    if parser == "exec" {
        exec_check(c, e);
    }
    if parser == "environ" {
        env_check(c, e);
    }
}

fn enum_check(c: &mut Ctx, section: &str, e: &Entry) {
    let v = e.value.as_str();
    if v.contains('%') {
        return;
    }
    // Service-only enums (`Type=` also exists in [Mount] with other meaning).
    let service_only = matches!(
        e.key.as_str(),
        "Type"
            | "Restart"
            | "RestartMode"
            | "ExitType"
            | "NotifyAccess"
            | "TimeoutStartFailureMode"
            | "TimeoutStopFailureMode"
    );
    if service_only && section != "Service" {
        return;
    }
    let unit_only = matches!(
        e.key.as_str(),
        "FailureAction"
            | "SuccessAction"
            | "StartLimitAction"
            | "JobTimeoutAction"
            | "OnSuccessJobMode"
            | "OnFailureJobMode"
            | "CollectMode"
    );
    if unit_only && section != "Unit" && !(section == "Service" && e.key != "CollectMode") {
        return;
    }
    if matches!(
        e.key.as_str(),
        "StandardOutput" | "StandardError" | "StandardInput"
    ) {
        let input = e.key == "StandardInput";
        let simple: &[&str] = if input {
            &["null", "tty", "tty-force", "tty-fail", "data", "socket"]
        } else {
            &[
                "inherit",
                "null",
                "tty",
                "journal",
                "kmsg",
                "journal+console",
                "kmsg+console",
                "socket",
                "syslog",
                "syslog+console",
            ]
        };
        let prefixed: &[&str] = if input {
            &["file:", "fd:"]
        } else {
            &["file:", "append:", "truncate:", "fd:"]
        };
        let ok = simple.contains(&v)
            || prefixed
                .iter()
                .any(|p| v.starts_with(p) && v.len() > p.len())
            || v == "fd";
        if !ok {
            c.push(
                "SD103",
                e.line,
                e.value_column,
                format!(
                    "invalid {}=`{v}`; expected one of {}, {}",
                    e.key,
                    simple.join(", "),
                    prefixed
                        .iter()
                        .map(|p| if *p == "fd:" {
                            "fd:<name>".to_string()
                        } else {
                            format!("{p}<path>")
                        })
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            );
        }
        return;
    }
    let Some(allowed) = data::enum_values(&e.key) else {
        return;
    };
    if allowed.contains(&v) || (data::enum_accepts_bool(&e.key) && data::is_bool(v)) {
        return;
    }
    let mut list: Vec<&str> = allowed.to_vec();
    if data::enum_accepts_bool(&e.key) {
        list.insert(0, "yes/no");
    }
    let hint = data::suggest(v, allowed.iter().copied())
        .map(|s| format!(" (did you mean `{s}`?)"))
        .unwrap_or_default();
    c.push(
        "SD103",
        e.line,
        e.value_column,
        format!(
            "invalid {}=`{v}`{hint}; expected one of: {}",
            e.key,
            list.join(", ")
        ),
    );
}

const SHELL_OPS: &[&str] = &[
    "|", "||", "&&", ">", ">>", "<", "<<", "2>", "2>&1", "&>", "&", "|&",
];

fn exec_check(c: &mut Ctx, e: &Entry) {
    let v = e.value.as_str();
    let col = e.value_column;
    let ws = words(v);
    let mut first = true;
    let mut reported_shell = false;
    for (w, quoted, start) in &ws {
        if !quoted && w == ";" {
            first = true;
            continue;
        }
        if first {
            first = false;
            let cmd = w.trim_start_matches(['@', '-', ':', '+', '!', '|']);
            // `@bindir@/app`-style build-time placeholders in *.service.in templates.
            let placeholder = cmd.contains('@');
            if !cmd.is_empty()
                && !placeholder
                && !cmd.starts_with('/')
                && !cmd.starts_with('%')
                && !cmd.starts_with('$')
                && cmd.contains('/')
            {
                c.push(
                    "SD104",
                    e.line,
                    col + start,
                    format!("{}= command `{cmd}` is a relative path; systemd requires an absolute path (or a bare program name)", e.key),
                );
            }
            continue;
        }
        if reported_shell || *quoted {
            continue;
        }
        let op = SHELL_OPS.contains(&w.as_str())
            || w.starts_with(">/")
            || w.starts_with("2>/")
            || w.starts_with(">>")
            || w.contains("$(")
            || w.contains('`');
        if op {
            reported_shell = true;
            c.push(
                "SD105",
                e.line,
                col + start,
                format!("`{w}` in {}= is shell syntax, but systemd does not use a shell; wrap the command in /bin/sh -c '...'", e.key),
            );
        }
    }
    // strftime formats swallowed by specifier expansion.
    let looks_like_date = v.contains("date +")
        || v.contains("date -")
        || v.contains("+%")
        || ws
            .iter()
            .any(|(w, _, _)| w.rsplit('/').next() == Some("date"));
    if looks_like_date {
        let chars: Vec<char> = v.chars().collect();
        let mut i = 0;
        while i + 1 < chars.len() {
            if chars[i] == '%' {
                let n = chars[i + 1];
                if n == '%' {
                    i += 2;
                    continue;
                }
                if STRFTIME.contains(n) {
                    c.push(
                        "SD107",
                        e.line,
                        col + i,
                        format!("`%{n}` in {}= is expanded by systemd as a unit specifier, not by date(1); write `%%{n}`", e.key),
                    );
                    break;
                }
            }
            i += 1;
        }
    }
}

fn valid_env_name(n: &str) -> bool {
    let mut ch = n.chars();
    matches!(ch.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && ch.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn secret_name(n: &str) -> bool {
    let u = n.to_ascii_uppercase();
    let hit = [
        "PASSWORD",
        "PASSWD",
        "SECRET",
        "TOKEN",
        "API_KEY",
        "APIKEY",
        "PRIVATE_KEY",
        "ACCESS_KEY",
        "CREDENTIAL",
    ]
    .iter()
    .any(|k| u.contains(k));
    let indirect = [
        "_FILE", "_PATH", "_DIR", "_URL", "_HEADER", "_TTL", "_EXPIRY", "_LENGTH", "_LEN",
    ]
    .iter()
    .any(|k| u.ends_with(k));
    hit && !indirect
}

fn env_check(c: &mut Ctx, e: &Entry) {
    for (w, _, start) in words(&e.value) {
        let col = e.value_column + start;
        let Some((name, val)) = w.split_once('=') else {
            c.push(
                "SD108",
                e.line,
                col,
                format!("`{w}` in Environment= is not a NAME=value assignment"),
            );
            continue;
        };
        if !valid_env_name(name) && !name.contains('%') {
            c.push(
                "SD108",
                e.line,
                col,
                format!("`{name}` is not a valid environment variable name"),
            );
            continue;
        }
        let placeholder = val.is_empty()
            || val.starts_with('%')
            || val.starts_with('$')
            || val.starts_with('/')
            || val.starts_with('<')
            || val.eq_ignore_ascii_case("changeme")
            || val.len() < 4;
        if secret_name(name) && !placeholder {
            c.push(
                "SD306",
                e.line,
                col,
                format!("{name} looks like a secret set inline in Environment=; anyone on the host can read it via `systemctl show`"),
            );
        }
    }
}

/// Header line of the first section with this name (or 1).
fn section_line(doc: &Document, name: &str) -> usize {
    doc.sections_named(name).next().map(|s| s.line).unwrap_or(1)
}

fn units(c: &mut Ctx) {
    let doc = c.doc;
    let t = c.t;
    let ft = t.ftype;
    // SD206/SD207: dependency ordering (whole-unit view; skipped in drop-ins).
    if !t.dropin {
        let order: Vec<String> = [doc.list("Unit", "After"), doc.list("Unit", "Before")].concat();
        for key in ["Requires", "BindsTo", "Requisite"] {
            for e in doc.entries("Unit", key) {
                for u in e.value.split_whitespace() {
                    // Socket units get implicit Before= on the services they activate.
                    if !u.ends_with(".socket") && !order.iter().any(|o| o == u) {
                        c.push(
                            "SD206",
                            e.line,
                            e.value_column,
                            format!("{key}={u} without After={u}; both units start in parallel"),
                        );
                    }
                }
            }
        }
        let pulled: Vec<String> = ["Wants", "Requires", "BindsTo", "Requisite", "Upholds"]
            .iter()
            .flat_map(|k| doc.list("Unit", k))
            .collect();
        if let Some(e) = doc.entries("Unit", "After").find(|e| {
            e.value
                .split_whitespace()
                .any(|u| u == "network-online.target")
        }) && !pulled.iter().any(|u| u == "network-online.target")
        {
            c.push(
                "SD207",
                e.line,
                e.value_column,
                "After=network-online.target without Wants=network-online.target; the unit will not wait for the network".into(),
            );
        }
        if !doc
            .entries("Unit", "Description")
            .any(|e| !e.value.is_empty())
        {
            c.push(
                "SD212",
                section_line(doc, "Unit"),
                1,
                "unit has no Description= in [Unit]".into(),
            );
        }
    }

    match ft {
        FileType::Service => service(c),
        FileType::Timer if !t.dropin => {
            let triggers = [
                "OnCalendar",
                "OnActiveSec",
                "OnBootSec",
                "OnStartupSec",
                "OnUnitActiveSec",
                "OnUnitInactiveSec",
            ];
            let any = triggers
                .iter()
                .any(|k| doc.entries("Timer", k).any(|e| !e.value.is_empty()))
                || ["OnClockChange", "OnTimezoneChange"].iter().any(|k| {
                    doc.last("Timer", k)
                        .is_some_and(|e| data::is_true(&e.value))
                });
            if !any {
                c.push("SD209", section_line(doc, "Timer"), 1, "timer has no trigger (OnCalendar=, OnBootSec=, ...); systemd refuses to load it".into());
            }
        }
        FileType::Socket if !t.dropin => {
            let any = doc
                .sections_named("Socket")
                .flat_map(|s| &s.entries)
                .any(|e| e.key.starts_with("Listen") && !e.value.is_empty());
            if !any {
                c.push(
                    "SD210",
                    section_line(doc, "Socket"),
                    1,
                    "socket unit has no Listen*= directive; systemd refuses to load it".into(),
                );
            }
        }
        FileType::Path if !t.dropin => {
            let keys = [
                "PathExists",
                "PathExistsGlob",
                "PathChanged",
                "PathModified",
                "DirectoryNotEmpty",
            ];
            if !keys
                .iter()
                .any(|k| doc.entries("Path", k).any(|e| !e.value.is_empty()))
            {
                c.push("SD211", section_line(doc, "Path"), 1, "path unit has nothing to watch (PathExists=, PathChanged=, ...); systemd refuses to load it".into());
            }
        }
        _ => {}
    }
    if !t.dropin && matches!(ft, FileType::Timer | FileType::Socket | FileType::Path) {
        let installable = ["WantedBy", "RequiredBy", "UpheldBy", "Alias", "Also"]
            .iter()
            .any(|k| !doc.list("Install", k).is_empty());
        if !installable {
            let target = match ft {
                FileType::Timer => "timers.target",
                FileType::Socket => "sockets.target",
                _ => "paths.target",
            };
            c.push(
                "SD208",
                section_line(doc, "Install"),
                1,
                format!("no [Install] WantedBy=; `systemctl enable` has no effect (add WantedBy={target})"),
            );
        }
    }
}

fn service(c: &mut Ctx) {
    let doc = c.doc;
    let t = c.t;
    let sline = section_line(doc, "Service");
    // ExecStart entries after the last reset.
    let mut starts: Vec<&Entry> = Vec::new();
    let mut reset = false;
    for e in doc.entries("Service", "ExecStart") {
        if e.value.is_empty() {
            starts.clear();
            reset = true;
        } else {
            starts.push(e);
        }
    }
    let explicit_type = doc
        .last("Service", "Type")
        .map(|e| e.value.as_str())
        .filter(|v| !v.is_empty());
    let has_bus = doc
        .last("Service", "BusName")
        .is_some_and(|e| !e.value.is_empty());
    let ty = explicit_type.unwrap_or(if starts.is_empty() && !t.dropin {
        "oneshot"
    } else if has_bus {
        "dbus"
    } else {
        "simple"
    });

    if !t.dropin {
        if starts.is_empty() {
            let has_stop = doc
                .entries("Service", "ExecStop")
                .any(|e| !e.value.is_empty());
            let has_success = doc
                .last("Unit", "SuccessAction")
                .is_some_and(|e| !e.value.is_empty() && e.value != "none");
            if explicit_type.is_some_and(|v| v != "oneshot") {
                c.push("SD201", sline, 1, format!("service has no ExecStart=, which is only allowed for Type=oneshot (Type={ty})"));
            } else if !has_stop && !has_success {
                c.push("SD201", sline, 1, "service has no ExecStart=, ExecStop= or SuccessAction=; systemd refuses to load it".into());
            }
        }
        if ty == "dbus" && !has_bus {
            c.push(
                "SD204",
                doc.last("Service", "Type").map(|e| e.line).unwrap_or(sline),
                1,
                "Type=dbus requires BusName=".into(),
            );
        }
        if ty == "forking"
            && doc
                .last("Service", "PIDFile")
                .is_none_or(|e| e.value.is_empty())
        {
            c.push(
                "SD205",
                doc.last("Service", "Type").map(|e| e.line).unwrap_or(sline),
                1,
                "Type=forking without PIDFile=; systemd has to guess the main PID".into(),
            );
        }
    }
    // In a drop-in we only know the type if it is set here.
    let known_type = if t.dropin { explicit_type } else { Some(ty) };
    if let Some(ty) = known_type {
        if ty != "oneshot" && starts.len() > 1 {
            let hint = if t.dropin && !reset {
                "; drop-ins must reset it first with an empty `ExecStart=` line"
            } else {
                ""
            };
            c.push(
                "SD202",
                starts[1].line,
                1,
                format!(
                    "more than one ExecStart= is only allowed for Type=oneshot (Type={ty}){hint}"
                ),
            );
        }
        if ty == "oneshot"
            && let Some(r) = doc.last("Service", "Restart")
            && matches!(r.value.as_str(), "always" | "on-success")
        {
            c.push(
                "SD203",
                r.line,
                r.value_column,
                format!("Restart={} is not allowed for Type=oneshot", r.value),
            );
        }
    } else if t.dropin && starts.len() > 1 {
        // Unknown type, but a drop-in adding a second ExecStart without reset is a classic bug.
        if !reset {
            c.push_warning(
                "SD202",
                starts[1].line,
                1,
                "drop-in adds ExecStart= lines without resetting first (`ExecStart=`); unless the unit is Type=oneshot it will fail to load".into(),
            );
        }
    } else if t.dropin && starts.len() == 1 && !reset {
        c.push_warning(
            "SD202",
            starts[0].line,
            1,
            "drop-in sets ExecStart= without an empty `ExecStart=` reset line first; this appends a second command, which only Type=oneshot allows".into(),
        );
    }

    // Hardening (complete units only).
    if t.dropin {
        return;
    }
    let get = |k: &str| {
        doc.last("Service", k)
            .map(|e| e.value.clone())
            .filter(|v| !v.is_empty())
    };
    let dynamic = get("DynamicUser").is_some_and(|v| data::is_true(&v));
    if !t.user_unit {
        let user = get("User");
        if !dynamic && user.as_deref().is_none_or(|u| u == "root" || u == "0") {
            c.push(
                "SD301",
                sline,
                1,
                "service runs as root (no User= or DynamicUser=yes)".into(),
            );
        }
    }
    if !get("NoNewPrivileges").is_some_and(|v| data::is_true(&v)) {
        c.push("SD302", sline, 1, "NoNewPrivileges=yes is not set".into());
    }
    if !dynamic {
        if get("ProtectSystem").is_none_or(|v| data::is_bool(&v) && !data::is_true(&v)) {
            c.push(
                "SD303",
                sline,
                1,
                "ProtectSystem= is not set; the service can modify /usr and /etc".into(),
            );
        }
        if get("PrivateTmp").is_none_or(|v| data::is_bool(&v) && !data::is_true(&v)) {
            c.push("SD304", sline, 1, "PrivateTmp=yes is not set".into());
        }
        if get("ProtectHome").is_none_or(|v| data::is_bool(&v) && !data::is_true(&v)) {
            c.push(
                "SD305",
                sline,
                1,
                "ProtectHome= is not set; the service can read /home".into(),
            );
        }
    }
}

fn network(c: &mut Ctx) {
    let doc = c.doc;
    let t = c.t;
    if t.dropin {
        return;
    }
    match t.ftype {
        FileType::Network | FileType::Link => {
            let any = doc.sections_named("Match").any(|s| !s.entries.is_empty());
            if !any {
                let hint = if t.ftype == FileType::Network {
                    "Name=*"
                } else {
                    "OriginalName=*"
                };
                c.push(
                    "SD401",
                    section_line(doc, "Match"),
                    1,
                    format!("[Match] is missing or empty, so this file is ignored; to match every interface add {hint}"),
                );
            }
        }
        FileType::Netdev => {
            let line = section_line(doc, "NetDev");
            for k in ["Name", "Kind"] {
                if doc.last("NetDev", k).is_none_or(|e| e.value.is_empty()) {
                    c.push(
                        "SD402",
                        line,
                        1,
                        format!("[NetDev] has no {k}=; systemd-networkd ignores this file"),
                    );
                }
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn word_splitting() {
        let w = words(r#"/bin/sh -c "echo a | b" x\ y 'q'"#);
        let texts: Vec<_> = w.iter().map(|(s, q, _)| (s.as_str(), *q)).collect();
        assert_eq!(
            texts,
            vec![
                ("/bin/sh", false),
                ("-c", false),
                ("echo a | b", true),
                ("x y", false),
                ("q", true)
            ]
        );
    }

    #[test]
    fn trailing_comments() {
        assert_eq!(trailing_comment("/bin/foo --x # run it"), Some(13));
        assert_eq!(trailing_comment("Worker #1"), None);
        assert_eq!(trailing_comment("sh -c 'a # b'"), None);
    }

    #[test]
    fn rule_ids_unique_and_sorted() {
        let ids: Vec<_> = RULES.iter().map(|r| r.id).collect();
        let mut sorted = ids.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(ids, sorted);
    }

    #[test]
    fn secret_names() {
        assert!(secret_name("DB_PASSWORD"));
        assert!(secret_name("GITHUB_TOKEN"));
        assert!(!secret_name("TOKEN_FILE"));
        assert!(!secret_name("LOG_LEVEL"));
    }
}
