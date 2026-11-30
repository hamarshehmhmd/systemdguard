//! Static knowledge about systemd file types, sections and values.

use crate::directives::{self, Directive};
use std::collections::HashMap;
use std::sync::LazyLock;

/// The kind of file being linted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileType {
    Service,
    Socket,
    Mount,
    Automount,
    Swap,
    Timer,
    Path,
    Slice,
    Scope,
    Target,
    /// systemd-networkd `.network`
    Network,
    /// systemd-networkd `.netdev`
    Netdev,
    /// udev `.link`
    Link,
}

pub const ALL_TYPES: &[FileType] = &[
    FileType::Service,
    FileType::Socket,
    FileType::Mount,
    FileType::Automount,
    FileType::Swap,
    FileType::Timer,
    FileType::Path,
    FileType::Slice,
    FileType::Scope,
    FileType::Target,
    FileType::Network,
    FileType::Netdev,
    FileType::Link,
];

impl FileType {
    pub fn extension(self) -> &'static str {
        match self {
            FileType::Service => "service",
            FileType::Socket => "socket",
            FileType::Mount => "mount",
            FileType::Automount => "automount",
            FileType::Swap => "swap",
            FileType::Timer => "timer",
            FileType::Path => "path",
            FileType::Slice => "slice",
            FileType::Scope => "scope",
            FileType::Target => "target",
            FileType::Network => "network",
            FileType::Netdev => "netdev",
            FileType::Link => "link",
        }
    }

    pub fn from_extension(ext: &str) -> Option<FileType> {
        ALL_TYPES.iter().copied().find(|t| t.extension() == ext)
    }

    /// True for systemd unit types (as opposed to networkd/udev files).
    pub fn is_unit(self) -> bool {
        !matches!(self, FileType::Network | FileType::Netdev | FileType::Link)
    }

    /// The type-specific section (`[Service]`, `[Timer]`, ...), if any.
    pub fn own_section(self) -> Option<&'static str> {
        Some(match self {
            FileType::Service => "Service",
            FileType::Socket => "Socket",
            FileType::Mount => "Mount",
            FileType::Automount => "Automount",
            FileType::Swap => "Swap",
            FileType::Timer => "Timer",
            FileType::Path => "Path",
            FileType::Slice => "Slice",
            FileType::Scope => "Scope",
            _ => return None,
        })
    }

    fn table(self) -> &'static [Directive] {
        match self {
            FileType::Network => directives::NETWORK,
            FileType::Netdev => directives::NETDEV,
            FileType::Link => directives::LINK,
            _ => directives::UNIT,
        }
    }

    /// Sections valid in this file type.
    pub fn sections(self) -> Vec<&'static str> {
        if self.is_unit() {
            let mut v = vec!["Unit"];
            v.extend(self.own_section());
            if self != FileType::Scope {
                v.push("Install");
            }
            v
        } else {
            let mut v: Vec<&'static str> = self.table().iter().map(|d| d.0).collect();
            v.dedup();
            v.sort();
            v.dedup();
            v
        }
    }
}

/// Lookup information about one directive.
#[derive(Debug, Clone, Copy)]
pub struct DirectiveInfo {
    pub parser: &'static str,
    pub legacy: bool,
}

type Index = HashMap<(&'static str, &'static str, &'static str), DirectiveInfo>;

fn table_id(t: FileType) -> &'static str {
    match t {
        FileType::Network => "network",
        FileType::Netdev => "netdev",
        FileType::Link => "link",
        _ => "unit",
    }
}

static INDEX: LazyLock<Index> = LazyLock::new(|| {
    let mut m = HashMap::new();
    for (id, table) in [
        ("unit", directives::UNIT),
        ("network", directives::NETWORK),
        ("netdev", directives::NETDEV),
        ("link", directives::LINK),
    ] {
        for (sec, key, parser, legacy) in table {
            m.insert(
                (id, *sec, *key),
                DirectiveInfo {
                    parser,
                    legacy: *legacy,
                },
            );
        }
    }
    m
});

/// Look up a directive in a section of a file type.
pub fn directive(t: FileType, section: &str, key: &str) -> Option<DirectiveInfo> {
    INDEX
        .get(&(table_id(t), section, key))
        .copied()
        .filter(|_| t.sections().contains(&section))
}

/// All keys of a section (for "did you mean" suggestions).
pub fn keys_in(t: FileType, section: &str) -> Vec<&'static str> {
    t.table()
        .iter()
        .filter(|d| d.0 == section)
        .map(|d| d.1)
        .collect()
}

/// Hand-curated replacements for deprecated directives.
pub fn replacement(section: &str, key: &str) -> Option<&'static str> {
    Some(match (section, key) {
        (_, "MemoryLimit") => "use MemoryMax= (cgroup v2)",
        (_, "CPUShares") => "use CPUWeight= (cgroup v2)",
        (_, "StartupCPUShares") => "use StartupCPUWeight=",
        (_, "BlockIOAccounting") => "use IOAccounting=",
        (_, "BlockIOWeight") => "use IOWeight=",
        (_, "StartupBlockIOWeight") => "use StartupIOWeight=",
        (_, "BlockIODeviceWeight") => "use IODeviceWeight=",
        (_, "BlockIOReadBandwidth") => "use IOReadBandwidthMax=",
        (_, "BlockIOWriteBandwidth") => "use IOWriteBandwidthMax=",
        (_, "CPUAccounting") => "CPU accounting is always on with cgroup v2; remove it",
        (_, "NetClass") => "remove it; use a BPF/nftables cgroup match instead",
        (_, "Capabilities") => "use CapabilityBoundingSet= and AmbientCapabilities=",
        ("Unit", "StartLimitInterval") => "use StartLimitIntervalSec=",
        ("Service", "StartLimitInterval") => "move it to [Unit] as StartLimitIntervalSec=",
        ("Service", "StartLimitBurst") => "move it to [Unit]",
        ("Service", "StartLimitAction") => "move it to [Unit]",
        ("Service", "FailureAction") => "move it to [Unit]",
        ("Service", "RebootArgument") => {
            "move it to [Unit] as SuccessActionExitStatus=/FailureActionExitStatus= or use JobTimeoutRebootArgument="
        }
        ("Service", "PermissionsStartOnly") => {
            "prefix the privileged Exec*= lines with '+' instead"
        }
        ("Unit", "OnFailureIsolate") => "use OnFailureJobMode=isolate",
        ("Unit", "RequiresOverridable") => "use Requires=",
        ("Unit", "RequisiteOverridable") => "use Requisite=",
        ("Network", "IPv6Token") => "use Token= in the [IPv6AcceptRA] section",
        ("Network", "IPv6PrefixDelegation") => "use IPv6SendRA=",
        ("Network", "DHCPv6PrefixDelegation") => "use DHCPPrefixDelegation=",
        ("DHCP", _) => "use the [DHCPv4] section",
        ("IPv6PrefixDelegation", _) => "use the [IPv6SendRA] section",
        ("DHCPv6PrefixDelegation", _) => "use the [DHCPPrefixDelegation] section",
        (_, "BlackList") => "use DenyList=",
        _ => return None,
    })
}

/// Extra deprecations not marked in systemd's tables.
pub fn extra_deprecated(section: &str, key: &str) -> bool {
    matches!((section, key), ("Service", "PermissionsStartOnly"))
}

/// Allowed values for enumerated unit directives (by key).
pub fn enum_values(key: &str) -> Option<&'static [&'static str]> {
    const ACTIONS: &[&str] = &[
        "none",
        "reboot",
        "reboot-force",
        "reboot-immediate",
        "poweroff",
        "poweroff-force",
        "poweroff-immediate",
        "exit",
        "exit-force",
        "soft-reboot",
        "soft-reboot-force",
        "kexec",
        "kexec-force",
        "halt",
        "halt-force",
        "halt-immediate",
    ];
    const JOB_MODES: &[&str] = &[
        "fail",
        "replace",
        "replace-irreversibly",
        "isolate",
        "flush",
        "ignore-dependencies",
        "ignore-requirements",
        "triggering",
        "restart-dependencies",
    ];
    Some(match key {
        "Type" => &[
            "simple",
            "exec",
            "forking",
            "oneshot",
            "dbus",
            "notify",
            "notify-reload",
            "idle",
        ],
        "Restart" => &[
            "no",
            "on-success",
            "on-failure",
            "on-abnormal",
            "on-watchdog",
            "on-abort",
            "always",
        ],
        "RestartMode" => &["normal", "direct", "debug"],
        "ExitType" => &["main", "cgroup"],
        "KillMode" => &["control-group", "mixed", "process", "none"],
        "NotifyAccess" => &["none", "main", "exec", "all"],
        "OOMPolicy" => &["continue", "stop", "kill"],
        "DevicePolicy" => &["auto", "closed", "strict"],
        "CollectMode" => &["inactive", "inactive-or-failed"],
        "ProtectProc" => &["noaccess", "invisible", "ptraceable", "default"],
        "ProcSubset" => &["all", "pid"],
        "KeyringMode" => &["inherit", "private", "shared"],
        "TimeoutStartFailureMode" | "TimeoutStopFailureMode" => &["terminate", "abort", "kill"],
        "FailureAction" | "SuccessAction" | "StartLimitAction" | "JobTimeoutAction" => ACTIONS,
        "OnSuccessJobMode" | "OnFailureJobMode" => JOB_MODES,
        // Booleans are also accepted for these two (checked separately).
        "ProtectSystem" => &["full", "strict"],
        "ProtectHome" => &["read-only", "tmpfs"],
        _ => return None,
    })
}

/// Keys whose enumerated values may also be a boolean.
pub fn enum_accepts_bool(key: &str) -> bool {
    matches!(key, "ProtectSystem" | "ProtectHome")
}

/// systemd's boolean spellings (case-insensitive).
pub fn is_bool(v: &str) -> bool {
    matches!(
        v.to_ascii_lowercase().as_str(),
        "1" | "yes" | "y" | "true" | "t" | "on" | "0" | "no" | "n" | "false" | "f" | "off"
    )
}

pub fn is_true(v: &str) -> bool {
    matches!(
        v.to_ascii_lowercase().as_str(),
        "1" | "yes" | "y" | "true" | "t" | "on"
    )
}

/// Unit-file specifiers documented in systemd.unit(5).
pub const SPECIFIERS: &str = "aAbBCdDEfgGhHiIjJlLmMnNopPqsStTuUvVwWyY%";

/// Time-span units accepted by systemd's parse_sec(), case-sensitive.
pub const TIME_UNITS: &[&str] = &[
    "seconds", "second", "sec", "s", "minutes", "minute", "min", "months", "month", "M", "msec",
    "ms", "m", "hours", "hour", "hr", "h", "days", "day", "d", "weeks", "week", "w", "years",
    "year", "y", "usec", "us", "\u{b5}s", "\u{3bc}s",
];

/// Parsers whose values are time spans.
pub fn is_timespan_parser(parser: &str) -> bool {
    matches!(
        parser,
        "sec" | "sec_fix_0" | "service_timeout" | "service_timeout_abort" | "sec_def_infinity"
    )
}

/// Validate a systemd time span such as `5min 30s`, `1.5h`, `infinity`, `90`.
pub fn is_timespan(v: &str) -> bool {
    let v = v.trim();
    if v == "infinity" {
        return true;
    }
    let mut rest = v;
    let mut any = false;
    while !rest.is_empty() {
        rest = rest.trim_start();
        if rest.is_empty() {
            break;
        }
        let num_len = rest
            .char_indices()
            .find(|(_, c)| !(c.is_ascii_digit() || *c == '.'))
            .map(|(i, _)| i)
            .unwrap_or(rest.len());
        let num = &rest[..num_len];
        if num.is_empty() || num.starts_with('.') && num.len() == 1 || num.matches('.').count() > 1
        {
            return false;
        }
        rest = rest[num_len..].trim_start();
        let unit_len = rest
            .char_indices()
            .find(|(_, c)| c.is_ascii_digit() || c.is_whitespace() || *c == '.')
            .map(|(i, _)| i)
            .unwrap_or(rest.len());
        let unit = &rest[..unit_len];
        if !unit.is_empty() && !TIME_UNITS.contains(&unit) {
            return false;
        }
        rest = &rest[unit_len..];
        any = true;
    }
    any
}

/// Levenshtein distance (small inputs only).
pub fn distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for i in 1..=a.len() {
        let mut cur = vec![i; b.len() + 1];
        for j in 1..=b.len() {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            cur[j] = (prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + cost);
        }
        prev = cur;
    }
    prev[b.len()]
}

/// Best "did you mean" candidate, if close enough.
pub fn suggest<'a>(word: &str, candidates: impl IntoIterator<Item = &'a str>) -> Option<&'a str> {
    let lw = word.to_ascii_lowercase();
    let mut best: Option<(usize, &str)> = None;
    for c in candidates {
        let d = if c.eq_ignore_ascii_case(word) {
            0
        } else {
            distance(&lw, &c.to_ascii_lowercase())
        };
        let limit = if word.len() <= 4 { 1 } else { 2 };
        if d <= limit && best.is_none_or(|(bd, _)| d < bd) {
            best = Some((d, c));
        }
    }
    best.map(|(_, c)| c)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timespans() {
        for ok in [
            "5", "5s", "1min 30s", "1min30s", "2 h", "1.5h", "infinity", "100ms", "3M", "0",
        ] {
            assert!(is_timespan(ok), "{ok}");
        }
        for bad in [
            "5S",
            "1 minute and",
            "abc",
            "1..5s",
            "-1s",
            "",
            "5mins",
            "1MIN",
        ] {
            assert!(!is_timespan(bad), "{bad}");
        }
    }

    #[test]
    fn directive_lookup() {
        assert!(directive(FileType::Service, "Service", "ExecStart").is_some());
        assert!(directive(FileType::Timer, "Service", "ExecStart").is_none());
        assert!(
            directive(FileType::Service, "Service", "MemoryLimit")
                .unwrap()
                .legacy
        );
        assert!(directive(FileType::Network, "Match", "Name").is_some());
        assert!(directive(FileType::Netdev, "NetDev", "Kind").is_some());
        assert!(directive(FileType::Link, "Link", "MACAddressPolicy").is_some());
        assert!(directive(FileType::Service, "Install", "WantedBy").is_some());
        assert!(directive(FileType::Scope, "Install", "WantedBy").is_none());
    }

    #[test]
    fn suggestions() {
        assert_eq!(
            suggest("ExecStrt", ["ExecStart", "ExecStop"]),
            Some("ExecStart")
        );
        assert_eq!(suggest("wantedby", ["WantedBy"]), Some("WantedBy"));
        assert_eq!(suggest("Zzzzzz", ["WantedBy"]), None);
    }
}
