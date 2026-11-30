//! systemdguard: a fast, offline linter for systemd unit files
//! (`.service`, `.socket`, `.timer`, `.path`, `.mount`, ...), drop-ins, and
//! systemd-networkd / udev `.network`, `.netdev` and `.link` files.
//!
//! Directive tables are generated from systemd's own sources, so it works on
//! any OS (macOS, Windows, minimal CI containers) without systemd installed.

pub mod config;
pub mod data;
pub mod directives;
pub mod output;
pub mod parser;
pub mod rules;

use serde::Serialize;
use std::path::{Component, Path, PathBuf};

pub use config::Config;
pub use data::FileType;
pub use rules::Target;

/// Finding severity, ordered from least to most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warning,
    Error,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Error => "error",
        }
    }
}

impl std::str::FromStr for Severity {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "info" | "note" => Ok(Severity::Info),
            "warning" | "warn" => Ok(Severity::Warning),
            "error" => Ok(Severity::Error),
            "never" | "none" => Err("never".into()),
            o => Err(format!(
                "unknown severity '{o}' (expected info, warning, error)"
            )),
        }
    }
}

/// A single lint finding.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Finding {
    pub rule: &'static str,
    pub severity: Severity,
    pub message: String,
    pub line: usize,
    pub column: usize,
}

/// Findings for one file.
#[derive(Debug, Clone, Serialize)]
pub struct FileReport {
    pub path: String,
    pub findings: Vec<Finding>,
}

impl Target {
    /// Infer the file type from a path: `foo.service`, `10-eth.network`, or a
    /// drop-in such as `foo.service.d/override.conf`. Returns `None` for
    /// files that are not systemd configuration.
    pub fn for_path(path: &Path) -> Option<Target> {
        let name = path.file_name()?.to_str()?;
        let user_unit = is_user_path(path);
        if name.ends_with(".conf") {
            let parent = path.parent()?.file_name()?.to_str()?;
            let unit = parent.strip_suffix(".d")?;
            let ext = unit.rsplit('.').next()?;
            let ftype = FileType::from_extension(ext)?;
            return Some(Target {
                ftype,
                dropin: true,
                user_unit,
            });
        }
        let ext = name.rsplit_once('.')?.1;
        Some(Target {
            ftype: FileType::from_extension(ext)?,
            dropin: false,
            user_unit,
        })
    }

    /// A target of an explicit type (for `--type`).
    pub fn of_type(ftype: FileType, path: &Path) -> Target {
        let dropin = path.extension().is_some_and(|e| e == "conf");
        Target {
            ftype,
            dropin,
            user_unit: is_user_path(path),
        }
    }
}

fn is_user_path(path: &Path) -> bool {
    let comps: Vec<String> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    comps
        .windows(2)
        .any(|w| w[0] == "systemd" && w[1] == "user")
}

const MARKER: &str = "systemdguard:";

#[derive(Debug, PartialEq)]
enum Directive {
    IgnoreFile,
    /// Rule IDs to ignore; `ALL` means every rule.
    Ignore(Vec<String>),
}

fn parse_directive(text: &str) -> Option<Directive> {
    let idx = text.find(MARKER)?;
    let rest = text[idx + MARKER.len()..].trim_start();
    if rest.starts_with("ignore-file") {
        return Some(Directive::IgnoreFile);
    }
    let rest = rest.strip_prefix("ignore")?;
    let ids: Vec<String> = rest
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_uppercase())
        .take_while(|s| s.starts_with("SD"))
        .collect();
    Some(Directive::Ignore(if ids.is_empty() {
        vec!["ALL".into()]
    } else {
        ids
    }))
}

/// Lint file contents.
pub fn lint_str(src: &str, target: Target, cfg: &Config) -> Vec<Finding> {
    let doc = parser::parse(src);
    let directives: Vec<(usize, Directive)> = doc
        .comments
        .iter()
        .filter_map(|c| parse_directive(&c.text).map(|d| (c.line, d)))
        .collect();
    if directives.iter().any(|(_, d)| *d == Directive::IgnoreFile) {
        return vec![];
    }
    let raw = rules::check(&doc, target, cfg);

    // A suppression comment applies to the next non-comment line; if that is a
    // section header, it applies to the whole section.
    let lines: Vec<&str> = src.lines().collect();
    let mut suppress: Vec<(usize, usize, Vec<String>)> = Vec::new();
    for (line, d) in directives {
        let Directive::Ignore(ids) = d else { continue };
        let next = (line..lines.len()).map(|i| i + 1).find(|&ln| {
            let t = lines[ln - 1].trim();
            !(t.is_empty() || t.starts_with('#') || t.starts_with(';'))
        });
        let Some(ln) = next else { continue };
        let end = match doc.sections.iter().position(|s| s.line == ln) {
            Some(i) => doc
                .sections
                .get(i + 1)
                .map(|s| s.line - 1)
                .unwrap_or(lines.len()),
            None => ln,
        };
        suppress.push((ln, end, ids));
    }

    let mut out = Vec::new();
    for mut f in raw {
        if !cfg.enabled(f.rule) {
            continue;
        }
        let ignored = suppress.iter().any(|(s, e, ids)| {
            (*s..=*e).contains(&f.line) && ids.iter().any(|i| i == f.rule || i == "ALL")
        });
        if ignored {
            continue;
        }
        if let Some(sev) = cfg.severity_override(f.rule) {
            f.severity = sev;
        }
        out.push(f);
    }
    out.sort_by(|a, b| (a.line, a.column, a.rule).cmp(&(b.line, b.column, b.rule)));
    out.dedup();
    out
}

const SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "vendor",
    ".venv",
    "venv",
    ".tox",
];

/// Expand paths: files are kept as-is, directories are searched recursively
/// for systemd unit, drop-in and networkd files.
pub fn discover(paths: &[PathBuf]) -> std::io::Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for p in paths {
        if p.is_dir() {
            walk(p, &mut out)?;
        } else {
            out.push(p.clone());
        }
    }
    Ok(out)
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    let mut entries = std::fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let path = e.path();
        let name = e.file_name();
        let name = name.to_string_lossy();
        let ft = e.file_type()?;
        if ft.is_dir() {
            if !SKIP_DIRS.contains(&name.as_ref()) {
                walk(&path, out)?;
            }
        } else if ft.is_file() && Target::for_path(&path).is_some() && looks_like_ini(&path) {
            out.push(path);
        }
    }
    Ok(())
}

/// Directory scans only pick files that contain a `[Section]` header, so unrelated files that happen to end in `.path` or
/// `.link` are skipped. Files passed explicitly are always linted.
fn looks_like_ini(path: &Path) -> bool {
    let Ok(text) = std::fs::read_to_string(path) else {
        return true; // let the caller report the I/O error
    };
    text.lines()
        .map(str::trim)
        .any(|l| l.len() > 2 && l.starts_with('[') && l.ends_with(']') && !l.contains('='))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directive_parsing() {
        assert_eq!(
            parse_directive(" systemdguard: ignore SD301, sd302 because reasons"),
            Some(Directive::Ignore(vec!["SD301".into(), "SD302".into()]))
        );
        assert_eq!(
            parse_directive(" systemdguard: ignore"),
            Some(Directive::Ignore(vec!["ALL".into()]))
        );
        assert_eq!(
            parse_directive(" systemdguard: ignore-file"),
            Some(Directive::IgnoreFile)
        );
        assert_eq!(parse_directive(" plain comment"), None);
    }

    #[test]
    fn target_detection() {
        let t = Target::for_path(Path::new("deploy/app.service")).unwrap();
        assert_eq!(t.ftype, FileType::Service);
        assert!(!t.dropin);
        let d = Target::for_path(Path::new("etc/app.service.d/10-override.conf")).unwrap();
        assert!(d.dropin);
        assert_eq!(d.ftype, FileType::Service);
        let n = Target::for_path(Path::new("10-eth0.network")).unwrap();
        assert_eq!(n.ftype, FileType::Network);
        assert!(Target::for_path(Path::new("app.service.in")).is_none());
        assert!(Target::for_path(Path::new("nginx.conf")).is_none());
        assert!(Target::for_path(Path::new("README.md")).is_none());
        assert!(
            Target::for_path(Path::new("home/.config/systemd/user/a.service"))
                .unwrap()
                .user_unit
        );
    }
}
