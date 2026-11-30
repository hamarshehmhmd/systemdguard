//! `.systemdguard.conf` configuration, written in systemd's own INI syntax:
//!
//! ```ini
//! [systemdguard]
//! FailOn=warning
//! Ignore=SD301 SD302
//! IgnorePaths=examples/** vendor/**
//!
//! [Severity]
//! SD206=error
//! ```

use crate::Severity;
use crate::parser;
use globset::{Glob, GlobSet, GlobSetBuilder};
use std::path::Path;

/// Default config file name searched in the working directory.
pub const DEFAULT_CONFIG: &str = ".systemdguard.conf";

/// Effective configuration.
#[derive(Debug, Clone, Default)]
pub struct Config {
    /// Rule IDs to disable entirely.
    pub ignore: Vec<String>,
    /// Lowest severity that makes the process exit non-zero (default: warning).
    pub fail_on: Option<String>,
    /// Per-rule severity overrides.
    pub severity: Vec<(String, Severity)>,
    /// Glob patterns of files to skip.
    pub ignore_paths: Vec<String>,
    globs: Option<GlobSet>,
}

fn check_rule(id: &str, line: usize) -> Result<(), String> {
    if crate::rules::rule(id).is_none() {
        return Err(format!("line {line}: unknown rule id '{id}'"));
    }
    Ok(())
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let doc = parser::parse(text);
        if let Some(e) = doc.errors.first() {
            return Err(format!("line {}: {}", e.line, e.message));
        }
        let mut cfg = Config::default();
        let mut paths = vec![];
        for s in &doc.sections {
            match s.name.as_str() {
                "systemdguard" => {
                    for e in &s.entries {
                        match e.key.as_str() {
                            "Ignore" => {
                                for id in e.value.split([' ', ',']).filter(|x| !x.is_empty()) {
                                    check_rule(id, e.line)?;
                                    cfg.ignore.push(id.to_uppercase());
                                }
                            }
                            "FailOn" => {
                                if e.value != "never" {
                                    e.value
                                        .parse::<Severity>()
                                        .map_err(|m| format!("line {}: {m}", e.line))?;
                                }
                                cfg.fail_on = Some(e.value.clone());
                            }
                            "IgnorePaths" => {
                                paths.extend(e.value.split_whitespace().map(str::to_string))
                            }
                            other => {
                                return Err(format!(
                                    "line {}: unknown key '{other}' in [systemdguard] (expected Ignore, FailOn, IgnorePaths)",
                                    e.line
                                ));
                            }
                        }
                    }
                }
                "Severity" => {
                    for e in &s.entries {
                        check_rule(&e.key, e.line)?;
                        let sev = e
                            .value
                            .parse::<Severity>()
                            .map_err(|m| format!("line {}: {m}", e.line))?;
                        cfg.severity.push((e.key.to_uppercase(), sev));
                    }
                }
                other => {
                    return Err(format!(
                        "line {}: unknown section [{other}] (expected [systemdguard] or [Severity])",
                        s.line
                    ));
                }
            }
        }
        cfg.add_ignore_paths(paths)?;
        Ok(cfg)
    }

    /// Add glob patterns (e.g. `examples/**`) of files to skip.
    pub fn add_ignore_paths(&mut self, patterns: Vec<String>) -> Result<(), String> {
        self.ignore_paths.extend(patterns);
        let mut b = GlobSetBuilder::new();
        for p in &self.ignore_paths {
            b.add(Glob::new(p).map_err(|e| format!("invalid ignore path glob '{p}': {e}"))?);
        }
        self.globs = Some(b.build().map_err(|e| e.to_string())?);
        Ok(())
    }

    pub fn enabled(&self, id: &str) -> bool {
        !self.ignore.iter().any(|i| i.eq_ignore_ascii_case(id))
    }

    pub fn severity_override(&self, id: &str) -> Option<Severity> {
        self.severity
            .iter()
            .rev()
            .find(|(k, _)| k.eq_ignore_ascii_case(id))
            .map(|(_, v)| *v)
    }

    /// True if `path` matches an ignore glob.
    pub fn path_ignored(&self, path: &str) -> bool {
        let p = path.replace('\\', "/");
        let p = p.trim_start_matches("./");
        self.globs.as_ref().is_some_and(|g| g.is_match(p))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_config() {
        let c = Config::parse(
            "[systemdguard]\nFailOn=error\nIgnore=SD301, sd302\nIgnorePaths=examples/** vendor/**\n\n[Severity]\nSD206=error\n",
        )
        .unwrap();
        assert!(!c.enabled("SD301"));
        assert!(!c.enabled("SD302"));
        assert!(c.enabled("SD303"));
        assert_eq!(c.fail_on.as_deref(), Some("error"));
        assert_eq!(c.severity_override("sd206"), Some(Severity::Error));
        assert!(c.path_ignored("./examples/a.service"));
        assert!(!c.path_ignored("units/a.service"));
    }

    #[test]
    fn rejects_bad_config() {
        assert!(Config::parse("[systemdguard]\nIgnore=SD999\n").is_err());
        assert!(Config::parse("[systemdguard]\nBogus=1\n").is_err());
        assert!(Config::parse("[systemdguard]\nFailOn=loud\n").is_err());
        assert!(Config::parse("[Other]\n").is_err());
        assert!(Config::parse("[Severity]\nSD001=loud\n").is_err());
        assert!(Config::parse("").unwrap().enabled("SD001"));
    }
}
