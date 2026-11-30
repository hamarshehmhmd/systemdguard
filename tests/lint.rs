use std::collections::BTreeSet;
use std::path::Path;
use systemdguard::{Config, Target, lint_str};

fn fixture(p: &str) -> String {
    std::fs::read_to_string(format!("{}/tests/fixtures/{p}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

fn findings(p: &str) -> Vec<systemdguard::Finding> {
    let target = Target::for_path(Path::new(p)).expect("known file type");
    lint_str(&fixture(p), target, &Config::default())
}

fn rules(p: &str) -> BTreeSet<&'static str> {
    findings(p).iter().map(|f| f.rule).collect()
}

fn ids(list: &[&'static str]) -> BTreeSet<&'static str> {
    list.iter().copied().collect()
}

fn lint(src: &str, name: &str) -> BTreeSet<&'static str> {
    let target = Target::for_path(Path::new(name)).unwrap();
    lint_str(src, target, &Config::default())
        .iter()
        .map(|f| f.rule)
        .collect()
}

#[test]
fn good_fixtures_are_clean() {
    for f in [
        "good/app.service",
        "good/backup.timer",
        "good/backup.service",
        "good/app.socket",
        "network/10-eth0.network",
        "network/10-wan.link",
        "dropin/app.service.d/good.conf",
    ] {
        let got = findings(f);
        assert!(got.is_empty(), "{f}: {got:#?}");
    }
}

#[test]
fn broken_service_hits_expected_rules() {
    let got = rules("bad/broken.service");
    let want = ids(&[
        "SD001", "SD002", "SD003", "SD004", "SD005", "SD006", "SD007", "SD101", "SD102", "SD103",
        "SD104", "SD105", "SD106", "SD107", "SD108", "SD202", "SD205", "SD206", "SD207", "SD301",
        "SD302", "SD303", "SD304", "SD305", "SD306",
    ]);
    assert_eq!(got, want);
}

#[test]
fn findings_carry_precise_positions() {
    let f = findings("bad/broken.service");
    let rel = f.iter().find(|f| f.rule == "SD104").unwrap();
    assert_eq!((rel.line, rel.column), (14, 11));
    let typo = f.iter().find(|f| f.rule == "SD003").unwrap();
    assert!(
        typo.message.contains("did you mean Environment="),
        "{}",
        typo.message
    );
    let sect = f.iter().find(|f| f.rule == "SD002").unwrap();
    assert!(sect.message.contains("[Service]"));
}

#[test]
fn semantic_service_rules() {
    assert!(rules("bad/oneshot.service").contains("SD203"));
    assert!(rules("bad/nostart.service").contains("SD201"));
    assert!(rules("bad/dbus.service").contains("SD204"));
    assert!(rules("bad/forking.service").contains("SD205"));
}

#[test]
fn trigger_unit_rules() {
    assert_eq!(rules("bad/empty.timer"), ids(&["SD102", "SD208", "SD209"]));
    assert_eq!(rules("bad/empty.socket"), ids(&["SD208", "SD210"]));
    assert_eq!(rules("bad/empty.path"), ids(&["SD208", "SD211", "SD212"]));
}

#[test]
fn network_rules() {
    assert_eq!(
        rules("network/20-bad.network"),
        ids(&["SD002", "SD003", "SD004", "SD401"])
    );
    assert_eq!(rules("network/br0.netdev"), ids(&["SD402"]));
}

#[test]
fn dropins_skip_completeness_but_catch_missing_reset() {
    let f = findings("dropin/app.service.d/override.conf");
    assert_eq!(f.len(), 1, "{f:#?}");
    assert_eq!(f[0].rule, "SD202");
    assert_eq!(f[0].severity, systemdguard::Severity::Warning);
}

#[test]
fn inline_suppressions() {
    assert_eq!(rules("ignored/legacy.service"), ids(&["SD004"]));
    assert!(rules("ignored/skip.service").is_empty());
}

#[test]
fn config_ignores_and_overrides() {
    let cfg = Config::parse("[systemdguard]\nIgnore=SD301\n[Severity]\nSD203=warning\n").unwrap();
    let t = Target::for_path(Path::new("bad/oneshot.service")).unwrap();
    let f = lint_str(&fixture("bad/oneshot.service"), t, &cfg);
    assert!(!f.iter().any(|f| f.rule == "SD301"));
    let r = f.iter().find(|f| f.rule == "SD203").unwrap();
    assert_eq!(r.severity, systemdguard::Severity::Warning);
}

#[test]
fn mount_type_is_not_a_service_type() {
    let src = "[Unit]\nDescription=tmp\n[Mount]\nWhat=tmpfs\nWhere=/tmp\nType=tmpfs\n";
    assert!(lint(src, "tmp.mount").is_empty());
}

#[test]
fn socket_requirement_needs_no_explicit_ordering() {
    let src = "[Unit]\nDescription=x\nRequires=x.socket\n[Service]\nExecStart=/usr/bin/x\nUser=x\nNoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\n";
    assert!(lint(src, "x.service").is_empty());
}

#[test]
fn user_units_skip_root_check() {
    let src = "[Unit]\nDescription=x\n[Service]\nExecStart=/usr/bin/x\n";
    let target = Target::for_path(Path::new("home/.config/systemd/user/x.service")).unwrap();
    let got: BTreeSet<_> = lint_str(src, target, &Config::default())
        .iter()
        .map(|f| f.rule)
        .collect();
    assert!(!got.contains("SD301"));
    assert!(got.contains("SD302"));
}

#[test]
fn dynamic_user_implies_sandboxing() {
    let src = "[Unit]\nDescription=x\n[Service]\nExecStart=/usr/bin/x\nDynamicUser=yes\nNoNewPrivileges=yes\n";
    assert!(lint(src, "x.service").is_empty());
}

#[test]
fn oneshot_allows_multiple_execstart_and_no_execstart_with_execstop() {
    let src = "[Unit]\nDescription=x\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStop=/usr/bin/x stop\nUser=x\nNoNewPrivileges=yes\nProtectSystem=full\nProtectHome=read-only\nPrivateTmp=yes\n";
    assert!(lint(src, "x.service").is_empty());
    let none = "[Unit]\nDescription=x\n[Service]\nRemainAfterExit=yes\n";
    assert!(lint(none, "x.service").contains("SD201"));
}

#[test]
fn bare_program_names_and_prefixes_are_allowed() {
    let src = "[Unit]\nDescription=x\n[Service]\nExecStartPre=-+mkdir -p /run/x\nExecStart=@/usr/bin/x x-daemon\nUser=x\nNoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\n";
    assert!(lint(src, "x.service").is_empty());
}

#[test]
fn x_prefixed_sections_and_keys_are_ignored() {
    let src = "[Unit]\nDescription=x\nX-Foo=1\n[X-Custom]\nAnything=goes\n[Install]\nWantedBy=multi-user.target\n";
    assert!(lint(src, "x.target").is_empty());
}

#[test]
fn timer_with_clock_change_only_is_valid() {
    let src =
        "[Unit]\nDescription=x\n[Timer]\nOnClockChange=yes\n[Install]\nWantedBy=timers.target\n";
    assert!(lint(src, "x.timer").is_empty());
    let off =
        "[Unit]\nDescription=x\n[Timer]\nOnClockChange=no\n[Install]\nWantedBy=timers.target\n";
    assert!(lint(off, "x.timer").contains("SD209"));
}

#[test]
fn bom_and_crlf_are_tolerated() {
    let src = "\u{feff}[Unit]\r\nDescription=x\r\n[Install]\r\nWantedBy=multi-user.target\r\n";
    assert!(lint(src, "x.target").is_empty());
}
