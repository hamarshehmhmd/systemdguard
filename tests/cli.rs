use std::process::Command;

fn run(args: &[&str]) -> (i32, String, String) {
    let mut c = Command::new(env!("CARGO_BIN_EXE_systemdguard"));
    c.current_dir(env!("CARGO_MANIFEST_DIR"));
    c.args(args);
    // The repository's own .systemdguard.conf ignores the fixtures.
    if !matches!(args.first(), Some(&"rules" | &"explain")) && !args.contains(&"-c") {
        c.arg("--no-config");
    }
    let o = c.output().unwrap();
    (
        o.status.code().unwrap(),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

#[test]
fn clean_directory_exits_zero() {
    let (code, out, _) = run(&["tests/fixtures/good", "--color", "never"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("0 problem(s) in 4 file(s)"), "{out}");
}

#[test]
fn findings_exit_one_and_fail_on_controls_it() {
    assert_eq!(run(&["tests/fixtures/bad"]).0, 1);
    assert_eq!(run(&["tests/fixtures/bad", "--fail-on", "never"]).0, 0);
    // Only info-level hardening findings in the forking fixture.
    assert_eq!(
        run(&["tests/fixtures/bad/forking.service", "--fail-on", "warning"]).0,
        0
    );
    assert_eq!(
        run(&[
            "check",
            "tests/fixtures/bad/forking.service",
            "--fail-on",
            "info"
        ])
        .0,
        1
    );
}

#[test]
fn usage_errors_exit_two() {
    assert_eq!(run(&["does/not/exist"]).0, 2);
    assert_eq!(run(&["--ignore", "SD999", "tests/fixtures/good"]).0, 2);
    assert_eq!(run(&["--fail-on", "loud", "tests/fixtures/good"]).0, 2);
    assert_eq!(run(&["--type", "bogus", "tests/fixtures/good"]).0, 2);
    assert_eq!(run(&["explain", "SD999"]).0, 2);
    assert_eq!(run(&["README.md"]).0, 2);
}

#[test]
fn type_flag_lints_templates() {
    let (code, out, _) = run(&[
        "--type",
        "service",
        "--color",
        "never",
        "tests/fixtures/templates/app.service.in",
    ]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("SD003"), "{out}");
}

#[test]
fn json_output_is_structured() {
    let (_, out, _) = run(&["tests/fixtures/bad/oneshot.service", "--format", "json"]);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    let f = &v[0]["findings"];
    assert!(f.as_array().unwrap().iter().any(|x| x["rule"] == "SD203"
        && x["name"] == "oneshot-restart"
        && x["severity"] == "error"
        && x["line"] == 7));
}

#[test]
fn sarif_output_is_valid() {
    let (_, out, _) = run(&["tests/fixtures/bad", "--format", "sarif"]);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["version"], "2.1.0");
    let run0 = &v["runs"][0];
    assert_eq!(run0["tool"]["driver"]["name"], "systemdguard");
    let n_rules = run0["tool"]["driver"]["rules"].as_array().unwrap().len();
    assert_eq!(n_rules, systemdguard::rules::RULES.len());
    let results = run0["results"].as_array().unwrap();
    assert!(!results.is_empty());
    for r in results {
        let idx = r["ruleIndex"].as_u64().unwrap() as usize;
        assert_eq!(run0["tool"]["driver"]["rules"][idx]["id"], r["ruleId"]);
        assert!(
            r["locations"][0]["physicalLocation"]["region"]["startLine"]
                .as_u64()
                .unwrap()
                >= 1
        );
    }
}

#[test]
fn github_annotations() {
    let (_, out, _) = run(&["tests/fixtures/bad/oneshot.service", "--format", "github"]);
    assert!(out.contains("::error file=tests/fixtures/bad/oneshot.service,line=7,col=9,title=SD203 oneshot-restart::"), "{out}");
    assert!(out.contains("::notice "), "{out}");
}

#[test]
fn rules_and_explain() {
    let (code, out, _) = run(&["rules"]);
    assert_eq!(code, 0);
    assert_eq!(out.lines().count(), systemdguard::rules::RULES.len());
    let (code, out, _) = run(&["explain", "sd104"]);
    assert_eq!(code, 0);
    assert!(out.contains("relative-exec-path"));
    assert!(out.contains("docs/rules.md#sd104"));
}

#[test]
fn repo_config_is_honoured_and_hardening_flag() {
    // With the repository config, fixtures are skipped entirely -> only real units remain.
    let (code, _, err) = run(&["-c", ".systemdguard.conf", "tests/fixtures"]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("no systemd unit"));
    let (_, out, _) = run(&[
        "tests/fixtures/bad/forking.service",
        "--no-hardening",
        "--color",
        "never",
    ]);
    assert!(!out.contains("SD30"), "{out}");
}
