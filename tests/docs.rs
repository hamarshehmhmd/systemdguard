//! Keeps docs/rules.md in sync with the rule catalogue.
//! Regenerate with: UPDATE_DOCS=1 cargo test --test docs

use systemdguard::rules::RULES;

fn render() -> String {
    let mut s = String::from(
        "# systemdguard rules\n\n<!-- Generated from src/rules.rs by `UPDATE_DOCS=1 cargo test --test docs`. Do not edit by hand. -->\n\n",
    );
    s.push_str("Severity is the default; override it per rule in `.systemdguard.conf` (`[Severity]` section). Suppress a finding with a `# systemdguard: ignore SDxxx` comment on the line above (above a `[Section]` header it covers the whole section), or `# systemdguard: ignore-file`.\n\n");
    s.push_str("| ID | Name | Severity | Category |\n|---|---|---|---|\n");
    for r in RULES {
        s.push_str(&format!(
            "| [{}](#{}) | `{}` | {} | {} |\n",
            r.id,
            r.id.to_lowercase(),
            r.name,
            r.severity.as_str(),
            r.category
        ));
    }
    for r in RULES {
        s.push_str(&format!(
            "\n## {}\n\n**{}** · {} · {}\n\n{}\n\n**Fix:** {}\n",
            r.id,
            r.name,
            r.severity.as_str(),
            r.category,
            r.description,
            r.fix
        ));
    }
    s
}

#[test]
fn rules_md_is_up_to_date() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/docs/rules.md");
    let want = render();
    if std::env::var_os("UPDATE_DOCS").is_some() {
        std::fs::write(path, &want).unwrap();
    }
    let got = std::fs::read_to_string(path)
        .unwrap_or_default()
        .replace("\r\n", "\n");
    assert_eq!(
        got, want,
        "docs/rules.md is stale; run UPDATE_DOCS=1 cargo test --test docs"
    );
}
