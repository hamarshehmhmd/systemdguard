//! Parser for systemd's INI-like unit file syntax (`systemd.syntax(7)`).
//!
//! Positions are kept for every section header and assignment so findings
//! can point at the exact line. The parser is lenient: it records problems
//! as [`SyntaxError`]s and keeps going, like systemd itself does.

/// One `Key=Value` assignment.
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub key: String,
    /// Value with continuation lines joined by a single space, trimmed.
    pub value: String,
    /// 1-based line of the key.
    pub line: usize,
    /// 1-based column where the value starts.
    pub value_column: usize,
}

/// A `[Section]` and its assignments, in file order.
#[derive(Debug, Clone, PartialEq)]
pub struct Section {
    pub name: String,
    pub line: usize,
    pub entries: Vec<Entry>,
}

/// A full-line comment (`#` or `;`).
#[derive(Debug, Clone, PartialEq)]
pub struct Comment {
    pub line: usize,
    pub text: String,
}

/// A recoverable syntax problem.
#[derive(Debug, Clone, PartialEq)]
pub struct SyntaxError {
    pub line: usize,
    pub column: usize,
    pub message: String,
}

/// Parsed file.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Document {
    pub sections: Vec<Section>,
    pub comments: Vec<Comment>,
    pub errors: Vec<SyntaxError>,
}

impl Document {
    /// All sections with this name (a section may appear more than once).
    pub fn sections_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Section> + 'a {
        self.sections.iter().filter(move |s| s.name == name)
    }

    pub fn has_section(&self, name: &str) -> bool {
        self.sections.iter().any(|s| s.name == name)
    }

    /// Every entry with this key in sections with this name.
    pub fn entries<'a>(
        &'a self,
        section: &'a str,
        key: &'a str,
    ) -> impl Iterator<Item = &'a Entry> + 'a {
        self.sections_named(section)
            .flat_map(|s| s.entries.iter())
            .filter(move |e| e.key == key)
    }

    /// Effective (last) value of a key, honouring empty-value resets.
    pub fn last(&self, section: &str, key: &str) -> Option<&Entry> {
        self.sections
            .iter()
            .filter(|s| s.name == section)
            .flat_map(|s| s.entries.iter())
            .rfind(|e| e.key == key)
    }

    /// Space-separated list values of a key, with empty assignments resetting
    /// the list (as systemd does for dependency and list settings).
    pub fn list(&self, section: &str, key: &str) -> Vec<String> {
        let mut out = Vec::new();
        for e in self.entries(section, key) {
            if e.value.is_empty() {
                out.clear();
            } else {
                out.extend(e.value.split_whitespace().map(str::to_string));
            }
        }
        out
    }
}

/// Parse unit-file text.
pub fn parse(src: &str) -> Document {
    let mut doc = Document::default();
    let lines: Vec<&str> = src.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let lineno = i + 1;
        let raw = lines[i].strip_prefix('\u{feff}').unwrap_or(lines[i]);
        i += 1;
        let trimmed = raw.trim_start();
        let indent = raw.len() - trimmed.len();
        let t = trimmed.trim_end();
        if t.is_empty() {
            continue;
        }
        if t.starts_with('#') || t.starts_with(';') {
            doc.comments.push(Comment {
                line: lineno,
                text: t[1..].to_string(),
            });
            continue;
        }
        if t.starts_with('[') {
            if !t.ends_with(']') || t.len() < 3 {
                doc.errors.push(SyntaxError {
                    line: lineno,
                    column: indent + 1,
                    message: format!("invalid section header `{t}`"),
                });
                continue;
            }
            doc.sections.push(Section {
                name: t[1..t.len() - 1].to_string(),
                line: lineno,
                entries: vec![],
            });
            continue;
        }
        // Assignment, possibly continued with trailing backslashes.
        let mut text = t.to_string();
        while text.ends_with('\\') {
            text.pop();
            let mut joined = false;
            while i < lines.len() {
                let next = lines[i].trim();
                i += 1;
                if next.starts_with('#') || next.starts_with(';') {
                    continue;
                }
                text.push(' ');
                text.push_str(next);
                joined = true;
                break;
            }
            if !joined {
                break;
            }
        }
        let Some(eq) = text.find('=') else {
            doc.errors.push(SyntaxError {
                line: lineno,
                column: indent + 1,
                message: format!("missing '=' in `{}`; systemd ignores this line", t),
            });
            continue;
        };
        let key = text[..eq].trim().to_string();
        let after = &text[eq + 1..];
        let lead = after.len() - after.trim_start().len();
        let value = after.trim().to_string();
        if key.is_empty() {
            doc.errors.push(SyntaxError {
                line: lineno,
                column: indent + 1,
                message: "assignment with an empty key".into(),
            });
            continue;
        }
        let entry = Entry {
            key,
            value,
            line: lineno,
            value_column: indent + eq + 2 + lead,
        };
        match doc.sections.last_mut() {
            Some(s) => s.entries.push(entry),
            None => doc.errors.push(SyntaxError {
                line: lineno,
                column: indent + 1,
                message: format!(
                    "assignment `{}=` outside of any section; systemd ignores it",
                    entry.key
                ),
            }),
        }
    }
    doc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sections_entries_and_continuations() {
        let d = parse(
            "# top\n[Unit]\nDescription = Hello world \n\n[Service]\nExecStart=/bin/echo a \\\n  # skipped\n  b\n; semi\n",
        );
        assert_eq!(d.sections.len(), 2);
        assert_eq!(d.sections[0].entries[0].value, "Hello world");
        assert_eq!(d.sections[0].entries[0].value_column, 15);
        assert_eq!(d.sections[1].entries[0].value, "/bin/echo a  b");
        assert_eq!(d.comments.len(), 2);
        assert!(d.errors.is_empty());
    }

    #[test]
    fn reports_syntax_errors() {
        let d = parse("Orphan=1\n[Unit\n[Unit]\nNoEquals\n=x\n");
        let msgs: Vec<_> = d.errors.iter().map(|e| e.line).collect();
        assert_eq!(msgs, vec![1, 2, 4, 5]);
    }

    #[test]
    fn list_honours_resets() {
        let d = parse("[Unit]\nAfter=a b\nAfter=\nAfter=c\n");
        assert_eq!(d.list("Unit", "After"), vec!["c"]);
    }
}
