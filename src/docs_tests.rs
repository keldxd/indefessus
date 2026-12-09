//! Checks that the threat model (docs/THREAT-MODEL.md) and the attack roadmap
//! (docs/ATTACK-ROADMAP.md) keep their promises: stable, unique IDs, plain wording, and no
//! proof cited that does not exist. Every test the threat model cites by `test:file::name` must
//! be a function in that source file, so renaming or deleting a cited test fails the build
//! instead of leaving the document claiming a proof that is gone. The roadmap describes work
//! that does not exist yet, so it may cite no tests at all, and every item in it must fill
//! every field.

const THREAT_MODEL: &str = include_str!("../docs/THREAT-MODEL.md");
const ROADMAP: &str = include_str!("../docs/ATTACK-ROADMAP.md");

/// Every source file a citation may point at.
const SOURCES: &[(&str, &str)] = &[
    ("attach", include_str!("attach.rs")),
    ("canary", include_str!("canary.rs")),
    ("clock", include_str!("clock.rs")),
    ("collection", include_str!("collection.rs")),
    ("config", include_str!("config.rs")),
    ("doctor", include_str!("doctor.rs")),
    ("evaluate", include_str!("evaluate.rs")),
    ("evidence", include_str!("evidence.rs")),
    ("http", include_str!("http.rs")),
    ("mail", include_str!("mail.rs")),
    ("main", include_str!("main.rs")),
    ("net", include_str!("net.rs")),
    ("rawmail", include_str!("rawmail.rs")),
    ("report", include_str!("report.rs")),
    ("report_html", include_str!("report_html.rs")),
    ("runlock", include_str!("runlock.rs")),
    ("scenarios", include_str!("scenarios.rs")),
    ("selftest", include_str!("selftest.rs")),
    ("store", include_str!("store.rs")),
    ("tunnel", include_str!("tunnel.rs")),
    ("util", include_str!("util.rs")),
    ("wizard", include_str!("wizard.rs")),
];

const COVERAGE: [&str; 4] = ["Testable", "Partial", "Not testable", "Out of scope"];
const PRIORITY: [&str; 4] = ["Critical", "High", "Medium", "Exploratory"];
/// The labelled fields of a full roadmap entry, after its `#### R1. Attack` heading.
const ENTRY_FIELDS: [&str; 8] = [
    "**Entry point.**",
    "**Preconditions.**",
    "**Test design.**",
    "**Expected evidence.**",
    "**Detection limit.**",
    "**Mitigation.**",
    "**Priority.**",
    "**Dependencies.**",
];

/// The `test:file::name` citations, in order.
fn cited_tests(doc: &str) -> Vec<(&str, &str)> {
    doc.split("`test:").skip(1).filter_map(|rest| rest.split('`').next()?.split_once("::")).collect()
}

/// A capital letter followed by digits, such as "T3" or "R88".
fn is_id(word: &str) -> bool {
    let mut chars = word.chars();
    let letter = chars.next().is_some_and(|c| c.is_ascii_uppercase());
    let number = chars.as_str();
    letter && !number.is_empty() && number.chars().all(|c| c.is_ascii_digit())
}

/// The IDs that open an entry: `### T3.` headings, `| A1 |` table rows, and `- **E1,` or
/// `- **L1.` list items. Only a capital letter followed by digits counts as an ID, so
/// headings such as `### Phase 0.` and `#### R57.` detail entries are not IDs.
fn entry_ids(doc: &str) -> Vec<String> {
    let mut ids = Vec::new();
    for line in doc.lines() {
        let candidate = if let Some(rest) = line.strip_prefix("### ") {
            rest.split('.').next()
        } else if let Some(rest) = line.strip_prefix("| ") {
            rest.split(' ').next()
        } else if let Some(rest) = line.strip_prefix("- **") {
            rest.split(['.', ',']).next()
        } else {
            None
        };
        if let Some(id) = candidate.filter(|id| is_id(id)) {
            ids.push(id.to_string());
        }
    }
    ids
}

/// Each prefix's IDs are unique and run 1, 2, 3 and so on with no gap. IDs are never reused
/// or skipped: a removed entry keeps its number and says why.
fn check_ids(name: &str, doc: &str, prefixes: &[char]) {
    let ids = entry_ids(doc);
    for (i, id) in ids.iter().enumerate() {
        assert!(!ids[..i].contains(id), "{id} is used twice in {name}");
    }
    for prefix in ['A', 'B', 'X', 'E', 'S', 'T', 'L', 'O', 'R'] {
        let numbers: Vec<u32> = ids.iter().filter(|id| id.starts_with(prefix)).filter_map(|id| id[1..].parse().ok()).collect();
        if !prefixes.contains(&prefix) {
            assert!(numbers.is_empty(), "{name} has {prefix} entries, which belong in the other document");
            continue;
        }
        assert!(!numbers.is_empty(), "no {prefix} entries in {name}");
        for (expected, found) in (1..).zip(&numbers) {
            assert_eq!(*found, expected, "{prefix} entries in {name} must run 1, 2, 3 and so on, in order");
        }
    }
}

/// The cells of a table row, trimmed: `| R1 | a | b |` gives ["R1", "a", "b"].
fn cells(line: &str) -> Vec<&str> {
    let inner = line.trim().trim_start_matches('|').trim_end_matches('|');
    inner.split('|').map(str::trim).collect()
}

/// The roadmap's item rows: table rows whose first cell is an R ID.
fn roadmap_rows(doc: &str) -> Vec<Vec<&str>> {
    doc.lines().filter(|l| l.starts_with("| R")).map(cells).filter(|c| c.first().is_some_and(|id| id.starts_with('R') && is_id(id))).collect()
}

/// The full entries: `#### R57. Attack` headings, each with the text up to the next heading.
fn roadmap_entries(doc: &str) -> Vec<(&str, String)> {
    let mut entries = Vec::new();
    let mut lines = doc.lines().peekable();
    while let Some(line) = lines.next() {
        let Some(rest) = line.strip_prefix("#### ") else { continue };
        let id = rest.split('.').next().unwrap_or("");
        let mut text = String::new();
        while let Some(next) = lines.peek() {
            if next.starts_with('#') {
                break;
            }
            text.push_str(next);
            text.push('\n');
            lines.next();
        }
        entries.push((id, text));
    }
    entries
}

#[test]
fn threat_model_ids_are_unique() {
    check_ids("docs/THREAT-MODEL.md", THREAT_MODEL, &['A', 'B', 'X', 'E', 'S', 'T', 'L']);
}

#[test]
fn roadmap_ids_are_unique() {
    check_ids("docs/ATTACK-ROADMAP.md", ROADMAP, &['O', 'R']);
}

#[test]
fn threat_model_tests_exist() {
    let cited = cited_tests(THREAT_MODEL);
    assert!(cited.len() >= 20, "only {} test citations found: is the `test:file::name` form still used?", cited.len());
    for (file, name) in cited {
        let source = SOURCES.iter().find(|(f, _)| *f == file).map(|(_, s)| *s);
        let source = source.unwrap_or_else(|| panic!("docs/THREAT-MODEL.md cites test:{file}::{name}, but there is no src/{file}.rs"));
        assert!(
            source.contains(&format!("fn {name}(")),
            "docs/THREAT-MODEL.md cites test:{file}::{name}, but src/{file}.rs has no such test"
        );
    }
}

#[test]
fn roadmap_cites_no_tests() {
    assert!(!ROADMAP.contains("`test:"), "docs/ATTACK-ROADMAP.md cites a test, but it describes work that does not exist yet");
}

#[test]
fn docs_have_no_dashes_for_punctuation() {
    for (name, doc) in [("docs/THREAT-MODEL.md", THREAT_MODEL), ("docs/ATTACK-ROADMAP.md", ROADMAP)] {
        assert!(!doc.contains('\u{2014}'), "em dash in {name}");
        assert!(!doc.contains('\u{2013}'), "en dash in {name}");
    }
}

#[test]
fn every_roadmap_item_fills_every_field() {
    let rows = roadmap_rows(ROADMAP);
    assert!(rows.len() >= 80, "only {} roadmap rows found: has the table format changed?", rows.len());
    for row in &rows {
        let id = row[0];
        assert_eq!(row.len(), 8, "{id}: a roadmap row has 8 cells (ID, Attack, Entry point, Coverage today, Detection evidence, Platform mitigation, Priority, Depends on)");
        for (i, cell) in row.iter().enumerate() {
            assert!(!cell.is_empty(), "{id}: field {} is empty", i + 1);
        }
        let coverage = row[3];
        assert!(
            COVERAGE.iter().any(|c| coverage == *c || coverage.starts_with(&format!("{c}:"))),
            "{id}: coverage must be Testable, Partial, Not testable or Out of scope, not \"{coverage}\""
        );
        let evidence = row[4];
        let outcome = evidence.strip_prefix('O').and_then(|rest| rest.chars().next()).is_some_and(|c| ('1'..='6').contains(&c));
        assert!(outcome || evidence.starts_with("Indefessus"), "{id}: detection evidence must start with the outcome it establishes (O1 to O6), or \"Indefessus\"");
        assert!(PRIORITY.contains(&row[6]), "{id}: priority must be Critical, High, Medium or Exploratory, not \"{}\"", row[6]);
    }
}

#[test]
fn critical_and_high_items_have_a_full_entry() {
    let rows = roadmap_rows(ROADMAP);
    let entries = roadmap_entries(ROADMAP);
    for (i, (id, _)) in entries.iter().enumerate() {
        assert!(rows.iter().any(|r| r[0] == *id), "#### {id} has no row in a family table");
        assert!(!entries[..i].iter().any(|(e, _)| e == id), "#### {id} appears twice");
    }
    for row in &rows {
        let (id, priority) = (row[0], row[6]);
        let entry = entries.iter().find(|(e, _)| *e == id);
        if priority != "Critical" && priority != "High" {
            continue;
        }
        let (_, text) = entry.unwrap_or_else(|| panic!("{id} is {priority}, so it needs a full entry (#### {id}. ...)"));
        for field in ENTRY_FIELDS {
            assert!(text.contains(field), "{id}: the full entry has no {field} field");
        }
        assert!(text.contains(&format!("**Priority.** {priority}")), "{id}: the full entry's priority differs from its row ({priority})");
    }
}
