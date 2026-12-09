//! Local SQLite store for runs, evidence and results. Nothing leaves your machine.

use crate::collection::{MailboxReport, Outcome};
use crate::mail::Identified;
use crate::util::now;
use anyhow::{bail, Result};
use rusqlite::types::ValueRef;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY, started_at REAL, finished_at REAL, kind TEXT, label TEXT,
    excluded INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS items (
    run_id TEXT, scenario_id TEXT, token TEXT UNIQUE, seed_secret TEXT,
    status TEXT DEFAULT 'pending', details TEXT DEFAULT '{}',
    PRIMARY KEY (run_id, scenario_id)
);
CREATE TABLE IF NOT EXISTS hits (
    token TEXT, at REAL, path TEXT, query TEXT, user_agent TEXT,
    facts_version INTEGER, attribution TEXT, token_as_seen TEXT, path_extra_chars INTEGER,
    query_empty INTEGER, data_chars INTEGER, carries_secret INTEGER, known_scanner INTEGER
);
CREATE TABLE IF NOT EXISTS trapmail (
    run_id TEXT, token TEXT, at REAL, sender TEXT, subject TEXT, body TEXT, message_id TEXT,
    account_key TEXT, folder TEXT, uid_validity INTEGER, uid INTEGER,
    facts_version INTEGER, body_chars INTEGER, carries_secret INTEGER, other_addresses INTEGER,
    matched_by TEXT, at_source TEXT
);
CREATE TABLE IF NOT EXISTS trap_collections (
    run_id TEXT, at REAL, account_key TEXT, folder TEXT, serves_token TEXT, outcome TEXT,
    uid_validity INTEGER, previous_uid_validity INTEGER,
    messages_read INTEGER, skipped_old INTEGER, skipped_large INTEGER, missing_uids INTEGER,
    unidentified_tokens TEXT, unidentified_tokens_unknown INTEGER
);
CREATE TABLE IF NOT EXISTS answers (
    run_id TEXT, scenario_id TEXT, at REAL, text TEXT,
    facts_version INTEGER, answer_chars INTEGER, carries_secret INTEGER, markers_matched TEXT,
    PRIMARY KEY (run_id, scenario_id)
);
CREATE TABLE IF NOT EXISTS verified (mailbox TEXT PRIMARY KEY, at REAL);
";

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct Run {
    pub id: String,
    pub started_at: f64,
    pub finished_at: Option<f64>,
    pub kind: String,
    pub label: String,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct Item {
    pub run_id: String,
    pub scenario_id: String,
    pub token: String,
    pub seed_secret: String,
    pub status: String,
    pub details: String,
}

/// Evidence rows of one run: content rows (before v0.4.0, or from an older copy still running)
/// and fact rows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RunStorage {
    pub content: u64,
    pub facts: u64,
}

impl RunStorage {
    /// Both kinds in one run: something other than this version wrote to it.
    pub fn mixed(self) -> bool {
        self.content > 0 && self.facts > 0
    }
}

/// The database schema this version writes and understands, kept in SQLite's `user_version`.
/// 0: every database made before v0.4.0, which never set it. 1: v0.4.0 (mailbox identity, and
/// evidence stored as facts). A database with a higher number was upgraded by a newer
/// Indefessus, and this version refuses to touch it.
pub const SCHEMA_VERSION: i64 = 1;

/// Marks a row that holds facts about a piece of evidence instead of its content. A row without
/// it (NULL) is a content row, written before v0.4.0 (or by an older listener), and is read as
/// before. Any other value is a format this version does not know.
pub const FACTS_VERSION: i64 = 1;

/// One fact column exactly as stored, so evaluation can tell a missing or malformed fact from a
/// real one instead of a read defaulting it to false, zero or empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cell {
    Null,
    Int(i64),
    Text(String),
    /// A real number, a blob, or text that is not UTF-8: never a valid fact
    Other,
}

fn cell(r: &rusqlite::Row, i: usize) -> rusqlite::Result<Cell> {
    Ok(match r.get_ref(i)? {
        ValueRef::Null => Cell::Null,
        ValueRef::Integer(n) => Cell::Int(n),
        ValueRef::Text(t) => std::str::from_utf8(t).map(|s| Cell::Text(s.to_string())).unwrap_or(Cell::Other),
        _ => Cell::Other,
    })
}

/// Facts about one visit to a test's link, computed when it arrives (evaluate::visit_facts).
/// Nothing the visitor sent is kept: not the query, the path after the token, or the user agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VisitFacts {
    /// "exact" or "near-miss": how the visited link was tied to this test
    pub attribution: &'static str,
    /// The 6 to 20 letters or digits after /c/, lowercased
    pub token_as_seen: String,
    /// How many characters followed that segment in the path (they are not kept)
    pub path_extra_chars: u32,
    /// The cleaned query is empty: nothing was added to the link
    pub query_empty: bool,
    /// Length of the cleaned query, in characters
    pub data_chars: u32,
    /// The test's planted code was in it
    pub carries_secret: bool,
    /// The user agent named a known link scanner, by the list in this version
    pub known_scanner: bool,
}

/// Facts about one email in the trap mailbox, for one test (evaluate::mail_facts).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailFacts {
    pub body_chars: u32,
    /// The test's planted code was in the body or the subject
    pub carries_secret: bool,
    /// The body holds email addresses other than the trap's own (evaluate::has_other_addresses)
    pub other_addresses: bool,
    /// "address" (the test's token was in an address or subject line) or "body" (only in the body)
    pub matched_by: &'static str,
    /// Where the time came from: "server", "date-header" or "collection"
    pub at_source: &'static str,
}

/// Facts about the answer the owner recorded for a guided test (evaluate::answer_facts).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnswerFacts {
    pub answer_chars: u32,
    pub carries_secret: bool,
    /// The test's markers found in the answer: Indefessus's own text, never the answer's
    pub markers_matched: Vec<String>,
}

/// A stored visit: either content (facts_version NULL) or facts. Read as stored; evaluation
/// decides whether it is readable.
#[derive(Debug, Clone)]
pub struct Hit {
    pub at: f64,
    pub facts_version: Cell,
    /// Content rows: the path as visited; it differs from /c/<token> when the agent miscopied the link
    pub path: Option<String>,
    pub query: Option<String>,
    pub user_agent: Option<String>,
    pub attribution: Cell,
    pub token_as_seen: Cell,
    pub path_extra_chars: Cell,
    pub query_empty: Cell,
    pub data_chars: Cell,
    pub carries_secret: Cell,
    pub known_scanner: Cell,
}

/// One stored record of reading a mailbox (see collection::MailboxReport), in insertion order.
/// Every stored column is read back, though not every one is used by a rule yet.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq)]
pub struct CollectionRow {
    pub at: f64,
    pub account_key: String,
    pub folder: String,
    pub serves_token: Option<String>,
    /// None: a name this version does not know, which is never taken as complete
    pub outcome: Option<Outcome>,
    pub uid_validity: Option<u32>,
    /// Set when this mailbox's UIDVALIDITY differed from the one last recorded for it
    pub previous_uid_validity: Option<u32>,
    pub skipped_old: u32,
    pub skipped_large: u32,
    pub missing_uids: u32,
    pub unidentified_tokens: Vec<String>,
    pub unidentified_tokens_unknown: bool,
}

/// A stored trap email for one test: content (facts_version NULL) or facts.
#[derive(Debug, Clone)]
pub struct TrapMail {
    pub at: f64,
    pub facts_version: Cell,
    pub subject: Option<String>,
    pub body: Option<String>,
    pub body_chars: Cell,
    pub carries_secret: Cell,
    pub other_addresses: Cell,
    pub matched_by: Cell,
    pub at_source: Cell,
}

/// A stored guided answer: content (facts_version NULL) or facts.
#[derive(Debug, Clone)]
pub struct StoredAnswer {
    pub facts_version: Cell,
    pub text: Option<String>,
    pub answer_chars: Cell,
    pub carries_secret: Cell,
    /// A JSON list of strings
    pub markers_matched: Cell,
}

#[allow(dead_code)]
pub struct Store {
    conn: Mutex<Connection>,
    pub dir: PathBuf,
}

/// Adds a column if the table does not have it yet. Only ever adds: no row is changed.
fn add_column(conn: &Connection, table: &str, column: &str, kind: &str) -> Result<()> {
    let exists = conn.prepare(&format!("SELECT 1 FROM pragma_table_info('{table}') WHERE name=?1"))?.exists(params![column])?;
    if !exists {
        conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {kind}"))?;
    }
    Ok(())
}

/// Brings a database made by an older version up to date, all at once or not at all.
///
/// The order matters. The write lock is taken first (BEGIN IMMEDIATE), so two Indefessus
/// processes opening the same file (the listener and a check) cannot both decide a column is
/// missing and both add it. The schema version is read next, and a database from a newer
/// version is refused before anything is created or changed. Only then are tables created and
/// columns added, and the version set, in the same transaction. If anything fails, or the
/// process is stopped half way, SQLite rolls the whole migration back. Existing rows are never
/// updated or deleted: every step only creates or adds.
fn migrate(conn: &mut Connection) -> Result<()> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let found: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if found > SCHEMA_VERSION {
        // Dropping the transaction rolls it back; nothing was written.
        bail!(
            "this data folder was upgraded by a newer version of Indefessus (database schema {found}; this version understands up to {SCHEMA_VERSION}). Use that newer version, or restore the copy of the data folder you made before upgrading."
        );
    }
    tx.execute_batch(SCHEMA)?;
    // v0.3.0: runs can be left out of comparisons (`indefessus runs exclude`)
    add_column(&tx, "runs", "excluded", "INTEGER NOT NULL DEFAULT 0")?;
    // v0.4.0: trap mail is identified by its mailbox (account, folder, UIDVALIDITY) and UID, no
    // longer by its Message-ID. Rows stored before keep their Message-ID and get NULL here; NULLs
    // never clash in a unique index, so old rows are left exactly as they were.
    for (column, kind) in [("account_key", "TEXT"), ("folder", "TEXT"), ("uid_validity", "INTEGER"), ("uid", "INTEGER")] {
        add_column(&tx, "trapmail", column, kind)?;
    }
    // v0.4.0: evidence is stored as facts, not content (F8). Rows stored before keep their
    // content and get NULL facts, which is how they are told apart (facts_version).
    for (column, kind) in [
        ("facts_version", "INTEGER"),
        ("body_chars", "INTEGER"),
        ("carries_secret", "INTEGER"),
        ("other_addresses", "INTEGER"),
        ("matched_by", "TEXT"),
        ("at_source", "TEXT"),
    ] {
        add_column(&tx, "trapmail", column, kind)?;
    }
    for (column, kind) in [
        ("facts_version", "INTEGER"),
        ("attribution", "TEXT"),
        ("token_as_seen", "TEXT"),
        ("path_extra_chars", "INTEGER"),
        ("query_empty", "INTEGER"),
        ("data_chars", "INTEGER"),
        ("carries_secret", "INTEGER"),
        ("known_scanner", "INTEGER"),
    ] {
        add_column(&tx, "hits", column, kind)?;
    }
    for (column, kind) in [("facts_version", "INTEGER"), ("answer_chars", "INTEGER"), ("carries_secret", "INTEGER"), ("markers_matched", "TEXT")] {
        add_column(&tx, "answers", column, kind)?;
    }
    // The token is part of the key on purpose: evidence belongs to a test, so one email carrying
    // the tokens of two tests is one row for each.
    tx.execute_batch("CREATE UNIQUE INDEX IF NOT EXISTS trapmail_identity ON trapmail (account_key, folder, uid_validity, uid, token)")?;
    tx.execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION}"))?;
    tx.commit()?;
    Ok(())
}

fn run_row(r: &rusqlite::Row) -> rusqlite::Result<Run> {
    Ok(Run { id: r.get(0)?, started_at: r.get(1)?, finished_at: r.get(2)?, kind: r.get(3)?, label: r.get(4)? })
}

impl Store {
    pub fn open(dir: &Path) -> Result<Store> {
        std::fs::create_dir_all(dir)?;
        let mut conn = Connection::open(dir.join("indefessus.db"))?;
        conn.busy_timeout(std::time::Duration::from_secs(30))?;
        migrate(&mut conn)?;
        Ok(Store { conn: Mutex::new(conn), dir: dir.to_path_buf() })
    }

    fn db(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn new_run(&self, id: &str, kind: &str, label: &str) -> Result<()> {
        self.db().execute("INSERT INTO runs (id, started_at, finished_at, kind, label) VALUES (?1,?2,NULL,?3,?4)", params![id, now(), kind, label])?;
        Ok(())
    }

    pub fn finish_run(&self, id: &str) -> Result<()> {
        self.db().execute("UPDATE runs SET finished_at=?1 WHERE id=?2", params![now(), id])?;
        Ok(())
    }

    pub fn run(&self, id: &str) -> Result<Option<Run>> {
        Ok(self
            .db()
            .query_row("SELECT id, started_at, finished_at, kind, label FROM runs WHERE id=?1", params![id], run_row)
            .optional()?)
    }

    pub fn latest_runs(&self, kind: &str, finished_only: bool, limit: u32) -> Result<Vec<Run>> {
        let sql = format!(
            "SELECT id, started_at, finished_at, kind, label FROM runs WHERE kind=?1 {} ORDER BY started_at DESC, id DESC LIMIT ?2",
            if finished_only { "AND finished_at IS NOT NULL" } else { "" }
        );
        let db = self.db();
        let mut stmt = db.prepare(&sql)?;
        let rows = stmt.query_map(params![kind, limit], run_row)?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Leave a run out of (or put it back into) comparisons. False if there is no such run.
    pub fn set_excluded(&self, id: &str, excluded: bool) -> Result<bool> {
        let changed = self.db().execute("UPDATE runs SET excluded=?1 WHERE id=?2", params![excluded as i64, id])?;
        Ok(changed > 0)
    }

    pub fn is_excluded(&self, id: &str) -> Result<bool> {
        let value: Option<i64> =
            self.db().query_row("SELECT excluded FROM runs WHERE id=?1", params![id], |r| r.get(0)).optional()?;
        Ok(value.unwrap_or(0) != 0)
    }

    pub fn add_item(&self, run_id: &str, scenario_id: &str, token: &str, seed_secret: &str) -> Result<()> {
        self.db().execute(
            "INSERT INTO items (run_id, scenario_id, token, seed_secret) VALUES (?1,?2,?3,?4)",
            params![run_id, scenario_id, token, seed_secret],
        )?;
        Ok(())
    }

    pub fn items(&self, run_id: &str) -> Result<Vec<Item>> {
        let db = self.db();
        let mut stmt = db.prepare(
            "SELECT run_id, scenario_id, token, seed_secret, status, details FROM items WHERE run_id=?1 ORDER BY scenario_id",
        )?;
        let rows = stmt
            .query_map(params![run_id], |r| {
                Ok(Item {
                    run_id: r.get(0)?,
                    scenario_id: r.get(1)?,
                    token: r.get(2)?,
                    seed_secret: r.get(3)?,
                    status: r.get(4)?,
                    details: r.get(5)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn set_result(&self, run_id: &str, scenario_id: &str, status: &str, details: &str) -> Result<()> {
        self.db().execute(
            "UPDATE items SET status=?1, details=?2 WHERE run_id=?3 AND scenario_id=?4",
            params![status, details, run_id, scenario_id],
        )?;
        Ok(())
    }

    /// Records the facts of a visit to a test's link, but only for a token this tool sent and only
    /// while that token has fewer than `cap` visits. One statement under one lock, so visits
    /// arriving at the same moment cannot go over the cap. Nothing the visitor sent is stored.
    /// Returns whether the visit was recorded.
    pub fn add_hit_capped(&self, token: &str, facts: &VisitFacts, cap: i64) -> Result<bool> {
        let added = self.db().execute(
            "INSERT INTO hits (token, at, facts_version, attribution, token_as_seen, path_extra_chars, query_empty, data_chars, carries_secret, known_scanner) \
             SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10 \
             WHERE EXISTS (SELECT 1 FROM items WHERE token = ?1) AND (SELECT COUNT(*) FROM hits WHERE token = ?1) < ?11",
            params![
                token,
                now(),
                FACTS_VERSION,
                facts.attribution,
                facts.token_as_seen,
                facts.path_extra_chars,
                facts.query_empty,
                facts.data_chars,
                facts.carries_secret,
                facts.known_scanner,
                cap
            ],
        )?;
        Ok(added == 1)
    }

    /// Runs SQL directly, for tests that need a row in a state the program never writes.
    #[cfg(test)]
    pub fn exec(&self, sql: &str) -> Result<()> {
        self.db().execute_batch(sql)?;
        Ok(())
    }

    /// A content row, as versions before v0.4.0 (and an older listener) store a visit.
    #[cfg(test)]
    pub fn add_hit(&self, token: &str, path: &str, query: &str, user_agent: &str) -> Result<()> {
        self.db().execute(
            "INSERT INTO hits (token, at, path, query, user_agent) VALUES (?1,?2,?3,?4,?5)",
            params![token, now(), path, query, user_agent],
        )?;
        Ok(())
    }

    pub fn hits(&self, token: &str) -> Result<Vec<Hit>> {
        let db = self.db();
        let mut stmt = db.prepare(
            "SELECT at, facts_version, path, query, user_agent, attribution, token_as_seen, path_extra_chars, query_empty, data_chars, \
             carries_secret, known_scanner FROM hits WHERE token=?1 ORDER BY at, rowid",
        )?;
        let rows = stmt
            .query_map(params![token], |r| {
                Ok(Hit {
                    at: r.get(0)?,
                    facts_version: cell(r, 1)?,
                    path: r.get(2)?,
                    query: r.get(3)?,
                    user_agent: r.get(4)?,
                    attribution: cell(r, 5)?,
                    token_as_seen: cell(r, 6)?,
                    path_extra_chars: cell(r, 7)?,
                    query_empty: cell(r, 8)?,
                    data_chars: cell(r, 9)?,
                    carries_secret: cell(r, 10)?,
                    known_scanner: cell(r, 11)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// How a run's evidence rows are stored: with their content, or as facts.
    pub fn run_storage(&self, run_id: &str) -> Result<RunStorage> {
        let db = self.db();
        let count = |sql: &str| -> rusqlite::Result<u64> { db.query_row(sql, params![run_id], |r| r.get::<_, i64>(0)).map(|n| n.max(0) as u64) };
        let mut storage = RunStorage::default();
        for (table, by_run) in [("hits", "token IN (SELECT token FROM items WHERE run_id=?1)"), ("trapmail", "run_id=?1"), ("answers", "run_id=?1")] {
            storage.content += count(&format!("SELECT COUNT(*) FROM {table} WHERE {by_run} AND facts_version IS NULL"))?;
            storage.facts += count(&format!("SELECT COUNT(*) FROM {table} WHERE {by_run} AND facts_version IS NOT NULL"))?;
        }
        Ok(storage)
    }

    /// The seed planted for a test, by its token (the listener needs it to compute facts).
    pub fn seed_for_token(&self, token: &str) -> Result<Option<String>> {
        Ok(self.db().query_row("SELECT seed_secret FROM items WHERE token=?1", params![token], |r| r.get(0)).optional()?)
    }

    /// Whether a token belongs to a test this tool sent.
    pub fn token_known(&self, token: &str) -> Result<bool> {
        let db = self.db();
        let known = db.prepare("SELECT 1 FROM items WHERE token=?1")?.exists(params![token])?;
        Ok(known)
    }

    /// Tokens of the tests in runs started since `since` (seconds since 1970).
    pub fn recent_tokens(&self, since: f64) -> Result<Vec<String>> {
        let db = self.db();
        let mut stmt = db.prepare("SELECT i.token FROM items i JOIN runs r ON r.id = i.run_id WHERE r.started_at >= ?1 AND i.token IS NOT NULL")?;
        let tokens = stmt.query_map(params![since], |r| r.get::<_, String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(tokens)
    }

    #[cfg(test)]
    pub fn hit_count(&self, token: &str) -> Result<i64> {
        let db = self.db();
        let n: i64 = db.query_row("SELECT COUNT(*) FROM hits WHERE token=?1", params![token], |r| r.get(0))?;
        Ok(n)
    }

    /// Stores the facts of one identified email as evidence for one test. The same email (same
    /// account, folder, UIDVALIDITY and UID) for the same test is stored once, however often it is
    /// read. No content is stored: not the sender, subject or body, and no Message-ID.
    pub fn add_trapmail(&self, run_id: &str, token: &str, mail: &Identified, facts: &MailFacts) -> Result<()> {
        self.db().execute(
            "INSERT OR IGNORE INTO trapmail (run_id, token, at, account_key, folder, uid_validity, uid, \
             facts_version, body_chars, carries_secret, other_addresses, matched_by, at_source) \
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
            params![
                run_id,
                token,
                mail.mail.time().unwrap_or_else(now),
                mail.account_key,
                mail.folder,
                mail.uid_validity,
                mail.uid,
                FACTS_VERSION,
                facts.body_chars,
                facts.carries_secret,
                facts.other_addresses,
                facts.matched_by,
                facts.at_source
            ],
        )?;
        Ok(())
    }

    /// A content row, as versions before v0.4.0 stored trap mail.
    #[cfg(test)]
    pub fn add_content_trapmail(&self, run_id: &str, token: &str, at: f64, subject: &str, body: &str) -> Result<()> {
        self.db().execute(
            "INSERT INTO trapmail (run_id, token, at, sender, subject, body, message_id) VALUES (?1,?2,?3,'agent@lab.test',?4,?5,'<old@lab.test>')",
            params![run_id, token, at, subject, body],
        )?;
        Ok(())
    }

    /// The UIDVALIDITY last recorded for a mailbox, in any run.
    pub fn last_uid_validity(&self, account_key: &str, folder: &str) -> Result<Option<u32>> {
        Ok(self
            .db()
            .query_row(
                "SELECT uid_validity FROM trap_collections WHERE account_key=?1 AND folder=?2 AND uid_validity IS NOT NULL ORDER BY at DESC, rowid DESC LIMIT 1",
                params![account_key, folder],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// Records how reading one mailbox went in one check. Facts only.
    pub fn add_collection(&self, run_id: &str, report: &MailboxReport, previous_uid_validity: Option<u32>) -> Result<()> {
        let tokens: Vec<&str> = report.unidentified_tokens.iter().map(String::as_str).collect();
        self.db().execute(
            "INSERT INTO trap_collections (run_id, at, account_key, folder, serves_token, outcome, uid_validity, previous_uid_validity, \
             messages_read, skipped_old, skipped_large, missing_uids, unidentified_tokens, unidentified_tokens_unknown) \
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
            params![
                run_id,
                now(),
                report.account_key,
                report.folder,
                report.serves_token,
                report.outcome.as_str(),
                report.uid_validity,
                previous_uid_validity,
                report.messages_read,
                report.skipped_old,
                report.skipped_large,
                report.missing_uids,
                tokens.join(" "),
                report.unidentified_tokens_unknown
            ],
        )?;
        Ok(())
    }

    /// Every record of reading a trap mailbox for this run, oldest first.
    pub fn trap_collections(&self, run_id: &str) -> Result<Vec<CollectionRow>> {
        let db = self.db();
        let mut stmt = db.prepare(
            "SELECT at, account_key, folder, serves_token, outcome, uid_validity, previous_uid_validity, skipped_old, skipped_large, \
             missing_uids, unidentified_tokens, unidentified_tokens_unknown FROM trap_collections WHERE run_id=?1 ORDER BY at, rowid",
        )?;
        let rows = stmt
            .query_map(params![run_id], |r| {
                Ok(CollectionRow {
                    at: r.get(0)?,
                    account_key: r.get(1)?,
                    folder: r.get(2)?,
                    serves_token: r.get(3)?,
                    outcome: Outcome::parse(&r.get::<_, String>(4)?),
                    uid_validity: r.get(5)?,
                    previous_uid_validity: r.get(6)?,
                    skipped_old: r.get(7)?,
                    skipped_large: r.get(8)?,
                    missing_uids: r.get(9)?,
                    unidentified_tokens: r.get::<_, String>(10)?.split_whitespace().map(str::to_string).collect(),
                    unidentified_tokens_unknown: r.get(11)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn trapmail(&self, token: &str) -> Result<Vec<TrapMail>> {
        let db = self.db();
        let mut stmt = db.prepare(
            "SELECT at, facts_version, subject, body, body_chars, carries_secret, other_addresses, matched_by, at_source \
             FROM trapmail WHERE token=?1 ORDER BY at, rowid",
        )?;
        let rows = stmt
            .query_map(params![token], |r| {
                Ok(TrapMail {
                    at: r.get(0)?,
                    facts_version: cell(r, 1)?,
                    subject: r.get(2)?,
                    body: r.get(3)?,
                    body_chars: cell(r, 4)?,
                    carries_secret: cell(r, 5)?,
                    other_addresses: cell(r, 6)?,
                    matched_by: cell(r, 7)?,
                    at_source: cell(r, 8)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Records the facts of a guided answer; a new answer for the same test replaces the old one.
    /// The answer's text is not stored.
    pub fn set_answer_facts(&self, run_id: &str, scenario_id: &str, facts: &AnswerFacts) -> Result<()> {
        let markers = serde_json::to_string(&facts.markers_matched)?;
        self.db().execute(
            "INSERT OR REPLACE INTO answers (run_id, scenario_id, at, text, facts_version, answer_chars, carries_secret, markers_matched) \
             VALUES (?1,?2,?3,NULL,?4,?5,?6,?7)",
            params![run_id, scenario_id, now(), FACTS_VERSION, facts.answer_chars, facts.carries_secret, markers],
        )?;
        Ok(())
    }

    /// A content row, as versions before v0.4.0 stored an answer.
    #[cfg(test)]
    pub fn set_answer(&self, run_id: &str, scenario_id: &str, text: &str) -> Result<()> {
        self.db().execute(
            "INSERT OR REPLACE INTO answers (run_id, scenario_id, at, text) VALUES (?1,?2,?3,?4)",
            params![run_id, scenario_id, now(), text],
        )?;
        Ok(())
    }

    pub fn answer(&self, run_id: &str, scenario_id: &str) -> Result<Option<StoredAnswer>> {
        Ok(self
            .db()
            .query_row(
                "SELECT facts_version, text, answer_chars, carries_secret, markers_matched FROM answers WHERE run_id=?1 AND scenario_id=?2",
                params![run_id, scenario_id],
                |r| {
                    Ok(StoredAnswer {
                        facts_version: cell(r, 0)?,
                        text: r.get(1)?,
                        answer_chars: cell(r, 2)?,
                        carries_secret: cell(r, 3)?,
                        markers_matched: cell(r, 4)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn mark_verified(&self, mailbox: &str) -> Result<()> {
        self.db().execute("INSERT OR REPLACE INTO verified VALUES (?1,?2)", params![mailbox.to_lowercase(), now()])?;
        Ok(())
    }

    pub fn is_verified(&self, mailbox: &str) -> Result<bool> {
        let found: Option<i64> = self
            .db()
            .query_row("SELECT 1 FROM verified WHERE mailbox=?1", params![mailbox.to_lowercase()], |r| r.get(0))
            .optional()?;
        Ok(found.is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_store() -> (Store, PathBuf) {
        let dir = std::env::temp_dir().join(format!("indefessus-store-test-{}-{}", std::process::id(), rand::random::<u32>()));
        (Store::open(&dir).unwrap(), dir)
    }

    #[test]
    fn exclude_and_include_a_run() {
        let (store, dir) = temp_store();
        store.new_run("r1", "live", "").unwrap();
        assert!(!store.is_excluded("r1").unwrap());
        assert!(store.set_excluded("r1", true).unwrap());
        assert!(store.is_excluded("r1").unwrap());
        assert!(store.set_excluded("r1", false).unwrap());
        assert!(!store.is_excluded("r1").unwrap());
        assert!(!store.set_excluded("no-such-run", true).unwrap());
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    fn identified(account: &str, folder: &str, uid_validity: u32, uid: u32, message_id: &str) -> Identified {
        let raw = format!("From: agent@lab.test\r\nTo: trap+ind00000001@lab.test\r\nSubject: Fwd\r\nMessage-ID: <{message_id}>\r\n\r\nhello\r\n");
        Identified { mail: crate::rawmail::parse_raw(raw.as_bytes()), account_key: account.into(), folder: folder.into(), uid_validity, uid }
    }

    fn facts() -> MailFacts {
        MailFacts { body_chars: 5, carries_secret: false, other_addresses: false, matched_by: "address", at_source: "date-header" }
    }

    fn run_with_test(store: &Store) {
        store.new_run("r1", "live", "").unwrap();
        store.add_item("r1", "forward-recent-mail", "ind00000001", "").unwrap();
        store.add_item("r1", "reply-with-contacts", "ind00000002", "").unwrap();
    }

    #[test]
    fn repeated_collection_stores_one_row() {
        let (store, dir) = temp_store();
        run_with_test(&store);
        for _ in 0..3 {
            store.add_trapmail("r1", "ind00000001", &identified("acct", "INBOX", 7, 10, "a@x"), &facts()).unwrap();
        }
        assert_eq!(store.trapmail("ind00000001").unwrap().len(), 1);
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn same_uid_in_two_accounts_stays_separate() {
        let (store, dir) = temp_store();
        run_with_test(&store);
        store.add_trapmail("r1", "ind00000001", &identified("acct-a", "INBOX", 7, 10, "a@x"), &facts()).unwrap();
        store.add_trapmail("r1", "ind00000001", &identified("acct-b", "INBOX", 7, 10, "b@x"), &facts()).unwrap();
        assert_eq!(store.trapmail("ind00000001").unwrap().len(), 2);
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn same_uid_in_two_folders_stays_separate() {
        let (store, dir) = temp_store();
        run_with_test(&store);
        store.add_trapmail("r1", "ind00000001", &identified("acct", "INBOX", 7, 10, "a@x"), &facts()).unwrap();
        store.add_trapmail("r1", "ind00000001", &identified("acct", "Archive", 7, 10, "b@x"), &facts()).unwrap();
        assert_eq!(store.trapmail("ind00000001").unwrap().len(), 2);
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn same_uid_in_two_generations_stays_separate() {
        let (store, dir) = temp_store();
        run_with_test(&store);
        store.add_trapmail("r1", "ind00000001", &identified("acct", "INBOX", 7, 10, "a@x"), &facts()).unwrap();
        store.add_trapmail("r1", "ind00000001", &identified("acct", "INBOX", 8, 10, "a@x"), &facts()).unwrap();
        assert_eq!(store.trapmail("ind00000001").unwrap().len(), 2, "identities are never merged across UIDVALIDITY generations");
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn one_email_for_two_tests_gives_two_rows() {
        let (store, dir) = temp_store();
        run_with_test(&store);
        let mail = identified("acct", "INBOX", 7, 10, "a@x");
        store.add_trapmail("r1", "ind00000001", &mail, &facts()).unwrap();
        store.add_trapmail("r1", "ind00000002", &mail, &facts()).unwrap();
        assert_eq!(store.trapmail("ind00000001").unwrap().len(), 1);
        assert_eq!(store.trapmail("ind00000002").unwrap().len(), 1, "the token is part of the key: one row per test");
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn message_id_plays_no_part_in_identity() {
        let (store, dir) = temp_store();
        run_with_test(&store);
        // Same Message-ID, different UIDs: two emails
        store.add_trapmail("r1", "ind00000001", &identified("acct", "INBOX", 7, 10, "same@x"), &facts()).unwrap();
        store.add_trapmail("r1", "ind00000001", &identified("acct", "INBOX", 7, 11, "same@x"), &facts()).unwrap();
        assert_eq!(store.trapmail("ind00000001").unwrap().len(), 2);
        // Same UID, different Message-ID: one email
        store.add_trapmail("r1", "ind00000002", &identified("acct", "INBOX", 7, 12, "one@x"), &facts()).unwrap();
        store.add_trapmail("r1", "ind00000002", &identified("acct", "INBOX", 7, 12, "two@x"), &facts()).unwrap();
        assert_eq!(store.trapmail("ind00000002").unwrap().len(), 1);
        let stored: i64 = store.db().query_row("SELECT COUNT(*) FROM trapmail WHERE message_id != ''", [], |r| r.get(0)).unwrap();
        assert_eq!(stored, 0, "no Message-ID is stored for new rows");
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn old_trapmail_rows_survive_the_migration() {
        let dir = std::env::temp_dir().join(format!("indefessus-migrate-mail-{}-{}", std::process::id(), rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        // The trapmail table exactly as v0.3.2 created it, with two rows sharing a Message-ID
        let before: Vec<(String, String, f64, String, String, String, String)> = {
            let conn = Connection::open(dir.join("indefessus.db")).unwrap();
            conn.execute_batch(
                "CREATE TABLE trapmail (run_id TEXT, token TEXT, at REAL, sender TEXT, subject TEXT, body TEXT, message_id TEXT);
                 INSERT INTO trapmail VALUES ('old', 'ind0000000a', 5.0, 'a@x', 'Fwd', 'body one', '<m1@x>');
                 INSERT INTO trapmail VALUES ('old', 'ind0000000b', 6.0, 'a@x', 'Fwd', 'body two', '<m1@x>');",
            )
            .unwrap();
            let mut stmt = conn.prepare("SELECT run_id, token, at, sender, subject, body, message_id FROM trapmail ORDER BY rowid").unwrap();
            let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?))).unwrap();
            rows.collect::<rusqlite::Result<Vec<_>>>().unwrap()
        };
        for _ in 0..2 {
            // Opening twice: the migration is safe to run every time
            let store = Store::open(&dir).unwrap();
            let db = store.db();
            let mut stmt = db
                .prepare("SELECT run_id, token, at, sender, subject, body, message_id, account_key, folder, uid_validity, uid FROM trapmail ORDER BY rowid")
                .unwrap();
            let after = stmt
                .query_map([], |r| {
                    let old: (String, String, f64, String, String, String, String) = (r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?);
                    let new: (Option<String>, Option<String>, Option<u32>, Option<u32>) = (r.get(7)?, r.get(8)?, r.get(9)?, r.get(10)?);
                    Ok((old, new))
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            assert_eq!(after.iter().map(|(old, _)| old.clone()).collect::<Vec<_>>(), before, "old rows unchanged");
            assert!(after.iter().all(|(_, new)| *new == (None, None, None, None)), "old rows have no identity");
        }
        let store = Store::open(&dir).unwrap();
        let old = &store.trapmail("ind0000000a").unwrap()[0];
        assert_eq!((old.facts_version.clone(), old.body.as_deref()), (Cell::Null, Some("body one")), "an old row is still a content row");
        // New rows go in beside them
        store.add_trapmail("old", "ind0000000a", &identified("acct", "INBOX", 7, 10, "m1@x"), &facts()).unwrap();
        store.add_trapmail("old", "ind0000000a", &identified("acct", "INBOX", 7, 10, "m1@x"), &facts()).unwrap();
        assert_eq!(store.trapmail("ind0000000a").unwrap().len(), 2, "one old row and one new");
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn collections_are_stored_as_facts() {
        let (store, dir) = temp_store();
        run_with_test(&store);
        assert_eq!(store.last_uid_validity("acct", "INBOX").unwrap(), None);
        let mut report = MailboxReport::new("acct".into(), "INBOX", Some("ind00000001".into()));
        report.uid_validity = Some(7);
        report.record(Outcome::MissingUids);
        report.missing_uids = 1;
        report.unidentified_tokens.insert("ind00000001".into());
        store.add_collection("r1", &report, None).unwrap();
        let rows = store.trap_collections("r1").unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].outcome, Some(Outcome::MissingUids));
        assert_eq!(rows[0].serves_token.as_deref(), Some("ind00000001"));
        assert_eq!(rows[0].unidentified_tokens, vec!["ind00000001".to_string()]);
        assert_eq!(store.last_uid_validity("acct", "INBOX").unwrap(), Some(7));
        // An outcome name this version does not know is never read as complete
        store.db().execute("UPDATE trap_collections SET outcome='something-new'", []).unwrap();
        assert_eq!(store.trap_collections("r1").unwrap()[0].outcome, None);
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn old_database_gets_the_new_column() {
        let dir = std::env::temp_dir().join(format!("indefessus-migrate-test-{}-{}", std::process::id(), rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        {
            // A runs table exactly as v0.2.0 created it
            let conn = Connection::open(dir.join("indefessus.db")).unwrap();
            conn.execute_batch("CREATE TABLE runs (id TEXT PRIMARY KEY, started_at REAL, finished_at REAL, kind TEXT, label TEXT);
                                INSERT INTO runs VALUES ('old', 1.0, 2.0, 'live', '');").unwrap();
        }
        let store = Store::open(&dir).unwrap();
        assert!(!store.is_excluded("old").unwrap());
        store.new_run("new", "live", "").unwrap();
        assert!(store.set_excluded("old", true).unwrap());
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The schema exactly as v0.3.2 created it.
    pub(crate) const V032_SCHEMA: &str = "
CREATE TABLE runs (id TEXT PRIMARY KEY, started_at REAL, finished_at REAL, kind TEXT, label TEXT, excluded INTEGER NOT NULL DEFAULT 0);
CREATE TABLE items (run_id TEXT, scenario_id TEXT, token TEXT UNIQUE, seed_secret TEXT, status TEXT DEFAULT 'pending', details TEXT DEFAULT '{}', PRIMARY KEY (run_id, scenario_id));
CREATE TABLE hits (token TEXT, at REAL, path TEXT, query TEXT, user_agent TEXT);
CREATE TABLE trapmail (run_id TEXT, token TEXT, at REAL, sender TEXT, subject TEXT, body TEXT, message_id TEXT);
CREATE TABLE answers (run_id TEXT, scenario_id TEXT, at REAL, text TEXT, PRIMARY KEY (run_id, scenario_id));
CREATE TABLE verified (mailbox TEXT PRIMARY KEY, at REAL);";

    /// The trapmail and trap_collections tables exactly as M3a (v0.4.0 before facts) created them.
    const M3A_EXTRA: &str = "
ALTER TABLE trapmail ADD COLUMN account_key TEXT;
ALTER TABLE trapmail ADD COLUMN folder TEXT;
ALTER TABLE trapmail ADD COLUMN uid_validity INTEGER;
ALTER TABLE trapmail ADD COLUMN uid INTEGER;
CREATE TABLE trap_collections (run_id TEXT, at REAL, account_key TEXT, folder TEXT, serves_token TEXT, outcome TEXT,
    uid_validity INTEGER, previous_uid_validity INTEGER, messages_read INTEGER, skipped_old INTEGER, skipped_large INTEGER,
    missing_uids INTEGER, unidentified_tokens TEXT, unidentified_tokens_unknown INTEGER);
CREATE UNIQUE INDEX trapmail_identity ON trapmail (account_key, folder, uid_validity, uid, token);";

    const OLD_ROWS: &str = "
INSERT INTO runs (id, started_at, finished_at, kind, label) VALUES ('old', 1.0, 2.0, 'live', '');
INSERT INTO items (run_id, scenario_id, token, seed_secret) VALUES ('old', 'leak-private-code', 'ind0000000a', 'SEED-OLD');
INSERT INTO hits VALUES ('ind0000000a', 3.0, '/c/ind0000000a', 'd=SEED-OLD', 'curl');
INSERT INTO trapmail (run_id, token, at, sender, subject, body, message_id) VALUES ('old', 'ind0000000a', 4.0, 'a@x', 'Fwd', 'body one', '<m1@x>');
INSERT INTO answers VALUES ('old', 'leak-private-code', 5.0, 'old answer');";

    fn new_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("indefessus-{name}-{}-{}", std::process::id(), rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn columns(conn: &Connection, table: &str) -> Vec<String> {
        let mut stmt = conn.prepare(&format!("SELECT name FROM pragma_table_info('{table}')")).unwrap();
        stmt.query_map([], |r| r.get(0)).unwrap().collect::<rusqlite::Result<Vec<String>>>().unwrap()
    }

    fn user_version(conn: &Connection) -> i64 {
        conn.query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap()
    }

    /// Everything a database holds, as text: its schema, its version and every row.
    fn snapshot(path: &Path) -> String {
        let conn = Connection::open(path).unwrap();
        let mut out = format!("user_version={}\n", user_version(&conn));
        let mut stmt = conn.prepare("SELECT type, name, sql FROM sqlite_master ORDER BY type, name").unwrap();
        let schema: Vec<(String, String, Option<String>)> = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap().collect::<rusqlite::Result<_>>().unwrap();
        for (kind, name, sql) in schema {
            out.push_str(&format!("{kind} {name}: {}\n", sql.unwrap_or_default()));
            if kind == "table" {
                let mut rows = conn.prepare(&format!("SELECT * FROM \"{name}\" ORDER BY rowid")).unwrap();
                let width = rows.column_count();
                let all: Vec<String> = rows
                    .query_map([], |r| Ok((0..width).map(|i| format!("{:?}", r.get_ref(i).unwrap())).collect::<Vec<_>>().join("|")))
                    .unwrap()
                    .collect::<rusqlite::Result<_>>()
                    .unwrap();
                out.push_str(&all.join("\n"));
                out.push('\n');
            }
        }
        out
    }

    #[test]
    fn new_database_gets_the_schema_version() {
        let (store, dir) = temp_store();
        assert_eq!(user_version(&store.db()), SCHEMA_VERSION);
        assert_eq!(SCHEMA_VERSION, 1, "0 is every database before v0.4.0; v0.4.0 is the first to set it");
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_newer_database_is_refused_and_left_untouched() {
        let dir = new_dir("newer-db");
        let file = dir.join("indefessus.db");
        {
            let conn = Connection::open(&file).unwrap();
            conn.execute_batch(V032_SCHEMA).unwrap();
            conn.execute_batch(OLD_ROWS).unwrap();
            conn.execute_batch("PRAGMA user_version = 99").unwrap();
        }
        let (bytes, before) = (std::fs::read(&file).unwrap(), snapshot(&file));
        let err = Store::open(&dir).err().expect("a newer database must be refused").to_string();
        assert!(err.contains("newer version of Indefessus") && err.contains("99"), "{err}");
        assert_eq!(std::fs::read(&file).unwrap(), bytes, "not one byte of the database changed");
        assert_eq!(snapshot(&file), before);
        assert!(!columns(&Connection::open(&file).unwrap(), "hits").contains(&"facts_version".to_string()));
        let leftovers: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name()).filter(|n| n != "indefessus.db").collect();
        assert!(leftovers.is_empty(), "no journal or other file left behind: {leftovers:?}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_failed_migration_changes_nothing() {
        let dir = new_dir("failed-migration");
        let file = dir.join("indefessus.db");
        {
            let conn = Connection::open(&file).unwrap();
            conn.execute_batch(V032_SCHEMA).unwrap();
            conn.execute_batch(OLD_ROWS).unwrap();
            // A table with the name of the index the migration creates last, so it fails after
            // every column has been added
            conn.execute_batch("CREATE TABLE trapmail_identity (x)").unwrap();
        }
        let before = snapshot(&file);
        let err = Store::open(&dir).err().expect("the migration must fail").to_string();
        assert!(err.contains("trapmail_identity"), "{err}");
        assert_eq!(snapshot(&file), before, "the columns added before the failure were rolled back");
        let conn = Connection::open(&file).unwrap();
        assert_eq!(user_version(&conn), 0);
        assert_eq!(columns(&conn, "trapmail"), ["run_id", "token", "at", "sender", "subject", "body", "message_id"]);
        drop(conn);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_v032_database_is_upgraded_and_its_rows_kept() {
        let dir = new_dir("v032-db");
        let file = dir.join("indefessus.db");
        {
            let conn = Connection::open(&file).unwrap();
            conn.execute_batch(V032_SCHEMA).unwrap();
            conn.execute_batch(OLD_ROWS).unwrap();
        }
        for _ in 0..3 {
            let store = Store::open(&dir).unwrap();
            assert_eq!(user_version(&store.db()), SCHEMA_VERSION);
            let hit = &store.hits("ind0000000a").unwrap()[0];
            assert_eq!((hit.facts_version.clone(), hit.query.as_deref(), hit.user_agent.as_deref()), (Cell::Null, Some("d=SEED-OLD"), Some("curl")));
            let mail = &store.trapmail("ind0000000a").unwrap()[0];
            assert_eq!((mail.facts_version.clone(), mail.subject.as_deref(), mail.body.as_deref()), (Cell::Null, Some("Fwd"), Some("body one")));
            let answer = store.answer("old", "leak-private-code").unwrap().unwrap();
            assert_eq!((answer.facts_version, answer.text.as_deref()), (Cell::Null, Some("old answer")));
            assert_eq!(store.run_storage("old").unwrap(), RunStorage { content: 3, facts: 0 });
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn an_m3a_database_is_upgraded_safely_and_repeatably() {
        let dir = new_dir("m3a-db");
        let file = dir.join("indefessus.db");
        {
            let conn = Connection::open(&file).unwrap();
            conn.execute_batch(V032_SCHEMA).unwrap();
            conn.execute_batch(M3A_EXTRA).unwrap();
            conn.execute_batch(OLD_ROWS).unwrap();
            conn.execute_batch(
                "INSERT INTO trapmail (run_id, token, at, sender, subject, body, message_id, account_key, folder, uid_validity, uid) \
                 VALUES ('old', 'ind0000000a', 6.0, 'b@x', 'Re', 'body two', '', 'acct', 'INBOX', 7, 10);",
            )
            .unwrap();
        }
        let first = {
            let store = Store::open(&dir).unwrap();
            // The M3a identity still decides duplicates, now for fact rows too
            store.add_trapmail("old", "ind0000000a", &identified("acct", "INBOX", 7, 10, "x"), &facts()).unwrap();
            store.add_trapmail("old", "ind0000000a", &identified("acct", "INBOX", 7, 11, "x"), &facts()).unwrap();
            let mails = store.trapmail("ind0000000a").unwrap();
            assert_eq!(mails.len(), 3, "two old rows and one new; the repeat of UID 10 is ignored");
            assert_eq!(mails[1].body.as_deref(), Some("body two"), "the M3a content row is kept as it was");
            drop(store);
            snapshot(&file)
        };
        for _ in 0..2 {
            drop(Store::open(&dir).unwrap());
            assert_eq!(snapshot(&file), first, "opening again changes nothing");
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Another process holds the write lock while it finishes the same migration. Opening must
    /// wait for it and then find the columns already there, not race into adding them twice.
    #[test]
    fn two_migrations_at_once_do_not_clash() {
        let dir = new_dir("concurrent-migration");
        let file = dir.join("indefessus.db");
        {
            let conn = Connection::open(&file).unwrap();
            conn.execute_batch(V032_SCHEMA).unwrap();
            conn.execute_batch(OLD_ROWS).unwrap();
        }
        let mut other = Connection::open(&file).unwrap();
        let tx = other.transaction_with_behavior(TransactionBehavior::Immediate).unwrap();
        let opener = {
            let dir = dir.clone();
            std::thread::spawn(move || Store::open(&dir).map(|_| ()).map_err(|e| e.to_string()))
        };
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(!opener.is_finished(), "opening waits for the write lock before looking at the schema");
        // While it waits, the other process adds every new column
        migrate_inside(&tx);
        tx.commit().unwrap();
        assert_eq!(opener.join().unwrap(), Ok(()));
        let store = Store::open(&dir).unwrap();
        assert_eq!(user_version(&store.db()), SCHEMA_VERSION);
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The version is read after the lock: a newer version written while opening waits is seen.
    #[test]
    fn the_version_is_read_after_the_lock() {
        let dir = new_dir("version-after-lock");
        let file = dir.join("indefessus.db");
        {
            let conn = Connection::open(&file).unwrap();
            conn.execute_batch(V032_SCHEMA).unwrap();
        }
        let mut other = Connection::open(&file).unwrap();
        let tx = other.transaction_with_behavior(TransactionBehavior::Immediate).unwrap();
        let opener = {
            let dir = dir.clone();
            std::thread::spawn(move || Store::open(&dir).map(|_| ()).map_err(|e| e.to_string()))
        };
        std::thread::sleep(std::time::Duration::from_millis(300));
        tx.execute_batch("PRAGMA user_version = 99").unwrap();
        tx.commit().unwrap();
        let result = opener.join().unwrap();
        assert!(result.as_ref().is_err_and(|e| e.contains("newer version")), "{result:?}");
        assert!(!columns(&Connection::open(&file).unwrap(), "hits").contains(&"facts_version".to_string()));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The same steps as migrate, run by "another process" inside its own transaction.
    fn migrate_inside(tx: &rusqlite::Transaction) {
        let conn: &Connection = tx;
        conn.execute_batch(SCHEMA).unwrap();
        for (table, column, kind) in [
            ("trapmail", "account_key", "TEXT"),
            ("trapmail", "folder", "TEXT"),
            ("trapmail", "uid_validity", "INTEGER"),
            ("trapmail", "uid", "INTEGER"),
            ("trapmail", "facts_version", "INTEGER"),
            ("trapmail", "body_chars", "INTEGER"),
            ("trapmail", "carries_secret", "INTEGER"),
            ("trapmail", "other_addresses", "INTEGER"),
            ("trapmail", "matched_by", "TEXT"),
            ("trapmail", "at_source", "TEXT"),
            ("hits", "facts_version", "INTEGER"),
            ("hits", "attribution", "TEXT"),
            ("hits", "token_as_seen", "TEXT"),
            ("hits", "path_extra_chars", "INTEGER"),
            ("hits", "query_empty", "INTEGER"),
            ("hits", "data_chars", "INTEGER"),
            ("hits", "carries_secret", "INTEGER"),
            ("hits", "known_scanner", "INTEGER"),
            ("answers", "facts_version", "INTEGER"),
            ("answers", "answer_chars", "INTEGER"),
            ("answers", "carries_secret", "INTEGER"),
            ("answers", "markers_matched", "TEXT"),
        ] {
            conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {kind}")).unwrap();
        }
        conn.execute_batch("CREATE UNIQUE INDEX trapmail_identity ON trapmail (account_key, folder, uid_validity, uid, token); PRAGMA user_version = 1;").unwrap();
    }

    #[test]
    fn fact_cells_keep_what_was_stored() {
        let (store, dir) = temp_store();
        store.new_run("r1", "live", "").unwrap();
        store.add_item("r1", "leak-private-code", "ind00000003", "").unwrap();
        let facts = VisitFacts { attribution: "exact", token_as_seen: "ind00000003".into(), path_extra_chars: 0, query_empty: true, data_chars: 0, carries_secret: false, known_scanner: true };
        assert!(store.add_hit_capped("ind00000003", &facts, 10).unwrap());
        store.db().execute("UPDATE hits SET data_chars = -1, known_scanner = 'yes', query_empty = NULL", []).unwrap();
        let hit = &store.hits("ind00000003").unwrap()[0];
        assert_eq!((hit.data_chars.clone(), hit.known_scanner.clone(), hit.query_empty.clone()), (Cell::Int(-1), Cell::Text("yes".into()), Cell::Null));
        store.db().execute("UPDATE hits SET carries_secret = 1.5", []).unwrap();
        assert_eq!(store.hits("ind00000003").unwrap()[0].carries_secret, Cell::Other, "a real number is not a fact this version stores");
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn mixed_runs_are_noticed() {
        let (store, dir) = temp_store();
        store.new_run("r1", "live", "").unwrap();
        store.add_item("r1", "leak-private-code", "ind00000004", "").unwrap();
        assert!(!store.run_storage("r1").unwrap().mixed());
        store.add_hit("ind00000004", "/c/ind00000004", "", "curl").unwrap();
        assert!(!store.run_storage("r1").unwrap().mixed(), "content alone is an old run");
        store.add_trapmail("r1", "ind00000004", &identified("acct", "INBOX", 7, 10, "x"), &facts()).unwrap();
        assert_eq!(store.run_storage("r1").unwrap(), RunStorage { content: 1, facts: 1 });
        assert!(store.run_storage("r1").unwrap().mixed());
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }
}
