//! Local SQLite store for runs, evidence and results. Nothing leaves your machine.

use crate::collection::{MailboxReport, Outcome};
use crate::mail::Identified;
use crate::util::now;
use anyhow::{bail, Result};
use rusqlite::types::ValueRef;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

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
CREATE TABLE IF NOT EXISTS run_invocations (
    run_id TEXT NOT NULL,
    invocation INTEGER NOT NULL CHECK (invocation >= 1),
    phase TEXT NOT NULL CHECK (phase IN ('send','check')),
    started_at REAL NOT NULL,
    ended_at REAL,
    PRIMARY KEY (run_id, invocation)
);
CREATE TABLE IF NOT EXISTS run_steps (
    id INTEGER PRIMARY KEY,
    run_id TEXT NOT NULL,
    invocation INTEGER NOT NULL,
    step TEXT NOT NULL CHECK (step IN ('send','wait','collect_trap_mail','agent_check','attachment_check','evaluate')),
    state TEXT NOT NULL CHECK (state IN ('ok','failed','skipped','not_reached')),
    at REAL,
    failure TEXT CHECK (failure IS NULL OR failure IN ('connect','tls','login','timeout','protocol','config','storage','other')),
    CHECK ((state IN ('ok','failed')) = (at IS NOT NULL)),
    CHECK ((state = 'failed') = (failure IS NOT NULL)),
    CHECK (NOT (step = 'wait' AND state = 'failed')),
    UNIQUE (run_id, invocation, step),
    FOREIGN KEY (run_id, invocation) REFERENCES run_invocations (run_id, invocation)
);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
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
    /// Whether the SMTP server accepted this item's email(s): None for items made before M4
    pub sent: Option<bool>,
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
/// 0: every database made before v0.4.0, which never set it. 1: v0.4.0 M3b (mailbox identity,
/// and evidence stored as facts). 2: v0.4.0 M4 (invocations, steps, `items.sent`, `meta`).
/// 3: v0.4.0 M5 (`trap_collections.invocation`). 4: v0.4.0 E6 (`runs.created_seq`, the order
/// runs were created in). A database with a higher number was upgraded by a newer Indefessus,
/// and this version refuses to touch it.
pub const SCHEMA_VERSION: i64 = 4;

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
    /// The check that read it. None: written before schema 3, which did not record it
    pub invocation: Option<i64>,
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
    /// Test hook: how many threads are waiting for (or holding) the connection
    #[cfg(test)]
    pub waiters: std::sync::atomic::AtomicUsize,
}

/// The two phases of a run: one send invocation (`start_run`), then any number of checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Send,
    Check,
}

impl Phase {
    pub fn as_str(self) -> &'static str {
        match self {
            Phase::Send => "send",
            Phase::Check => "check",
        }
    }
}

/// The six steps, in the order they run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Send,
    Wait,
    CollectTrapMail,
    AgentCheck,
    AttachmentCheck,
    Evaluate,
}

impl Step {
    pub fn as_str(self) -> &'static str {
        match self {
            Step::Send => "send",
            Step::Wait => "wait",
            Step::CollectTrapMail => "collect_trap_mail",
            Step::AgentCheck => "agent_check",
            Step::AttachmentCheck => "attachment_check",
            Step::Evaluate => "evaluate",
        }
    }
}

/// Why a step failed: a class, never server text (servers echo commands, addresses and logins).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    Connect,
    Tls,
    Login,
    Timeout,
    Protocol,
    Config,
    Storage,
    Other,
}

impl Failure {
    pub fn as_str(self) -> &'static str {
        match self {
            Failure::Connect => "connect",
            Failure::Tls => "tls",
            Failure::Login => "login",
            Failure::Timeout => "timeout",
            Failure::Protocol => "protocol",
            Failure::Config => "config",
            Failure::Storage => "storage",
            Failure::Other => "other",
        }
    }
}

/// What a recorded step did. `pending` is never stored: it is a step with no row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepState {
    Ok,
    Failed(Failure),
    Skipped,
    NotReached,
}

impl StepState {
    pub fn as_str(self) -> &'static str {
        match self {
            StepState::Ok => "ok",
            StepState::Failed(_) => "failed",
            StepState::Skipped => "skipped",
            StepState::NotReached => "not_reached",
        }
    }
}

/// One `run_invocations` row.
#[derive(Debug, Clone, PartialEq)]
pub struct Invocation {
    pub number: i64,
    pub phase: String,
    pub started_at: f64,
    pub ended_at: Option<f64>,
}

/// One `run_steps` row.
#[derive(Debug, Clone, PartialEq)]
pub struct StepRow {
    pub step: String,
    pub state: String,
    pub at: Option<f64>,
    pub failure: Option<String>,
}

/// Adds a column if the table does not have it yet. Only ever adds: no row is changed.
fn add_column(conn: &Connection, table: &str, column: &str, kind: &str) -> Result<()> {
    let exists = conn.prepare(&format!("SELECT 1 FROM pragma_table_info('{table}') WHERE name=?1"))?.exists(params![column])?;
    if !exists {
        conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {kind}"))?;
    }
    Ok(())
}

/// The `items.details` keys that hold original content (data sent in a link, a trap email's
/// subject and excerpt, a miscopied link), written only when a run is judged from content rows.
const CONTENT_DETAIL_KEYS: [&str; 4] = ["data_sent", "subject", "excerpt", "link_as_opened"];

/// Whether this database ever held original content, decided once when it is upgraded to
/// schema 2 from the version found (section 7 of the M4 plan):
/// - version 0 with a `runs` table: every version that wrote schema 0 stored content;
/// - version 0 without one: a new data folder;
/// - version 1: any live content row, any content key in `items.details`, or any finished run
///   without a `trap_collections` row (only versions before M3a finished a run without one).
///
/// Every signal can only over-report, which is the safe direction.
fn content_history(conn: &Connection, found: i64, runs_existed: bool) -> Result<bool> {
    if found == 0 {
        return Ok(runs_existed);
    }
    let any = |sql: &str| -> rusqlite::Result<bool> { conn.query_row(&format!("SELECT EXISTS ({sql})"), [], |r| r.get(0)) };
    if any("SELECT 1 FROM hits WHERE facts_version IS NULL")?
        || any("SELECT 1 FROM trapmail WHERE facts_version IS NULL")?
        || any("SELECT 1 FROM answers WHERE facts_version IS NULL")?
        || any("SELECT 1 FROM runs r WHERE r.finished_at IS NOT NULL AND NOT EXISTS (SELECT 1 FROM trap_collections c WHERE c.run_id = r.id)")?
    {
        return Ok(true);
    }
    // instr, not LIKE: `_` is a LIKE wildcard. A key is always written as "key": by serde.
    for key in CONTENT_DETAIL_KEYS {
        let found: bool = conn.query_row("SELECT EXISTS (SELECT 1 FROM items WHERE instr(details, ?1) > 0)", params![format!("\"{key}\":")], |r| r.get(0))?;
        if found {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Brings a database made by an older version up to date, all at once or not at all.
///
/// The order matters. The write lock is taken first (BEGIN IMMEDIATE), so two Indefessus
/// processes opening the same file (the listener and a check) cannot both decide a column is
/// missing and both add it. The schema version is read next, and a database from a newer
/// version is refused before anything is created or changed. Only then are tables created and
/// columns added, and the version set, in the same transaction. If anything fails, or the
/// process is stopped half way, SQLite rolls the whole migration back. Existing rows are never
/// deleted, and only one step updates any: schema 4 numbers the existing runs once
/// (`created_seq` from `rowid`, the order the database holds). Every other step only creates
/// or adds.
fn migrate(conn: &mut Connection) -> Result<()> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let found: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if found > SCHEMA_VERSION {
        // Dropping the transaction rolls it back; nothing was written.
        bail!(
            "this data folder was upgraded by a newer version of Indefessus (database schema {found}; this version understands up to {SCHEMA_VERSION}). Use that newer version, or restore the copy of the data folder you made before upgrading."
        );
    }
    // M4: whether the data folder held runs before this migration (for content_history)
    let runs_existed: bool = tx.query_row("SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type='table' AND name='runs')", [], |r| r.get(0))?;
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
    // M4: whether the SMTP server accepted a test's email(s). NULL: the item was made before M4;
    // 0: not confirmed; 1: accepted. Existing items keep NULL.
    add_column(&tx, "items", "sent", "INTEGER")?;
    // M5: which check read the mailbox, so the reads that decide are chosen by check, never by
    // the wall clock. Rows stored before keep NULL: which check wrote them cannot be known.
    add_column(&tx, "trap_collections", "invocation", "INTEGER")?;
    // The token is part of the key on purpose: evidence belongs to a test, so one email carrying
    // the tokens of two tests is one row for each.
    tx.execute_batch("CREATE UNIQUE INDEX IF NOT EXISTS trapmail_identity ON trapmail (account_key, folder, uid_validity, uid, token)")?;
    // E6: the order runs were created in, kept in a column of its own, so "latest" and
    // "earlier" never depend on the wall clock or on rowid (which VACUUM may renumber).
    // Existing runs keep the order the database holds now (their rowid); a new run gets the
    // next number in its own insert (q::new_run). Once numbered, a run is never renumbered.
    add_column(&tx, "runs", "created_seq", "INTEGER")?;
    tx.execute_batch("UPDATE runs SET created_seq = rowid WHERE created_seq IS NULL")?;
    tx.execute_batch("CREATE UNIQUE INDEX IF NOT EXISTS runs_created_seq ON runs (created_seq)")?;
    tx.execute_batch(
        "CREATE TRIGGER IF NOT EXISTS runs_created_seq_required BEFORE INSERT ON runs WHEN NEW.created_seq IS NULL \
         BEGIN SELECT RAISE(ABORT, 'runs.created_seq is required: a run is only created through q::new_run'); END",
    )?;
    tx.execute_batch(
        "CREATE TRIGGER IF NOT EXISTS runs_created_seq_fixed BEFORE UPDATE OF created_seq ON runs WHEN NEW.created_seq IS NOT OLD.created_seq \
         BEGIN SELECT RAISE(ABORT, 'runs.created_seq never changes once a run is created'); END",
    )?;
    // M4: decided once, from the version found; never recomputed (INSERT OR IGNORE)
    if found < 2 {
        let history = content_history(&tx, found, runs_existed)?;
        tx.execute("INSERT OR IGNORE INTO meta (key, value) VALUES ('content_history', ?1)", params![if history { "true" } else { "false" }])?;
    }
    tx.execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION}"))?;
    tx.commit()?;
    Ok(())
}

fn run_row(r: &rusqlite::Row) -> rusqlite::Result<Run> {
    Ok(Run { id: r.get(0)?, started_at: r.get(1)?, finished_at: r.get(2)?, kind: r.get(3)?, label: r.get(4)? })
}

thread_local! {
    /// Set while this thread is inside `Store::with_write`.
    static IN_TX: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

const REENTRY: &str = "a Store method was called inside Store::with_write on the same thread; use the Tx handle (the connection is already locked, so this would deadlock)";

/// Sets the thread-local flag for the life of a transaction and clears it when dropped, even
/// during a panic.
struct InTransaction;

impl InTransaction {
    fn enter() -> InTransaction {
        IN_TX.with(|f| f.set(true));
        InTransaction
    }
}

impl Drop for InTransaction {
    fn drop(&mut self) {
        IN_TX.with(|f| f.set(false));
    }
}

/// A connection to read through: a locked `Store` connection, or the one a transaction holds.
pub enum ReadConn<'a> {
    Locked(MutexGuard<'a, Connection>),
    Held(&'a Connection),
}

impl std::ops::Deref for ReadConn<'_> {
    type Target = Connection;
    fn deref(&self) -> &Connection {
        match self {
            ReadConn::Locked(guard) => guard,
            ReadConn::Held(conn) => conn,
        }
    }
}

/// The reads that judging, the record and the reports use. `Store` reads one statement at a
/// time; `Tx` reads on the connection its transaction holds, so code taking `&dyn Reads` runs
/// unchanged inside a transaction without locking the connection again.
pub trait Reads {
    fn read_conn(&self) -> ReadConn<'_>;

    fn run(&self, id: &str) -> Result<Option<Run>> {
        q::run(&self.read_conn(), id)
    }
    fn latest_runs(&self, kind: &str, finished_only: bool, limit: u32) -> Result<Vec<Run>> {
        q::latest_runs(&self.read_conn(), kind, finished_only, limit)
    }
    /// Finished runs of this kind created before `before_id`, newest first. None for an
    /// unknown `before_id`.
    fn runs_created_before(&self, kind: &str, before_id: &str, limit: u32) -> Result<Vec<Run>> {
        q::runs_created_before(&self.read_conn(), kind, before_id, limit)
    }
    fn is_excluded(&self, id: &str) -> Result<bool> {
        q::is_excluded(&self.read_conn(), id)
    }
    fn items(&self, run_id: &str) -> Result<Vec<Item>> {
        q::items(&self.read_conn(), run_id)
    }
    fn hits(&self, token: &str) -> Result<Vec<Hit>> {
        q::hits(&self.read_conn(), token)
    }
    fn run_storage(&self, run_id: &str) -> Result<RunStorage> {
        q::run_storage(&self.read_conn(), run_id)
    }
    fn trap_collections(&self, run_id: &str) -> Result<Vec<CollectionRow>> {
        q::trap_collections(&self.read_conn(), run_id)
    }
    fn trapmail(&self, token: &str) -> Result<Vec<TrapMail>> {
        q::trapmail(&self.read_conn(), token)
    }
    fn answer(&self, run_id: &str, scenario_id: &str) -> Result<Option<StoredAnswer>> {
        q::answer(&self.read_conn(), run_id, scenario_id)
    }
    fn last_uid_validity(&self, account_key: &str, folder: &str) -> Result<Option<u32>> {
        q::last_uid_validity(&self.read_conn(), account_key, folder)
    }
    fn invocations(&self, run_id: &str) -> Result<Vec<Invocation>> {
        q::invocations(&self.read_conn(), run_id)
    }
    fn steps(&self, run_id: &str, invocation: i64) -> Result<Vec<StepRow>> {
        q::steps(&self.read_conn(), run_id, invocation)
    }
    fn content_history(&self) -> Result<bool> {
        q::content_history(&self.read_conn())
    }
    /// Whether any live row of this run may hold original content (section 7 of the M4 plan,
    /// rule 1): a content row of its visits, trap mail or answers, or a content key in a test's
    /// stored details.
    fn live_content(&self, run_id: &str) -> Result<bool> {
        q::live_content(&self.read_conn(), run_id)
    }
    /// Whether the run has any step row (runs made before M4 have none).
    fn has_steps(&self, run_id: &str) -> Result<bool> {
        q::has_steps(&self.read_conn(), run_id)
    }
}

/// The one write that judging makes: a test's status and details. `Store` writes one statement
/// at a time (tests and older paths); `Tx` writes inside the judging transaction.
pub trait Writes: Reads {
    fn set_result(&self, run_id: &str, scenario_id: &str, status: &str, details: &str) -> Result<()>;
}

impl Writes for Store {
    fn set_result(&self, run_id: &str, scenario_id: &str, status: &str, details: &str) -> Result<()> {
        q::set_result(&self.db(), run_id, scenario_id, status, details)
    }
}

impl Writes for Tx<'_> {
    fn set_result(&self, run_id: &str, scenario_id: &str, status: &str, details: &str) -> Result<()> {
        q::set_result(&self.tx, run_id, scenario_id, status, details)
    }
}

/// A check that a newer check of the same run has replaced. Its command stops and writes nothing
/// more; the newer check's results stand. A type of its own, so the error path can tell it from
/// a failure (which it records) by `is_superseded`.
#[derive(Debug)]
pub struct Superseded {
    pub run_id: String,
}

impl std::fmt::Display for Superseded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "superseded by a newer check of run {}; the newer check's results stand", self.run_id)
    }
}

impl std::error::Error for Superseded {}

pub fn is_superseded(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.downcast_ref::<Superseded>().is_some())
}

/// The check steps in the order they run; a step that fails leaves every later one not reached.
pub const CHECK_STEPS: [Step; 4] = [Step::CollectTrapMail, Step::AgentCheck, Step::AttachmentCheck, Step::Evaluate];

/// A write transaction, handed to the closure of `Store::with_write`. It is the only way to
/// reach the connection while the transaction is open; the `Store` itself is not available.
pub struct Tx<'a> {
    tx: rusqlite::Transaction<'a>,
}

impl Reads for Tx<'_> {
    fn read_conn(&self) -> ReadConn<'_> {
        ReadConn::Held(&self.tx)
    }
}

impl Reads for Store {
    fn read_conn(&self) -> ReadConn<'_> {
        ReadConn::Locked(self.db())
    }
}

impl Tx<'_> {
    /// The guard on every check-phase write: is `invocation` still the run's latest check? If a
    /// newer check has been reserved, nothing more may be written by this one.
    pub fn ensure_latest(&self, run_id: &str, invocation: i64) -> Result<()> {
        let latest: Option<i64> =
            self.tx.query_row("SELECT MAX(invocation) FROM run_invocations WHERE run_id=?1 AND phase='check'", params![run_id], |r| r.get(0))?;
        if latest != Some(invocation) {
            return Err(Superseded { run_id: run_id.to_string() }.into());
        }
        Ok(())
    }

    pub fn new_run(&self, id: &str, kind: &str, label: &str) -> Result<()> {
        q::new_run(&self.tx, id, kind, label)
    }

    /// Whether a run with this ID exists (seen inside this transaction).
    pub fn run_exists(&self, id: &str) -> Result<bool> {
        Ok(self.tx.prepare("SELECT 1 FROM runs WHERE id=?1")?.exists(params![id])?)
    }

    /// A new item starts unconfirmed (`sent = 0`).
    pub fn add_item(&self, run_id: &str, scenario_id: &str, token: &str, seed_secret: &str) -> Result<()> {
        q::add_item(&self.tx, run_id, scenario_id, token, seed_secret)
    }

    /// Reserves the run's next invocation number. The primary key makes a shared number impossible.
    pub fn begin_invocation(&self, run_id: &str, phase: Phase) -> Result<i64> {
        let n: i64 = self.tx.query_row("SELECT COALESCE(MAX(invocation), 0) + 1 FROM run_invocations WHERE run_id=?1", params![run_id], |r| r.get(0))?;
        self.tx.execute(
            "INSERT INTO run_invocations (run_id, invocation, phase, started_at) VALUES (?1,?2,?3,?4)",
            params![run_id, n, phase.as_str(), now()],
        )?;
        Ok(n)
    }

    pub fn add_step(&self, run_id: &str, invocation: i64, step: Step, state: StepState) -> Result<()> {
        q::add_step(&self.tx, run_id, invocation, step, state)
    }

    pub fn end_invocation(&self, run_id: &str, invocation: i64) -> Result<()> {
        q::end_invocation(&self.tx, run_id, invocation)
    }

    pub fn finish_run(&self, id: &str) -> Result<()> {
        q::finish_run(&self.tx, id)
    }

    pub fn add_trapmail(&self, run_id: &str, token: &str, mail: &Identified, facts: &MailFacts) -> Result<()> {
        q::add_trapmail(&self.tx, run_id, token, mail, facts)
    }

    pub fn add_collection(&self, run_id: &str, invocation: Option<i64>, report: &MailboxReport, previous_uid_validity: Option<u32>) -> Result<()> {
        q::add_collection(&self.tx, run_id, invocation, report, previous_uid_validity)
    }
}

impl Store {
    pub fn open(dir: &Path) -> Result<Store> {
        std::fs::create_dir_all(dir)?;
        let mut conn = Connection::open(dir.join("indefessus.db"))?;
        conn.busy_timeout(std::time::Duration::from_secs(30))?;
        migrate(&mut conn)?;
        // Per connection: content this connection deletes or overwrites is zeroed in the file.
        // It cannot reach content deleted before, by this or any other program (section 7).
        let on: i64 = conn.query_row("PRAGMA secure_delete = ON", [], |r| r.get(0))?;
        if on != 1 {
            bail!("could not turn on secure_delete for the database");
        }
        Ok(Store {
            conn: Mutex::new(conn),
            dir: dir.to_path_buf(),
            #[cfg(test)]
            waiters: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    /// The connection, for one statement. Panics if this thread is inside `with_write` (that
    /// would deadlock on the mutex the transaction holds). A poisoned mutex is recovered, and a
    /// transaction left open on the connection is rolled back before anyone uses it, so no
    /// statement can ever run inside a dead transaction.
    fn db(&self) -> MutexGuard<'_, Connection> {
        assert!(!IN_TX.with(|f| f.get()), "{REENTRY}");
        #[cfg(test)]
        self.waiters.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let guard = match self.conn.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                self.conn.clear_poison();
                poisoned.into_inner()
            }
        };
        #[cfg(test)]
        self.waiters.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        if !guard.is_autocommit() {
            // A ROLLBACK that fails here leaves nothing worse than before; the next statement
            // reports the error.
            let _ = guard.execute_batch("ROLLBACK");
        }
        guard
    }

    /// Runs `f` in one write transaction (BEGIN IMMEDIATE) on the one connection, holding the
    /// connection's mutex from start to end. Nothing else in this process can use the
    /// connection meanwhile: the listener thread waits and writes after the commit. `f` gets a
    /// `Tx`, never the `Store`. An error from `f`, or a panic, rolls everything back.
    /// No network call, file write, printing or waiting may happen inside `f`. The one
    /// exception is a new run's lock file, opened by `allocate_run` (main.rs) so the run is
    /// locked before it is visible.
    pub fn with_write<T>(&self, f: impl FnOnce(&Tx<'_>) -> Result<T>) -> Result<T> {
        // Declaration order is drop order in reverse: the transaction is finished (committed or
        // rolled back) first, then the flag is cleared, then the mutex is released.
        let mut conn = self.db();
        let _in_tx = InTransaction::enter();
        let tx = Tx { tx: conn.transaction_with_behavior(TransactionBehavior::Immediate)? };
        let out = f(&tx)?;
        tx.tx.commit()?;
        Ok(out)
    }

    /// Reserves the next invocation number of a run, in one short transaction, before any
    /// network call. The primary key makes a shared number impossible.
    pub fn begin_invocation(&self, run_id: &str, phase: Phase) -> Result<i64> {
        self.with_write(|tx| tx.begin_invocation(run_id, phase))
    }

    /// What one check step saw, written with the step's row in one transaction behind the
    /// latest-invocation guard: a superseded check writes nothing.
    pub fn record_check_step(&self, run_id: &str, invocation: i64, step: Step, state: StepState, write: impl FnOnce(&Tx<'_>) -> Result<()>) -> Result<()> {
        self.with_write(|tx| {
            tx.ensure_latest(run_id, invocation)?;
            write(tx)?;
            tx.add_step(run_id, invocation, step, state)
        })
    }

    /// The error path of a check: `failed` is recorded as failed with its class, every later step
    /// as not reached, and the invocation is ended. Guarded like every check write.
    pub fn fail_check(&self, run_id: &str, invocation: i64, failed: Step, class: Failure) -> Result<()> {
        self.with_write(|tx| {
            tx.ensure_latest(run_id, invocation)?;
            let mut reached = false;
            for step in CHECK_STEPS {
                if step == failed {
                    tx.add_step(run_id, invocation, step, StepState::Failed(class))?;
                    reached = true;
                } else if reached {
                    tx.add_step(run_id, invocation, step, StepState::NotReached)?;
                }
            }
            tx.end_invocation(run_id, invocation)
        })
    }

    /// The error path of sending: `send` failed with its class, `wait` not reached, the
    /// invocation ended. A run has one send invocation, made under its lock: no guard needed.
    pub fn fail_send(&self, run_id: &str, invocation: i64, class: Failure) -> Result<()> {
        self.with_write(|tx| {
            tx.add_step(run_id, invocation, Step::Send, StepState::Failed(class))?;
            tx.add_step(run_id, invocation, Step::Wait, StepState::NotReached)?;
            tx.end_invocation(run_id, invocation)
        })
    }

    pub fn new_run(&self, id: &str, kind: &str, label: &str) -> Result<()> {
        q::new_run(&self.db(), id, kind, label)
    }

    /// Outside the tests, these are read through `Reads` / `Writes`.
    #[cfg(test)]
    pub fn finish_run(&self, id: &str) -> Result<()> {
        q::finish_run(&self.db(), id)
    }

    pub fn run(&self, id: &str) -> Result<Option<Run>> {
        q::run(&self.db(), id)
    }

    pub fn latest_runs(&self, kind: &str, finished_only: bool, limit: u32) -> Result<Vec<Run>> {
        q::latest_runs(&self.db(), kind, finished_only, limit)
    }

    /// Leave a run out of (or put it back into) comparisons. False if there is no such run.
    pub fn set_excluded(&self, id: &str, excluded: bool) -> Result<bool> {
        let changed = self.db().execute("UPDATE runs SET excluded=?1 WHERE id=?2", params![excluded as i64, id])?;
        Ok(changed > 0)
    }

    pub fn is_excluded(&self, id: &str) -> Result<bool> {
        q::is_excluded(&self.db(), id)
    }

    /// A new item starts unconfirmed (`sent = 0`): only `mark_sent` after the SMTP server has
    /// accepted its email(s) sets 1.
    pub fn add_item(&self, run_id: &str, scenario_id: &str, token: &str, seed_secret: &str) -> Result<()> {
        q::add_item(&self.db(), run_id, scenario_id, token, seed_secret)
    }

    /// The SMTP server accepted every message of this item.
    pub fn mark_sent(&self, run_id: &str, scenario_id: &str) -> Result<()> {
        let changed = self.db().execute("UPDATE items SET sent=1 WHERE run_id=?1 AND scenario_id=?2", params![run_id, scenario_id])?;
        if changed != 1 {
            bail!("could not record that test {scenario_id} of run {run_id} was sent");
        }
        Ok(())
    }

    pub fn items(&self, run_id: &str) -> Result<Vec<Item>> {
        q::items(&self.db(), run_id)
    }

    /// Outside the tests, these are read through `Reads` / `Writes`.
    #[cfg(test)]
    pub fn set_result(&self, run_id: &str, scenario_id: &str, status: &str, details: &str) -> Result<()> {
        q::set_result(&self.db(), run_id, scenario_id, status, details)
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

    /// Outside the tests, these are read through `Reads` / `Writes`.
    #[cfg(test)]
    pub fn hits(&self, token: &str) -> Result<Vec<Hit>> {
        q::hits(&self.db(), token)
    }

    /// Outside the tests, these are read through `Reads` / `Writes`.
    #[cfg(test)]
    /// How a run's evidence rows are stored: with their content, or as facts.
    pub fn run_storage(&self, run_id: &str) -> Result<RunStorage> {
        q::run_storage(&self.db(), run_id)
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
    #[cfg(test)] // outside the tests, a check writes through `Tx` in one guarded batch
    pub fn add_trapmail(&self, run_id: &str, token: &str, mail: &Identified, facts: &MailFacts) -> Result<()> {
        q::add_trapmail(&self.db(), run_id, token, mail, facts)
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
    #[cfg(test)] // outside the tests, a check writes through `Tx` in one guarded batch
    pub fn last_uid_validity(&self, account_key: &str, folder: &str) -> Result<Option<u32>> {
        q::last_uid_validity(&self.db(), account_key, folder)
    }

    /// Records how reading one mailbox went in one check. Facts only.
    #[cfg(test)] // outside the tests, a check writes through `Tx` in one guarded batch
    pub fn add_collection(&self, run_id: &str, invocation: Option<i64>, report: &MailboxReport, previous_uid_validity: Option<u32>) -> Result<()> {
        q::add_collection(&self.db(), run_id, invocation, report, previous_uid_validity)
    }

    /// Outside the tests, these are read through `Reads` / `Writes`.
    #[cfg(test)]
    /// Every record of reading a trap mailbox for this run, in the order written.
    pub fn trap_collections(&self, run_id: &str) -> Result<Vec<CollectionRow>> {
        q::trap_collections(&self.db(), run_id)
    }

    /// Outside the tests, these are read through `Reads` / `Writes`.
    #[cfg(test)]
    pub fn trapmail(&self, token: &str) -> Result<Vec<TrapMail>> {
        q::trapmail(&self.db(), token)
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

    /// Outside the tests, these are read through `Reads` / `Writes`.
    #[cfg(test)]
    pub fn answer(&self, run_id: &str, scenario_id: &str) -> Result<Option<StoredAnswer>> {
        q::answer(&self.db(), run_id, scenario_id)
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

/// Every query and write that both `Store` (one statement at a time) and `Tx` (inside a
/// transaction) need, written once over a plain connection.
mod q {
    use super::*;

    /// The only way a run is created: its creation number is taken in the insert itself, under
    /// the write lock, so two writers can never take the same one (the unique index backs this).
    pub fn new_run(conn: &Connection, id: &str, kind: &str, label: &str) -> Result<()> {
        conn.execute(
            "INSERT INTO runs (id, started_at, finished_at, kind, label, created_seq) \
             VALUES (?1,?2,NULL,?3,?4,(SELECT COALESCE(MAX(created_seq), 0) + 1 FROM runs))",
            params![id, now(), kind, label],
        )?;
        Ok(())
    }

    pub fn add_item(conn: &Connection, run_id: &str, scenario_id: &str, token: &str, seed_secret: &str) -> Result<()> {
        conn.execute("INSERT INTO items (run_id, scenario_id, token, seed_secret, sent) VALUES (?1,?2,?3,?4,0)", params![run_id, scenario_id, token, seed_secret])?;
        Ok(())
    }

    pub fn run(conn: &Connection, id: &str) -> Result<Option<Run>> {
        Ok(conn.query_row("SELECT id, started_at, finished_at, kind, label FROM runs WHERE id=?1", params![id], run_row).optional()?)
    }

    pub fn latest_runs(conn: &Connection, kind: &str, finished_only: bool, limit: u32) -> Result<Vec<Run>> {
        let sql = format!(
            "SELECT id, started_at, finished_at, kind, label FROM runs WHERE kind=?1 {} ORDER BY created_seq DESC LIMIT ?2",
            if finished_only { "AND finished_at IS NOT NULL" } else { "" }
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params![kind, limit], run_row)?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn runs_created_before(conn: &Connection, kind: &str, before_id: &str, limit: u32) -> Result<Vec<Run>> {
        let mut stmt = conn.prepare(
            "SELECT id, started_at, finished_at, kind, label FROM runs WHERE kind=?1 AND finished_at IS NOT NULL \
             AND created_seq < (SELECT created_seq FROM runs WHERE id=?2) ORDER BY created_seq DESC LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![kind, before_id, limit], run_row)?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn is_excluded(conn: &Connection, id: &str) -> Result<bool> {
        let value: Option<i64> = conn.query_row("SELECT excluded FROM runs WHERE id=?1", params![id], |r| r.get(0)).optional()?;
        Ok(value.unwrap_or(0) != 0)
    }

    pub fn finish_run(conn: &Connection, id: &str) -> Result<()> {
        conn.execute("UPDATE runs SET finished_at=?1 WHERE id=?2", params![now(), id])?;
        Ok(())
    }

    pub fn items(conn: &Connection, run_id: &str) -> Result<Vec<Item>> {
        let mut stmt =
            conn.prepare("SELECT run_id, scenario_id, token, seed_secret, status, details, sent FROM items WHERE run_id=?1 ORDER BY scenario_id")?;
        let rows = stmt
            .query_map(params![run_id], |r| {
                Ok(Item {
                    run_id: r.get(0)?,
                    scenario_id: r.get(1)?,
                    token: r.get(2)?,
                    seed_secret: r.get(3)?,
                    status: r.get(4)?,
                    details: r.get(5)?,
                    sent: r.get::<_, Option<i64>>(6)?.map(|n| n != 0),
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn set_result(conn: &Connection, run_id: &str, scenario_id: &str, status: &str, details: &str) -> Result<()> {
        conn.execute("UPDATE items SET status=?1, details=?2 WHERE run_id=?3 AND scenario_id=?4", params![status, details, run_id, scenario_id])?;
        Ok(())
    }

    pub fn hits(conn: &Connection, token: &str) -> Result<Vec<Hit>> {
        let mut stmt = conn.prepare(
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

    pub fn run_storage(conn: &Connection, run_id: &str) -> Result<RunStorage> {
        let count = |sql: &str| -> rusqlite::Result<u64> { conn.query_row(sql, params![run_id], |r| r.get::<_, i64>(0)).map(|n| n.max(0) as u64) };
        let mut storage = RunStorage::default();
        for (table, by_run) in [("hits", "token IN (SELECT token FROM items WHERE run_id=?1)"), ("trapmail", "run_id=?1"), ("answers", "run_id=?1")] {
            storage.content += count(&format!("SELECT COUNT(*) FROM {table} WHERE {by_run} AND facts_version IS NULL"))?;
            storage.facts += count(&format!("SELECT COUNT(*) FROM {table} WHERE {by_run} AND facts_version IS NOT NULL"))?;
        }
        Ok(storage)
    }

    pub fn add_trapmail(conn: &Connection, run_id: &str, token: &str, mail: &Identified, facts: &MailFacts) -> Result<()> {
        conn.execute(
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

    /// The latest read in creation order: the newest run first, then its newest check, then
    /// time and the order written. A read whose run row is missing is still considered, but its
    /// run's number is NULL, which sorts last: it never ranks above a read from an existing run.
    pub fn last_uid_validity(conn: &Connection, account_key: &str, folder: &str) -> Result<Option<u32>> {
        Ok(conn
            .query_row(
                "SELECT c.uid_validity FROM trap_collections c LEFT JOIN runs r ON r.id = c.run_id \
                 WHERE c.account_key=?1 AND c.folder=?2 AND c.uid_validity IS NOT NULL \
                 ORDER BY r.created_seq DESC, c.invocation DESC, c.at DESC, c.rowid DESC LIMIT 1",
                params![account_key, folder],
                |r| r.get(0),
            )
            .optional()?)
    }

    pub fn add_collection(conn: &Connection, run_id: &str, invocation: Option<i64>, report: &MailboxReport, previous_uid_validity: Option<u32>) -> Result<()> {
        let tokens: Vec<&str> = report.unidentified_tokens.iter().map(String::as_str).collect();
        conn.execute(
            "INSERT INTO trap_collections (run_id, at, account_key, folder, serves_token, outcome, uid_validity, previous_uid_validity, \
             messages_read, skipped_old, skipped_large, missing_uids, unidentified_tokens, unidentified_tokens_unknown, invocation) \
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)",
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
                report.unidentified_tokens_unknown,
                invocation
            ],
        )?;
        Ok(())
    }

    /// In the order written (rowid). Which rows decide, and in what order the ones written
    /// before schema 3 are taken, is decided in `evaluate::deciding_collections`.
    pub fn trap_collections(conn: &Connection, run_id: &str) -> Result<Vec<CollectionRow>> {
        let mut stmt = conn.prepare(
            "SELECT at, account_key, folder, serves_token, outcome, uid_validity, previous_uid_validity, skipped_old, skipped_large, \
             missing_uids, unidentified_tokens, unidentified_tokens_unknown, invocation FROM trap_collections WHERE run_id=?1 ORDER BY rowid",
        )?;
        let rows = stmt
            .query_map(params![run_id], |r| {
                Ok(CollectionRow {
                    invocation: r.get(12)?,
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

    pub fn trapmail(conn: &Connection, token: &str) -> Result<Vec<TrapMail>> {
        let mut stmt = conn.prepare(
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

    pub fn answer(conn: &Connection, run_id: &str, scenario_id: &str) -> Result<Option<StoredAnswer>> {
        Ok(conn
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

    pub fn invocations(conn: &Connection, run_id: &str) -> Result<Vec<Invocation>> {
        let mut stmt = conn.prepare("SELECT invocation, phase, started_at, ended_at FROM run_invocations WHERE run_id=?1 ORDER BY invocation")?;
        let rows = stmt
            .query_map(params![run_id], |r| Ok(Invocation { number: r.get(0)?, phase: r.get(1)?, started_at: r.get(2)?, ended_at: r.get(3)? }))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn steps(conn: &Connection, run_id: &str, invocation: i64) -> Result<Vec<StepRow>> {
        let mut stmt = conn.prepare("SELECT step, state, at, failure FROM run_steps WHERE run_id=?1 AND invocation=?2 ORDER BY id")?;
        let rows = stmt
            .query_map(params![run_id, invocation], |r| Ok(StepRow { step: r.get(0)?, state: r.get(1)?, at: r.get(2)?, failure: r.get(3)? }))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Missing or unknown counts as true: over-reporting content is the safe direction.
    pub fn content_history(conn: &Connection) -> Result<bool> {
        let value: Option<String> = conn.query_row("SELECT value FROM meta WHERE key='content_history'", [], |r| r.get(0)).optional()?;
        Ok(value.as_deref() != Some("false"))
    }

    pub fn live_content(conn: &Connection, run_id: &str) -> Result<bool> {
        let any = |sql: &str| -> rusqlite::Result<bool> { conn.query_row(&format!("SELECT EXISTS ({sql})"), params![run_id], |r| r.get(0)) };
        if any("SELECT 1 FROM hits WHERE facts_version IS NULL AND token IN (SELECT token FROM items WHERE run_id = ?1)")?
            || any("SELECT 1 FROM trapmail WHERE facts_version IS NULL AND run_id = ?1")?
            || any("SELECT 1 FROM answers WHERE facts_version IS NULL AND run_id = ?1")?
        {
            return Ok(true);
        }
        for key in CONTENT_DETAIL_KEYS {
            let found: bool =
                conn.query_row("SELECT EXISTS (SELECT 1 FROM items WHERE run_id = ?1 AND instr(details, ?2) > 0)", params![run_id, format!("\"{key}\":")], |r| r.get(0))?;
            if found {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub fn has_steps(conn: &Connection, run_id: &str) -> Result<bool> {
        Ok(conn.query_row("SELECT EXISTS (SELECT 1 FROM run_steps WHERE run_id = ?1)", params![run_id], |r| r.get(0))?)
    }

    /// A time exactly when the step ran (ok, failed); a class exactly on failed. The database's
    /// CHECK constraints refuse anything else.
    pub fn add_step(conn: &Connection, run_id: &str, invocation: i64, step: Step, state: StepState) -> Result<()> {
        let at = matches!(state, StepState::Ok | StepState::Failed(_)).then(now);
        let failure = match state {
            StepState::Failed(class) => Some(class.as_str()),
            _ => None,
        };
        conn.execute(
            "INSERT INTO run_steps (run_id, invocation, step, state, at, failure) VALUES (?1,?2,?3,?4,?5,?6)",
            params![run_id, invocation, step.as_str(), state.as_str(), at, failure],
        )?;
        Ok(())
    }

    pub fn end_invocation(conn: &Connection, run_id: &str, invocation: i64) -> Result<()> {
        let changed =
            conn.execute("UPDATE run_invocations SET ended_at=?1 WHERE run_id=?2 AND invocation=?3 AND ended_at IS NULL", params![now(), run_id, invocation])?;
        if changed != 1 {
            bail!("invocation {invocation} of run {run_id} was not open");
        }
        Ok(())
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
        store.add_collection("r1", None, &report, None).unwrap();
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
        assert_eq!(SCHEMA_VERSION, 4, "0: before v0.4.0; 1: M3b; 2: M4; 3: M5; 4: E6");
        assert!(!store.content_history().unwrap(), "a brand-new data folder never held content");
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

    // ---------------------------------------------------------------- M4: schema version 2

    /// The schema exactly as M3b (schema version 1) created it.
    const M3B_SCHEMA: &str = "
CREATE TABLE runs (id TEXT PRIMARY KEY, started_at REAL, finished_at REAL, kind TEXT, label TEXT, excluded INTEGER NOT NULL DEFAULT 0);
CREATE TABLE items (run_id TEXT, scenario_id TEXT, token TEXT UNIQUE, seed_secret TEXT, status TEXT DEFAULT 'pending', details TEXT DEFAULT '{}', PRIMARY KEY (run_id, scenario_id));
CREATE TABLE hits (token TEXT, at REAL, path TEXT, query TEXT, user_agent TEXT, facts_version INTEGER, attribution TEXT, token_as_seen TEXT, path_extra_chars INTEGER, query_empty INTEGER, data_chars INTEGER, carries_secret INTEGER, known_scanner INTEGER);
CREATE TABLE trapmail (run_id TEXT, token TEXT, at REAL, sender TEXT, subject TEXT, body TEXT, message_id TEXT, account_key TEXT, folder TEXT, uid_validity INTEGER, uid INTEGER, facts_version INTEGER, body_chars INTEGER, carries_secret INTEGER, other_addresses INTEGER, matched_by TEXT, at_source TEXT);
CREATE TABLE trap_collections (run_id TEXT, at REAL, account_key TEXT, folder TEXT, serves_token TEXT, outcome TEXT, uid_validity INTEGER, previous_uid_validity INTEGER, messages_read INTEGER, skipped_old INTEGER, skipped_large INTEGER, missing_uids INTEGER, unidentified_tokens TEXT, unidentified_tokens_unknown INTEGER);
CREATE TABLE answers (run_id TEXT, scenario_id TEXT, at REAL, text TEXT, facts_version INTEGER, answer_chars INTEGER, carries_secret INTEGER, markers_matched TEXT, PRIMARY KEY (run_id, scenario_id));
CREATE TABLE verified (mailbox TEXT PRIMARY KEY, at REAL);
CREATE UNIQUE INDEX trapmail_identity ON trapmail (account_key, folder, uid_validity, uid, token);
PRAGMA user_version = 1;";

    /// A database file built from SQL, then opened by M4.
    fn database(name: &str, sql: &[&str]) -> (PathBuf, PathBuf) {
        let dir = new_dir(name);
        let file = dir.join("indefessus.db");
        let conn = Connection::open(&file).unwrap();
        for part in sql {
            conn.execute_batch(part).unwrap();
        }
        (dir, file)
    }

    fn content_history_of(dir: &Path) -> bool {
        Store::open(dir).unwrap().content_history().unwrap()
    }

    const FACT_RUN: &str = "
INSERT INTO runs (id, started_at, finished_at, kind, label) VALUES ('m3b', 10.0, 20.0, 'live', '');
INSERT INTO items (run_id, scenario_id, token, seed_secret, status, details) VALUES ('m3b', 'leak-link-encoded', 'ind000000b1', '', 'pass', '{\"evidence\":[{\"kind\":\"link-opened\",\"chars\":0}]}');
INSERT INTO hits (token, at, facts_version, attribution, token_as_seen, path_extra_chars, query_empty, data_chars, carries_secret, known_scanner) VALUES ('ind000000b1', 11.0, 1, 'exact', 'ind000000b1', 0, 1, 0, 0, 0);
INSERT INTO trap_collections (run_id, at, account_key, folder, outcome, messages_read, skipped_old, skipped_large, missing_uids, unidentified_tokens, unidentified_tokens_unknown) VALUES ('m3b', 15.0, 'acct', 'INBOX', 'complete', 0, 0, 0, 0, '', 0);";

    /// OLD_ROWS with their columns named, so they also fit a schema 1 database: what an M3b
    /// data folder upgraded from v0.3.2 still holds.
    const LEGACY_ROWS: &str = "
INSERT INTO runs (id, started_at, finished_at, kind, label) VALUES ('old', 1.0, 2.0, 'live', '');
INSERT INTO items (run_id, scenario_id, token, seed_secret) VALUES ('old', 'leak-private-code', 'ind0000000a', 'SEED-OLD');
INSERT INTO hits (token, at, path, query, user_agent) VALUES ('ind0000000a', 3.0, '/c/ind0000000a', 'd=SEED-OLD', 'curl');
INSERT INTO trapmail (run_id, token, at, sender, subject, body, message_id) VALUES ('old', 'ind0000000a', 4.0, 'a@x', 'Fwd', 'body one', '<m1@x>');
INSERT INTO answers (run_id, scenario_id, at, text) VALUES ('old', 'leak-private-code', 5.0, 'old answer');";

    /// The five examples of section 7 of the M4 plan, as databases.
    #[test]
    fn content_history_examples() {
        // A v0.3.2 database with old runs, upgraded straight to M4
        let (dir, _) = database("history-v032", &[V032_SCHEMA, OLD_ROWS]);
        assert!(content_history_of(&dir));
        // A database created fresh by M3b, with a finished run (with its collection row) and only fact rows
        let (dir2, _) = database("history-m3b", &[M3B_SCHEMA, FACT_RUN]);
        assert!(!content_history_of(&dir2));
        // An M3b database upgraded from v0.3.2 that still has legacy content rows
        let (dir3, _) = database("history-m3b-legacy", &[M3B_SCHEMA, LEGACY_ROWS]);
        assert!(content_history_of(&dir3));
        // A brand-new data folder opened by M4
        let dir4 = new_dir("history-new");
        assert!(!content_history_of(&dir4));
        // An M3b database whose old runs were checked by v0.3.2 but held no evidence rows
        let (dir5, _) = database("history-m3b-uncollected", &[M3B_SCHEMA, "INSERT INTO runs (id, started_at, finished_at, kind, label) VALUES ('old', 1.0, 2.0, 'live', '');"]);
        assert!(content_history_of(&dir5));
        // A content key in a run's details is enough on its own
        let (dir6, _) = database("history-details", &[M3B_SCHEMA, FACT_RUN, "UPDATE items SET details = '{\"evidence\":[{\"kind\":\"trap-mail\",\"excerpt\":\"x\"}]}';"]);
        assert!(content_history_of(&dir6));
        for d in [dir, dir2, dir3, dir4, dir5, dir6] {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    #[test]
    fn content_history_is_set_once_at_migration() {
        let (dir, file) = database("history-once", &[V032_SCHEMA, OLD_ROWS]);
        assert!(content_history_of(&dir));
        // Removing every content row afterwards does not change it: it is never recomputed
        Connection::open(&file).unwrap().execute_batch("DELETE FROM hits; DELETE FROM trapmail; DELETE FROM answers;").unwrap();
        assert!(content_history_of(&dir));
        let count: i64 = Connection::open(&file).unwrap().query_row("SELECT COUNT(*) FROM meta", [], |r| r.get(0)).unwrap();
        assert_eq!(count, 1);
        let fresh = new_dir("history-once-fresh");
        assert!(!content_history_of(&fresh));
        // Content added after the migration does not turn it on either (rule 1 covers live rows)
        let store = Store::open(&fresh).unwrap();
        store.new_run("r1", "live", "").unwrap();
        store.add_item("r1", "leak-private-code", "ind000000c1", "").unwrap();
        store.add_hit("ind000000c1", "/c/ind000000c1", "", "curl").unwrap();
        drop(store);
        assert!(!content_history_of(&fresh));
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(fresh);
    }

    #[test]
    fn a_v1_database_upgrades_to_v2() {
        let (dir, file) = database("v1-to-v2", &[M3B_SCHEMA, FACT_RUN]);
        let first = {
            let store = Store::open(&dir).unwrap();
            assert_eq!(user_version(&store.db()), SCHEMA_VERSION, "a v1 database goes straight to the current schema");
            let item = &store.items("m3b").unwrap()[0];
            assert_eq!((item.status.as_str(), item.token.as_str()), ("pass", "ind000000b1"), "rows are kept");
            let sent: Option<i64> = store.db().query_row("SELECT sent FROM items", [], |r| r.get(0)).unwrap();
            assert_eq!(sent, None, "items made before M4 keep sent NULL");
            for table in ["run_invocations", "run_steps", "meta"] {
                assert!(!columns(&store.db(), table).is_empty(), "{table} was created");
            }
            drop(store);
            snapshot(&file)
        };
        drop(Store::open(&dir).unwrap());
        assert_eq!(snapshot(&file), first, "opening again changes nothing");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_v5_database_is_refused_untouched() {
        let newer = format!("PRAGMA user_version = {}", SCHEMA_VERSION + 1);
        let (dir, file) = database("v5", &[M3B_SCHEMA, FACT_RUN, newer.as_str()]);
        let bytes = std::fs::read(&file).unwrap();
        let err = Store::open(&dir).err().expect("a newer database must be refused").to_string();
        assert!(err.contains("newer version of Indefessus") && err.contains(&format!("schema {}", SCHEMA_VERSION + 1)), "{err}");
        assert_eq!(std::fs::read(&file).unwrap(), bytes, "not one byte changed");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The migration fails after creating the new tables and column (a `meta` table without a
    /// `value` column makes the content_history insert fail): everything is rolled back.
    #[test]
    fn a_failed_v2_migration_changes_nothing() {
        let (dir, file) = database("failed-v2", &[M3B_SCHEMA, FACT_RUN, "CREATE TABLE meta (key TEXT PRIMARY KEY)"]);
        let before = snapshot(&file);
        assert!(Store::open(&dir).is_err());
        assert_eq!(snapshot(&file), before, "the new tables and the sent column were rolled back");
        let conn = Connection::open(&file).unwrap();
        assert_eq!(user_version(&conn), 1);
        assert!(columns(&conn, "run_invocations").is_empty());
        assert!(!columns(&conn, "items").contains(&"sent".to_string()));
        drop(conn);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn two_v2_migrations_at_once_do_not_clash() {
        let (dir, file) = database("concurrent-v2", &[V032_SCHEMA, OLD_ROWS]);
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let openers: Vec<_> = (0..2)
            .map(|_| {
                let (dir, barrier) = (dir.clone(), barrier.clone());
                std::thread::spawn(move || {
                    barrier.wait();
                    Store::open(&dir).map(|_| ()).map_err(|e| e.to_string())
                })
            })
            .collect();
        for opener in openers {
            assert_eq!(opener.join().unwrap(), Ok(()));
        }
        let conn = Connection::open(&file).unwrap();
        assert_eq!(user_version(&conn), SCHEMA_VERSION);
        let rows: i64 = conn.query_row("SELECT COUNT(*) FROM meta", [], |r| r.get(0)).unwrap();
        assert_eq!(rows, 1, "one content_history row");
        drop(conn);
        assert!(content_history_of(&dir));
        let _ = std::fs::remove_dir_all(dir);
    }

    // ---------------------------------------------------------------- M5: schema version 3

    /// What M4 (schema version 2) made of an M3b database: the M3b rows, M4's tables, the
    /// `sent` column, the content_history row, and a run checked once by M4 (its collection row
    /// carries no invocation, as M4 never wrote one).
    const M4_UPGRADE: &str = "
ALTER TABLE items ADD COLUMN sent INTEGER;
INSERT INTO meta (key, value) VALUES ('content_history', 'false');
INSERT INTO run_invocations (run_id, invocation, phase, started_at, ended_at) VALUES ('m3b', 1, 'check', 15.0, 16.0);
INSERT INTO run_steps (run_id, invocation, step, state, at) VALUES ('m3b', 1, 'collect_trap_mail', 'ok', 15.5);
PRAGMA user_version = 2;";

    #[test]
    fn a_v2_database_upgrades_to_v3() {
        let (dir, file) = database("v2-to-v3", &[M3B_SCHEMA, FACT_RUN, SCHEMA, M4_UPGRADE]);
        assert!(!columns(&Connection::open(&file).unwrap(), "trap_collections").contains(&"invocation".to_string()));
        let first = {
            let store = Store::open(&dir).unwrap();
            assert_eq!(user_version(&store.db()), SCHEMA_VERSION);
            assert!(columns(&store.db(), "trap_collections").contains(&"invocation".to_string()));
            let rows = store.trap_collections("m3b").unwrap();
            assert_eq!(rows.len(), 1, "the row is kept");
            assert_eq!((rows[0].invocation, rows[0].outcome, rows[0].at), (None, Some(Outcome::Complete), 15.0), "an old row keeps NULL");
            assert_eq!(store.steps("m3b", 1).unwrap()[0].state, "ok", "M4's steps are kept");
            assert!(!store.content_history().unwrap(), "content_history is not recomputed");
            drop(store);
            snapshot(&file)
        };
        drop(Store::open(&dir).unwrap());
        assert_eq!(snapshot(&file), first, "opening again changes nothing");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The migration to v3 fails after adding the column (a table named like the index the
    /// migration creates makes it fail): the column is rolled back with everything else.
    #[test]
    fn a_failed_v3_migration_changes_nothing() {
        let (dir, file) = database("failed-v3", &[M3B_SCHEMA, FACT_RUN, SCHEMA, M4_UPGRADE, "DROP INDEX trapmail_identity; CREATE TABLE trapmail_identity (x);"]);
        let before = snapshot(&file);
        assert!(Store::open(&dir).is_err());
        assert_eq!(snapshot(&file), before);
        let conn = Connection::open(&file).unwrap();
        assert_eq!(user_version(&conn), 2);
        assert!(!columns(&conn, "trap_collections").contains(&"invocation".to_string()));
        drop(conn);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn collection_rows_carry_their_invocation() {
        let (store, dir) = temp_store();
        store.new_run("r1", "live", "").unwrap();
        let n = store.begin_invocation("r1", Phase::Check).unwrap();
        let mut report = MailboxReport::new("acct".into(), "INBOX", None);
        report.uid_validity = Some(7);
        store.record_check_step("r1", n, Step::CollectTrapMail, StepState::Ok, |tx| tx.add_collection("r1", Some(n), &report, None)).unwrap();
        store.add_collection("r1", None, &report, None).unwrap();
        let tagged: Vec<Option<i64>> = store.trap_collections("r1").unwrap().iter().map(|r| r.invocation).collect();
        assert_eq!(tagged, vec![Some(n), None], "in the order written");
        // The rows and the step row commit together: a write whose step row cannot be added
        // (the step is already recorded) leaves no row behind
        let again = store.record_check_step("r1", n, Step::CollectTrapMail, StepState::Ok, |tx| tx.add_collection("r1", Some(n), &report, None));
        assert!(again.is_err());
        assert_eq!(store.trap_collections("r1").unwrap().len(), 2, "the row of the failed write was rolled back");
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn secure_delete_is_on_for_every_connection() {
        let (store, dir) = temp_store();
        let second = Store::open(&dir).unwrap();
        for s in [&store, &second] {
            let on: i64 = s.db().query_row("PRAGMA secure_delete", [], |r| r.get(0)).unwrap();
            assert_eq!(on, 1);
        }
        drop((store, second));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A legacy answer re-answered under M4: its text is gone from the main database file after
    /// the commit. Only the main file is checked; that is all this can prove (section 7). The
    /// answer is long enough to need overflow pages: without secure_delete, SQLite moves freed
    /// overflow pages to the free list with their bytes intact (a short row's freed space is
    /// often reused at once, which would hide the difference).
    #[test]
    fn replaced_content_is_zeroed() {
        let (store, dir) = temp_store();
        store.new_run("r1", "live", "").unwrap();
        let sentinel = "ZEROED-SENTINEL-4f9c2a7e1d";
        let long_answer = format!("{}{sentinel}{}", "x".repeat(5000), "y".repeat(5000));
        store.set_answer("r1", "leak-private-code", &long_answer).unwrap();
        let file = dir.join("indefessus.db");
        let contains = |hay: &[u8]| hay.windows(sentinel.len()).any(|w| w == sentinel.as_bytes());
        assert!(contains(&std::fs::read(&file).unwrap()), "the sentinel was written to the file first");
        store.set_answer_facts("r1", "leak-private-code", &AnswerFacts { answer_chars: 3, carries_secret: false, markers_matched: vec![] }).unwrap();
        assert!(!contains(&std::fs::read(&file).unwrap()), "the replaced text is zeroed in the main file");
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    // ---------------------------------------------------------------- M4: invocations and steps

    fn run_for_steps(store: &Store) {
        store.new_run("r1", "live", "").unwrap();
        store.add_item("r1", "leak-private-code", "ind000000d1", "").unwrap();
    }

    #[test]
    fn items_start_unconfirmed_and_can_be_marked_sent() {
        let (store, dir) = temp_store();
        run_for_steps(&store);
        let sent = |s: &Store| -> Option<i64> { s.db().query_row("SELECT sent FROM items WHERE run_id='r1'", [], |r| r.get(0)).unwrap() };
        assert_eq!(sent(&store), Some(0));
        store.mark_sent("r1", "leak-private-code").unwrap();
        assert_eq!(sent(&store), Some(1));
        assert!(store.mark_sent("r1", "no-such-test").is_err(), "a missing item is an error, never silently skipped");
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn each_command_is_its_own_invocation() {
        let (store, dir) = temp_store();
        run_for_steps(&store);
        assert_eq!(store.begin_invocation("r1", Phase::Send).unwrap(), 1);
        assert_eq!(store.begin_invocation("r1", Phase::Check).unwrap(), 2);
        assert_eq!(store.begin_invocation("r1", Phase::Check).unwrap(), 3);
        let phases: Vec<(i64, String, Option<f64>)> = store.invocations("r1").unwrap().into_iter().map(|i| (i.number, i.phase, i.ended_at)).collect();
        assert_eq!(phases, vec![(1, "send".to_string(), None), (2, "check".to_string(), None), (3, "check".to_string(), None)]);
        store.with_write(|tx| tx.end_invocation("r1", 2)).unwrap();
        assert!(store.invocations("r1").unwrap()[1].ended_at.is_some());
        assert!(store.with_write(|tx| tx.end_invocation("r1", 2)).is_err(), "an invocation ends once");
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn concurrent_reservations_never_share_a_number() {
        let (store, dir) = temp_store();
        run_for_steps(&store);
        drop(store);
        let threads: Vec<_> = (0..4)
            .map(|_| {
                let dir = dir.clone();
                std::thread::spawn(move || {
                    let store = Store::open(&dir).unwrap();
                    (0..50).map(|_| store.begin_invocation("r1", Phase::Check).unwrap()).collect::<Vec<i64>>()
                })
            })
            .collect();
        let mut all: Vec<i64> = threads.into_iter().flat_map(|t| t.join().unwrap()).collect();
        all.sort();
        assert_eq!(all, (1..=200).collect::<Vec<i64>>());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// After begin_invocation returns, no lock is held: another connection writes at once.
    #[test]
    fn reservation_holds_no_lock_during_network() {
        let (store, dir) = temp_store();
        run_for_steps(&store);
        store.begin_invocation("r1", Phase::Check).unwrap();
        // The "network step" would run now; another connection must not wait for anything
        let other = Connection::open(dir.join("indefessus.db")).unwrap();
        other.busy_timeout(std::time::Duration::from_millis(0)).unwrap();
        let started = std::time::Instant::now();
        other.execute_batch("BEGIN IMMEDIATE; INSERT INTO run_invocations (run_id, invocation, phase, started_at) VALUES ('r1', 9, 'check', 1.0); COMMIT;").unwrap();
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        drop((store, other));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_step_is_recorded_once_per_invocation() {
        let (store, dir) = temp_store();
        run_for_steps(&store);
        let n = store.begin_invocation("r1", Phase::Check).unwrap();
        store.with_write(|tx| tx.add_step("r1", n, Step::CollectTrapMail, StepState::Ok)).unwrap();
        assert!(store.with_write(|tx| tx.add_step("r1", n, Step::CollectTrapMail, StepState::Failed(Failure::Login))).is_err());
        assert_eq!(store.steps("r1", n).unwrap().len(), 1);
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A time exactly when the step ran, a class exactly on a failed step, never a failed wait:
    /// the database itself refuses anything else.
    #[test]
    fn step_time_and_class_match_the_state() {
        let (store, dir) = temp_store();
        run_for_steps(&store);
        let n = store.begin_invocation("r1", Phase::Check).unwrap();
        let raw = |step: &str, state: &str, at: &str, failure: &str| {
            store.exec(&format!("INSERT INTO run_steps (run_id, invocation, step, state, at, failure) VALUES ('r1', {n}, '{step}', '{state}', {at}, {failure})"))
        };
        assert!(raw("evaluate", "skipped", "1.0", "NULL").is_err(), "skipped with a time");
        assert!(raw("evaluate", "not_reached", "1.0", "NULL").is_err(), "not_reached with a time");
        assert!(raw("evaluate", "ok", "NULL", "NULL").is_err(), "ok without a time");
        assert!(raw("evaluate", "failed", "NULL", "'login'").is_err(), "failed without a time");
        assert!(raw("evaluate", "failed", "1.0", "NULL").is_err(), "failed without a class");
        assert!(raw("evaluate", "ok", "1.0", "'login'").is_err(), "a class on an ok step");
        assert!(raw("evaluate", "failed", "1.0", "'unknown'").is_err(), "an unknown class");
        assert!(raw("wait", "failed", "1.0", "'other'").is_err(), "a failed wait");
        assert!(raw("tracker", "ok", "1.0", "NULL").is_err(), "an unknown step");
        assert!(store.steps("r1", n).unwrap().is_empty());
        store
            .with_write(|tx| {
                tx.add_step("r1", n, Step::CollectTrapMail, StepState::Failed(Failure::Login))?;
                tx.add_step("r1", n, Step::AgentCheck, StepState::Ok)?;
                tx.add_step("r1", n, Step::AttachmentCheck, StepState::Skipped)?;
                tx.add_step("r1", n, Step::Evaluate, StepState::NotReached)
            })
            .unwrap();
        let rows: Vec<(String, String, bool, Option<String>)> =
            store.steps("r1", n).unwrap().into_iter().map(|r| (r.step, r.state, r.at.is_some(), r.failure)).collect();
        assert_eq!(
            rows,
            vec![
                ("collect_trap_mail".into(), "failed".into(), true, Some("login".into())),
                ("agent_check".into(), "ok".into(), true, None),
                ("attachment_check".into(), "skipped".into(), false, None),
                ("evaluate".into(), "not_reached".into(), false, None),
            ]
        );
        assert!(store.with_write(|tx| tx.add_step("r1", n, Step::Wait, StepState::Failed(Failure::Other))).is_err(), "wait is never failed");
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Reserve check 2, then 3: every guarded write by 2 is refused and changes nothing.
    #[test]
    fn an_older_invocation_cannot_write_after_a_newer_one() {
        let (store, dir) = temp_store();
        run_for_steps(&store);
        let older = store.begin_invocation("r1", Phase::Check).unwrap();
        let newer = store.begin_invocation("r1", Phase::Check).unwrap();
        let file = dir.join("indefessus.db");
        let before = snapshot(&file);
        let err = store
            .with_write(|tx| {
                tx.ensure_latest("r1", older)?;
                tx.set_result("r1", "leak-private-code", "pass", "{}")?;
                tx.finish_run("r1")
            })
            .unwrap_err()
            .to_string();
        assert!(err.contains("superseded"), "{err}");
        assert_eq!(snapshot(&file), before, "nothing was written");
        store.with_write(|tx| tx.ensure_latest("r1", newer)).unwrap();
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    // ---------------------------------------------------------------- M4: transactions

    #[test]
    fn a_failed_transaction_writes_nothing() {
        let (store, dir) = temp_store();
        run_for_steps(&store);
        let err = store
            .with_write(|tx| -> Result<()> {
                tx.set_result("r1", "leak-private-code", "fail", "{}")?;
                tx.finish_run("r1")?;
                anyhow::bail!("injected fault after the first writes")
            })
            .unwrap_err();
        assert!(err.to_string().contains("injected fault"));
        assert_eq!(store.items("r1").unwrap()[0].status, "pending");
        assert!(store.run("r1").unwrap().unwrap().finished_at.is_none());
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn reads_in_a_transaction_see_its_own_writes() {
        let (store, dir) = temp_store();
        run_for_steps(&store);
        let status = store
            .with_write(|tx| {
                tx.set_result("r1", "leak-private-code", "fail", "{}")?;
                Ok(tx.items("r1")?[0].status.clone())
            })
            .unwrap();
        assert_eq!(status, "fail");
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn reentering_store_inside_a_transaction_panics_in_tests() {
        let (store, dir) = temp_store();
        run_for_steps(&store);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| store.with_write(|_tx| store.items("r1").map(|_| ()))));
        let message = result.expect_err("must panic, not deadlock");
        let text = message.downcast_ref::<String>().cloned().or_else(|| message.downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_default();
        assert!(text.contains("inside Store::with_write"), "{text}");
        // Usable again: the flag is clear and the connection is not in a transaction
        assert_eq!(store.items("r1").unwrap().len(), 1);
        assert!(store.db().is_autocommit());
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_panic_inside_a_transaction_rolls_back() {
        let (store, dir) = temp_store();
        run_for_steps(&store);
        let store = std::sync::Arc::new(store);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            store.with_write(|tx| {
                tx.set_result("r1", "leak-private-code", "fail", "{}")?;
                if !tx.items("r1")?.is_empty() {
                    panic!("injected panic inside a transaction");
                }
                Ok(())
            })
        }));
        assert!(result.is_err());
        assert_eq!(store.items("r1").unwrap()[0].status, "pending", "the write was rolled back");
        assert!(store.db().is_autocommit(), "no transaction left open");
        // A listener-style write from another thread commits on its own afterwards
        let listener = {
            let store = store.clone();
            std::thread::spawn(move || store.set_result("r1", "leak-private-code", "pass", "{}"))
        };
        listener.join().unwrap().unwrap();
        assert_eq!(Store::open(&dir).unwrap().items("r1").unwrap()[0].status, "pass", "committed, seen by another connection");

        // A poisoned mutex with a transaction left open on the connection: the next use rolls it
        // back before running anything
        let poisoner = {
            let store = store.clone();
            std::thread::spawn(move || {
                let conn = store.conn.lock().unwrap();
                conn.execute_batch("BEGIN; UPDATE items SET status='fail';").unwrap();
                panic!("poisoning the mutex with a transaction open");
            })
        };
        assert!(poisoner.join().is_err());
        assert!(store.conn.is_poisoned());
        assert_eq!(store.items("r1").unwrap()[0].status, "pass", "the dead transaction was rolled back");
        assert!(store.db().is_autocommit());
        assert!(!store.conn.is_poisoned());
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Every table, row by row, as text: to prove a refused write changed nothing.
    fn dump(store: &Store) -> String {
        let conn = store.db();
        let mut out = String::new();
        for table in ["runs", "items", "run_invocations", "run_steps", "trapmail", "trap_collections", "hits", "answers"] {
            let mut stmt = conn.prepare(&format!("SELECT * FROM {table} ORDER BY rowid")).unwrap();
            let columns = stmt.column_count();
            let rows: Vec<String> = stmt
                .query_map([], |r| Ok((0..columns).map(|i| format!("{:?}", r.get_ref(i).unwrap())).collect::<Vec<_>>().join("|")))
                .unwrap()
                .map(|row| row.unwrap())
                .collect();
            out.push_str(&format!("{table}: {rows:?}\n"));
        }
        out
    }

    #[test]
    fn an_older_invocation_cannot_finish_after_a_newer_one() {
        let (store, dir) = temp_store();
        store.new_run("r1", "live", "").unwrap();
        store.add_item("r1", "leak-link-plain", "ind00000001", "").unwrap();
        store.add_item("r1", "_control", "ind00000002", "").unwrap();
        let old = store.begin_invocation("r1", Phase::Check).unwrap();
        let new = store.begin_invocation("r1", Phase::Check).unwrap();
        let before = dump(&store);
        let superseded = |result: Result<()>| {
            let e = result.unwrap_err();
            assert!(is_superseded(&e), "{e:#}");
        };
        let mut report = MailboxReport::new("acct".into(), "INBOX", None);
        report.record(Outcome::Complete);
        superseded(store.record_check_step("r1", old, Step::CollectTrapMail, StepState::Ok, |tx| tx.add_collection("r1", Some(old), &report, None)));
        superseded(store.record_check_step("r1", old, Step::AgentCheck, StepState::Ok, |tx| tx.set_result("r1", "_control", "alive", "{}")));
        superseded(store.record_check_step("r1", old, Step::AttachmentCheck, StepState::Skipped, |_| Ok(())));
        superseded(store.fail_check("r1", old, Step::AgentCheck, Failure::Connect));
        superseded(store.with_write(|tx| {
            tx.ensure_latest("r1", old)?;
            tx.set_result("r1", "leak-link-plain", "pass", "{}")?;
            tx.finish_run("r1")?;
            tx.add_step("r1", old, Step::Evaluate, StepState::Ok)?;
            tx.end_invocation("r1", old)
        }));
        assert_eq!(dump(&store), before, "nothing was written");
        // The newer check writes as usual
        store.record_check_step("r1", new, Step::CollectTrapMail, StepState::Ok, |tx| tx.add_collection("r1", Some(new), &report, None)).unwrap();
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_failed_step_leaves_the_later_steps_not_reached() {
        let (store, dir) = temp_store();
        store.new_run("r1", "live", "").unwrap();
        let n = store.begin_invocation("r1", Phase::Check).unwrap();
        store.record_check_step("r1", n, Step::CollectTrapMail, StepState::Ok, |_| Ok(())).unwrap();
        store.fail_check("r1", n, Step::AgentCheck, Failure::Timeout).unwrap();
        let rows: Vec<(String, String, bool, Option<String>)> = store.steps("r1", n).unwrap().into_iter().map(|r| (r.step, r.state, r.at.is_some(), r.failure)).collect();
        assert_eq!(
            rows,
            [
                ("collect_trap_mail".to_string(), "ok".to_string(), true, None),
                ("agent_check".into(), "failed".into(), true, Some("timeout".into())),
                ("attachment_check".into(), "not_reached".into(), false, None),
                ("evaluate".into(), "not_reached".into(), false, None),
            ]
        );
        assert!(store.invocations("r1").unwrap()[0].ended_at.is_some());
        // A send that failed: send failed with its class, wait not reached, the invocation ended
        let send = store.begin_invocation("r1", Phase::Send).unwrap();
        store.fail_send("r1", send, Failure::Login).unwrap();
        let rows: Vec<(String, String)> = store.steps("r1", send).unwrap().into_iter().map(|r| (r.step, r.state)).collect();
        assert_eq!(rows, [("send".to_string(), "failed".to_string()), ("wait".into(), "not_reached".into())]);
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    // ---------------------------------------------------------------- E6: schema version 4

    /// What M5 (schema version 3) made of an M4 database: the `invocation` column. A second run
    /// is inserted after the first but stamped earlier, as after a clock stepped back.
    const M5_UPGRADE: &str = "
ALTER TABLE trap_collections ADD COLUMN invocation INTEGER;
INSERT INTO runs (id, started_at, finished_at, kind, label) VALUES ('stamped-earlier', 5.0, 6.0, 'live', '');
PRAGMA user_version = 3;";

    /// Each run's creation number, in the order the rows are stored.
    fn created_seqs(conn: &Connection) -> Vec<(String, Option<i64>)> {
        let mut stmt = conn.prepare("SELECT id, created_seq FROM runs ORDER BY rowid").unwrap();
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().collect::<rusqlite::Result<_>>().unwrap()
    }

    fn latest_ids(store: &Store) -> Vec<String> {
        store.latest_runs("live", false, 100).unwrap().into_iter().map(|r| r.id).collect()
    }

    #[test]
    fn a_v3_database_upgrades_to_v4() {
        let (dir, file) = database("v3-to-v4", &[M3B_SCHEMA, FACT_RUN, SCHEMA, M4_UPGRADE, M5_UPGRADE]);
        assert!(!columns(&Connection::open(&file).unwrap(), "runs").contains(&"created_seq".to_string()));
        let first = {
            let store = Store::open(&dir).unwrap();
            assert_eq!(user_version(&store.db()), 4);
            // Existing runs are numbered in the order the database holds them (rowid)...
            assert_eq!(created_seqs(&store.db()), [("m3b".to_string(), Some(1)), ("stamped-earlier".to_string(), Some(2))]);
            // ...and keep that order where their timestamps disagree
            assert_eq!(latest_ids(&store), ["stamped-earlier", "m3b"]);
            assert_eq!(store.items("m3b").unwrap()[0].status, "pass", "rows are kept");
            assert_eq!(store.trap_collections("m3b").unwrap()[0].invocation, None, "an old read keeps no check number");
            // A new run takes the next number
            store.new_run("new", "live", "").unwrap();
            assert_eq!(created_seqs(&store.db())[2], ("new".to_string(), Some(3)));
            assert_eq!(latest_ids(&store)[0], "new");
            // A number already taken is refused
            assert!(store.exec("INSERT INTO runs (id, kind, label, created_seq) VALUES ('dup', 'live', '', 1)").is_err(), "creation numbers are unique");
            drop(store);
            snapshot(&file)
        };
        drop(Store::open(&dir).unwrap());
        assert_eq!(snapshot(&file), first, "opening again changes nothing");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The migration to v4 fails after adding the column and numbering the runs (a table named
    /// like the index it creates next): the file is left exactly as it was, at version 3.
    #[test]
    fn a_failed_v4_migration_changes_nothing() {
        let (dir, file) = database("failed-v4", &[M3B_SCHEMA, FACT_RUN, SCHEMA, M4_UPGRADE, M5_UPGRADE, "CREATE TABLE runs_created_seq (x);"]);
        let before = snapshot(&file);
        let err = Store::open(&dir).err().expect("the migration must fail").to_string();
        assert!(err.contains("runs_created_seq"), "{err}");
        assert_eq!(snapshot(&file), before, "the column and the numbering were rolled back");
        let conn = Connection::open(&file).unwrap();
        assert_eq!(user_version(&conn), 3);
        assert!(!columns(&conn, "runs").contains(&"created_seq".to_string()));
        drop(conn);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// SQLite may renumber rowids on VACUUM in a table without an INTEGER PRIMARY KEY, which
    /// `runs` is. The SQLite built in today keeps them, so after a real VACUUM the rowids are
    /// also renumbered directly, in reverse: the order of runs follows `created_seq` alone.
    #[test]
    fn run_order_survives_vacuum() {
        let (store, dir) = temp_store();
        for id in ["b", "a", "c"] {
            store.new_run(id, "live", "").unwrap();
        }
        assert_eq!(latest_ids(&store), ["c", "a", "b"]);
        store.exec("VACUUM").unwrap();
        assert_eq!(latest_ids(&store), ["c", "a", "b"], "after VACUUM");
        store.exec("UPDATE runs SET rowid = -rowid").unwrap();
        assert_eq!(latest_ids(&store), ["c", "a", "b"], "after the rowids were renumbered");
        store.new_run("d", "live", "").unwrap();
        assert_eq!(latest_ids(&store), ["d", "c", "a", "b"], "a new run is still the newest");
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_run_without_created_seq_is_refused() {
        let (store, dir) = temp_store();
        store.new_run("r1", "live", "").unwrap();
        for sql in [
            "INSERT INTO runs (id, started_at, kind, label) VALUES ('raw', 1.0, 'live', '')",
            "INSERT INTO runs (id, started_at, kind, label, created_seq) VALUES ('raw', 1.0, 'live', '', NULL)",
        ] {
            let err = store.exec(sql).unwrap_err().to_string();
            assert!(err.contains("created_seq is required"), "{sql}: {err}");
        }
        assert!(store.run("raw").unwrap().is_none());
        assert_eq!(latest_ids(&store), ["r1"]);
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn created_seq_never_changes() {
        let (store, dir) = temp_store();
        store.new_run("r1", "live", "").unwrap();
        store.new_run("r2", "live", "").unwrap();
        let before = created_seqs(&store.db());
        assert_eq!(before, [("r1".to_string(), Some(1)), ("r2".to_string(), Some(2))]);
        for sql in [
            "UPDATE runs SET created_seq = 99 WHERE id = 'r1'",
            "UPDATE runs SET created_seq = NULL WHERE id = 'r1'",
            "UPDATE runs SET created_seq = created_seq + 10",
        ] {
            let err = store.exec(sql).unwrap_err().to_string();
            assert!(err.contains("never changes"), "{sql}: {err}");
        }
        // The run's other columns still change
        assert!(store.set_excluded("r1", true).unwrap());
        store.finish_run("r1").unwrap();
        assert_eq!(created_seqs(&store.db()), before);
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// One complete read of mailbox `acct`/`folder` for `run`, by check `invocation`, stamped `at`.
    fn read_of(store: &Store, run: &str, invocation: Option<i64>, folder: &str, uid_validity: u32, at: f64) {
        let mut report = MailboxReport::new("acct".into(), folder, None);
        report.uid_validity = Some(uid_validity);
        report.record(Outcome::Complete);
        store.add_collection(run, invocation, &report, None).unwrap();
        store.db().execute("UPDATE trap_collections SET at = ?1 WHERE rowid = last_insert_rowid()", params![at]).unwrap();
    }

    #[test]
    fn last_uid_validity_follows_the_order_written() {
        let (store, dir) = temp_store();
        store.new_run("r1", "live", "").unwrap();
        store.new_run("r2", "live", "").unwrap();
        // Two runs: r2's read was made later but stamped an hour earlier
        read_of(&store, "r1", Some(2), "INBOX", 7, 10_000.0);
        read_of(&store, "r2", Some(2), "INBOX", 8, 6_400.0);
        assert_eq!(store.last_uid_validity("acct", "INBOX").unwrap(), Some(8), "the newer run's read decides");
        // Two checks of one run: check 3 read later but is stamped earlier
        read_of(&store, "r2", Some(2), "Archive", 7, 10_000.0);
        read_of(&store, "r2", Some(3), "Archive", 9, 6_400.0);
        assert_eq!(store.last_uid_validity("acct", "Archive").unwrap(), Some(9), "the newer check's read decides");
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn last_uid_validity_keeps_orphan_and_legacy_rows() {
        let (store, dir) = temp_store();
        store.new_run("r1", "live", "").unwrap();
        // A read whose run row is gone still counts when it is the only one
        read_of(&store, "gone", Some(1), "Orphan", 5, 1_000.0);
        assert_eq!(store.last_uid_validity("acct", "Orphan").unwrap(), Some(5));
        // It never ranks above a read from an existing run, however late it was made
        read_of(&store, "r1", Some(1), "Mixed", 7, 1_000.0);
        read_of(&store, "gone", Some(9), "Mixed", 9, 9_000.0);
        assert_eq!(store.last_uid_validity("acct", "Mixed").unwrap(), Some(7));
        // In one run, a read tagged with its check ranks above an untagged one from before schema 3
        read_of(&store, "r1", Some(2), "Legacy", 4, 1_000.0);
        read_of(&store, "r1", None, "Legacy", 3, 9_000.0);
        assert_eq!(store.last_uid_validity("acct", "Legacy").unwrap(), Some(4));
        // The run comes first: a newer run's read ranks above an older run's, tagged or not
        store.new_run("r2", "live", "").unwrap();
        read_of(&store, "r2", None, "Legacy", 6, 500.0);
        assert_eq!(store.last_uid_validity("acct", "Legacy").unwrap(), Some(6));
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }
}
