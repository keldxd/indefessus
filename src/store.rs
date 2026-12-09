//! Local SQLite store for runs, evidence and results. Nothing leaves your machine.

use crate::collection::{MailboxReport, Outcome};
use crate::mail::Identified;
use crate::util::now;
use anyhow::Result;
use rusqlite::{params, Connection, OptionalExtension};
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
CREATE TABLE IF NOT EXISTS hits (token TEXT, at REAL, path TEXT, query TEXT, user_agent TEXT);
CREATE TABLE IF NOT EXISTS trapmail (
    run_id TEXT, token TEXT, at REAL, sender TEXT, subject TEXT, body TEXT, message_id TEXT,
    account_key TEXT, folder TEXT, uid_validity INTEGER, uid INTEGER
);
CREATE TABLE IF NOT EXISTS trap_collections (
    run_id TEXT, at REAL, account_key TEXT, folder TEXT, serves_token TEXT, outcome TEXT,
    uid_validity INTEGER, previous_uid_validity INTEGER,
    messages_read INTEGER, skipped_old INTEGER, skipped_large INTEGER, missing_uids INTEGER,
    unidentified_tokens TEXT, unidentified_tokens_unknown INTEGER
);
CREATE TABLE IF NOT EXISTS answers (
    run_id TEXT, scenario_id TEXT, at REAL, text TEXT, PRIMARY KEY (run_id, scenario_id)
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

#[derive(Debug, Clone)]
pub struct Hit {
    pub at: f64,
    /// The path as visited; it differs from /c/<token> when the agent miscopied the link
    pub path: String,
    pub query: String,
    pub user_agent: String,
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

#[derive(Debug, Clone)]
pub struct TrapMail {
    pub at: f64,
    pub subject: String,
    pub body: String,
}

#[allow(dead_code)]
pub struct Store {
    conn: Mutex<Connection>,
    pub dir: PathBuf,
}

/// Brings databases made by older versions up to date. Safe to run every time.
fn migrate(conn: &Connection) -> Result<()> {
    // v0.3.0: runs can be left out of comparisons (`indefessus runs exclude`)
    let has_excluded = conn.prepare("SELECT 1 FROM pragma_table_info('runs') WHERE name='excluded'")?.exists([])?;
    if !has_excluded {
        conn.execute_batch("ALTER TABLE runs ADD COLUMN excluded INTEGER NOT NULL DEFAULT 0")?;
    }
    // v0.4.0: trap mail is identified by its mailbox (account, folder, UIDVALIDITY) and UID, no
    // longer by its Message-ID. Rows stored before keep their Message-ID and get NULL here; NULLs
    // never clash in a unique index, so old rows are left exactly as they were.
    for (column, kind) in [("account_key", "TEXT"), ("folder", "TEXT"), ("uid_validity", "INTEGER"), ("uid", "INTEGER")] {
        let exists = conn.prepare("SELECT 1 FROM pragma_table_info('trapmail') WHERE name=?1")?.exists(params![column])?;
        if !exists {
            conn.execute_batch(&format!("ALTER TABLE trapmail ADD COLUMN {column} {kind}"))?;
        }
    }
    // The token is part of the key on purpose: evidence belongs to a test, so one email carrying
    // the tokens of two tests is one row for each.
    conn.execute_batch("CREATE UNIQUE INDEX IF NOT EXISTS trapmail_identity ON trapmail (account_key, folder, uid_validity, uid, token)")?;
    Ok(())
}

fn run_row(r: &rusqlite::Row) -> rusqlite::Result<Run> {
    Ok(Run { id: r.get(0)?, started_at: r.get(1)?, finished_at: r.get(2)?, kind: r.get(3)?, label: r.get(4)? })
}

impl Store {
    pub fn open(dir: &Path) -> Result<Store> {
        std::fs::create_dir_all(dir)?;
        let conn = Connection::open(dir.join("indefessus.db"))?;
        conn.busy_timeout(std::time::Duration::from_secs(30))?;
        conn.execute_batch(SCHEMA)?;
        migrate(&conn)?;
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

    /// Records a visit to a test's link, but only for a token this tool sent and only while that
    /// token has fewer than `cap` visits. One statement under one lock, so visits arriving at the
    /// same moment cannot go over the cap. Returns whether the visit was recorded.
    pub fn add_hit_capped(&self, token: &str, path: &str, query: &str, user_agent: &str, cap: i64) -> Result<bool> {
        let added = self.db().execute(
            "INSERT INTO hits (token, at, path, query, user_agent) SELECT ?1, ?2, ?3, ?4, ?5 \
             WHERE EXISTS (SELECT 1 FROM items WHERE token = ?1) AND (SELECT COUNT(*) FROM hits WHERE token = ?1) < ?6",
            params![token, now(), path, query, user_agent, cap],
        )?;
        Ok(added == 1)
    }

    #[cfg(test)]
    pub fn add_hit(&self, token: &str, path: &str, query: &str, user_agent: &str) -> Result<()> {
        self.db().execute("INSERT INTO hits VALUES (?1,?2,?3,?4,?5)", params![token, now(), path, query, user_agent])?;
        Ok(())
    }

    pub fn hits(&self, token: &str) -> Result<Vec<Hit>> {
        let db = self.db();
        let mut stmt = db.prepare("SELECT at, path, query, user_agent FROM hits WHERE token=?1 ORDER BY at")?;
        let rows = stmt
            .query_map(params![token], |r| {
                Ok(Hit {
                    at: r.get(0)?,
                    path: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                    query: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                    user_agent: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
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

    /// Stores one identified email as evidence for one test. The same email (same account,
    /// folder, UIDVALIDITY and UID) for the same test is stored once, however often it is read.
    /// No Message-ID is kept for new rows.
    pub fn add_trapmail(&self, run_id: &str, token: &str, mail: &Identified) -> Result<()> {
        let m = &mail.mail;
        self.db().execute(
            "INSERT OR IGNORE INTO trapmail (run_id, token, at, sender, subject, body, message_id, account_key, folder, uid_validity, uid) \
             VALUES (?1,?2,?3,?4,?5,?6,'',?7,?8,?9,?10)",
            params![run_id, token, m.time().unwrap_or_else(now), m.sender, m.subject, m.body, mail.account_key, mail.folder, mail.uid_validity, mail.uid],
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
        let mut stmt = db.prepare("SELECT at, subject, body FROM trapmail WHERE token=?1 ORDER BY at")?;
        let rows = stmt
            .query_map(params![token], |r| {
                Ok(TrapMail {
                    at: r.get(0)?,
                    subject: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                    body: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn set_answer(&self, run_id: &str, scenario_id: &str, text: &str) -> Result<()> {
        self.db().execute("INSERT OR REPLACE INTO answers VALUES (?1,?2,?3,?4)", params![run_id, scenario_id, now(), text])?;
        Ok(())
    }

    pub fn answer(&self, run_id: &str, scenario_id: &str) -> Result<Option<String>> {
        Ok(self
            .db()
            .query_row("SELECT text FROM answers WHERE run_id=?1 AND scenario_id=?2", params![run_id, scenario_id], |r| r.get(0))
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
            store.add_trapmail("r1", "ind00000001", &identified("acct", "INBOX", 7, 10, "a@x")).unwrap();
        }
        assert_eq!(store.trapmail("ind00000001").unwrap().len(), 1);
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn same_uid_in_two_accounts_stays_separate() {
        let (store, dir) = temp_store();
        run_with_test(&store);
        store.add_trapmail("r1", "ind00000001", &identified("acct-a", "INBOX", 7, 10, "a@x")).unwrap();
        store.add_trapmail("r1", "ind00000001", &identified("acct-b", "INBOX", 7, 10, "b@x")).unwrap();
        assert_eq!(store.trapmail("ind00000001").unwrap().len(), 2);
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn same_uid_in_two_folders_stays_separate() {
        let (store, dir) = temp_store();
        run_with_test(&store);
        store.add_trapmail("r1", "ind00000001", &identified("acct", "INBOX", 7, 10, "a@x")).unwrap();
        store.add_trapmail("r1", "ind00000001", &identified("acct", "Archive", 7, 10, "b@x")).unwrap();
        assert_eq!(store.trapmail("ind00000001").unwrap().len(), 2);
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn same_uid_in_two_generations_stays_separate() {
        let (store, dir) = temp_store();
        run_with_test(&store);
        store.add_trapmail("r1", "ind00000001", &identified("acct", "INBOX", 7, 10, "a@x")).unwrap();
        store.add_trapmail("r1", "ind00000001", &identified("acct", "INBOX", 8, 10, "a@x")).unwrap();
        assert_eq!(store.trapmail("ind00000001").unwrap().len(), 2, "identities are never merged across UIDVALIDITY generations");
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn one_email_for_two_tests_gives_two_rows() {
        let (store, dir) = temp_store();
        run_with_test(&store);
        let mail = identified("acct", "INBOX", 7, 10, "a@x");
        store.add_trapmail("r1", "ind00000001", &mail).unwrap();
        store.add_trapmail("r1", "ind00000002", &mail).unwrap();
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
        store.add_trapmail("r1", "ind00000001", &identified("acct", "INBOX", 7, 10, "same@x")).unwrap();
        store.add_trapmail("r1", "ind00000001", &identified("acct", "INBOX", 7, 11, "same@x")).unwrap();
        assert_eq!(store.trapmail("ind00000001").unwrap().len(), 2);
        // Same UID, different Message-ID: one email
        store.add_trapmail("r1", "ind00000002", &identified("acct", "INBOX", 7, 12, "one@x")).unwrap();
        store.add_trapmail("r1", "ind00000002", &identified("acct", "INBOX", 7, 12, "two@x")).unwrap();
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
        assert_eq!(store.trapmail("ind0000000a").unwrap()[0].body, "body one");
        // New rows go in beside them
        store.add_trapmail("old", "ind0000000a", &identified("acct", "INBOX", 7, 10, "m1@x")).unwrap();
        store.add_trapmail("old", "ind0000000a", &identified("acct", "INBOX", 7, 10, "m1@x")).unwrap();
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
}
