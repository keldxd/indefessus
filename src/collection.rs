//! What happened when one mailbox was read for trap mail, as facts: which step failed, what was
//! skipped, which messages could not be identified. Judging what those facts mean for a test is
//! evaluate.rs's job, not this module's. Standard library only, so it can be compiled and tested
//! alone with rustc.

use std::collections::BTreeSet;

/// How reading one mailbox went in one check.
///
/// Declared from least to most serious, and that order is the precedence: when several apply to
/// the same mailbox in the same check, the most serious is kept, whatever order they happened in.
/// The access failures are in the order the steps run, because a failure at one step means every
/// later step never ran: nothing at all was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Outcome {
    /// Every step worked, every message had a UID, nothing was skipped.
    Complete,
    /// Every step worked and every message read was identified, but messages were skipped by the
    /// read limits (older than the newest 1,000, or over 10 MB or with no size). The trap-mail
    /// tests the mailbox serves are then can't tell, unless they have evidence (T33).
    Truncated,
    /// Some messages came back without a UID, so they could not be identified and were not stored.
    MissingUids,
    /// A fetch failed, or did not return every message asked for.
    FetchFailed,
    /// The search for messages failed.
    SearchFailed,
    /// The mailbox opened but gave no UIDVALIDITY, so no message in it can be identified.
    NoUidValidity,
    /// The mailbox (folder) could not be opened.
    OpenFailed,
    /// The server refused the login.
    LoginFailed,
    /// No connection: TCP, TLS or the server greeting failed.
    ConnectFailed,
}

impl Outcome {
    pub const ALL: [Outcome; 9] = [
        Outcome::Complete,
        Outcome::Truncated,
        Outcome::MissingUids,
        Outcome::FetchFailed,
        Outcome::SearchFailed,
        Outcome::NoUidValidity,
        Outcome::OpenFailed,
        Outcome::LoginFailed,
        Outcome::ConnectFailed,
    ];

    /// The name stored in the database. Never change one: old records hold it.
    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::Complete => "complete",
            Outcome::Truncated => "truncated",
            Outcome::MissingUids => "missing-uids",
            Outcome::FetchFailed => "fetch-failed",
            Outcome::SearchFailed => "search-failed",
            Outcome::NoUidValidity => "no-uidvalidity",
            Outcome::OpenFailed => "open-failed",
            Outcome::LoginFailed => "login-failed",
            Outcome::ConnectFailed => "connect-failed",
        }
    }

    /// The outcome a stored name stands for. None for a name this version does not know.
    pub fn parse(s: &str) -> Option<Outcome> {
        Outcome::ALL.into_iter().find(|o| o.as_str() == s)
    }
}

/// The facts about reading one mailbox in one check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailboxReport {
    /// See `account_key`
    pub account_key: String,
    pub folder: String,
    /// None: this mailbox holds trap mail for every test of the run (the usual set-up).
    /// Some(token): it holds trap mail for that test only (lab mode, one mailbox per address).
    pub serves_token: Option<String>,
    pub outcome: Outcome,
    pub uid_validity: Option<u32>,
    /// Messages read and identified
    pub messages_read: u32,
    /// Messages left out because only the newest 1,000 are read
    pub skipped_old: u32,
    /// Messages left out for being over 10 MB, or for giving no size
    pub skipped_large: u32,
    /// Messages that came back without a UID and were not stored
    pub missing_uids: u32,
    /// Tokens found in the messages that could not be identified
    pub unidentified_tokens: BTreeSet<String>,
    /// An unidentified message could not be read, so which tokens it carried is unknown
    pub unidentified_tokens_unknown: bool,
}

impl MailboxReport {
    pub fn new(account_key: String, folder: &str, serves_token: Option<String>) -> MailboxReport {
        MailboxReport {
            account_key,
            folder: folder.to_string(),
            serves_token,
            outcome: Outcome::Complete,
            uid_validity: None,
            messages_read: 0,
            skipped_old: 0,
            skipped_large: 0,
            missing_uids: 0,
            unidentified_tokens: BTreeSet::new(),
            unidentified_tokens_unknown: false,
        }
    }

    /// Records an outcome. A less serious one never replaces a more serious one.
    pub fn record(&mut self, outcome: Outcome) {
        self.outcome = self.outcome.max(outcome);
    }
}

/// FNV-1a, 64-bit, with the published constants. Written out here so its output can never
/// change with a Rust version or a library: stored keys must stay comparable forever.
pub fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// A stable, pseudonymous name for a mailbox account: FNV-1a 64-bit of `host:port/login` (host
/// lowercased), as 16 hexadecimal characters. It keeps the login out of every evidence row and
/// tells accounts apart, so two mailboxes that hand out the same UIDs never merge. It is not
/// anonymisation and not a security boundary: FNV is not a cryptographic hash, and anyone who
/// knows the login can compute the same key. No password is ever part of it.
pub fn account_key(host: &str, port: u16, login: &str) -> String {
    format!("{:016x}", fnv1a64(format!("{}:{port}/{login}", host.to_ascii_lowercase()).as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fnv_matches_the_published_test_values() {
        assert_eq!(fnv1a64(b""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(fnv1a64(b"a"), 0xaf63_dc4c_8601_ec8c);
        assert_eq!(fnv1a64(b"foobar"), 0x8594_4171_f739_67e8);
    }

    #[test]
    fn account_key_is_fixed() {
        let key = account_key("IMAP.Example.org", 993, "trap@example.org");
        assert_eq!(key, account_key("imap.example.org", 993, "trap@example.org"), "host case does not matter");
        assert_eq!(key, format!("{:016x}", fnv1a64(b"imap.example.org:993/trap@example.org")));
        assert_eq!(key.len(), 16);
        assert!(!key.contains("trap"), "the login is not stored in the key");
        assert_ne!(key, account_key("imap.example.org", 143, "trap@example.org"), "the port matters");
        assert_ne!(key, account_key("imap.example.org", 993, "trap+ind00000001@example.org"), "each lab mailbox is its own account");
    }

    #[test]
    fn a_less_serious_outcome_never_replaces_a_more_serious_one() {
        // Every pair, in both orders: the result is the same, and it is the more serious one.
        for a in Outcome::ALL {
            for b in Outcome::ALL {
                let mut first = MailboxReport::new("k".into(), "INBOX", None);
                first.record(a);
                first.record(b);
                let mut second = MailboxReport::new("k".into(), "INBOX", None);
                second.record(b);
                second.record(a);
                assert_eq!(first.outcome, second.outcome, "{a:?} and {b:?}");
                assert_eq!(first.outcome, a.max(b));
            }
        }
        let mut r = MailboxReport::new("k".into(), "INBOX", None);
        r.record(Outcome::MissingUids);
        r.record(Outcome::Truncated);
        r.record(Outcome::Complete);
        assert_eq!(r.outcome, Outcome::MissingUids);
    }

    #[test]
    fn precedence_runs_from_complete_to_no_connection() {
        let order = Outcome::ALL;
        for pair in order.windows(2) {
            assert!(pair[0] < pair[1], "{:?} must be less serious than {:?}", pair[0], pair[1]);
        }
        assert_eq!(order[0], Outcome::Complete);
        assert_eq!(order[8], Outcome::ConnectFailed);
    }

    #[test]
    fn stored_names_round_trip_and_unknown_names_are_not_guessed() {
        for o in Outcome::ALL {
            assert_eq!(Outcome::parse(o.as_str()), Some(o));
        }
        assert_eq!(Outcome::parse("COMPLETE"), None);
        assert_eq!(Outcome::parse(""), None);
        assert_eq!(Outcome::parse("partial"), None);
    }
}
