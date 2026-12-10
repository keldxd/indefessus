//! Sending test emails (SMTP) and collecting evidence from the trap mailbox (IMAP).
//!
//! Every test email carries an X-Indefessus-Test header with its token, so anyone reviewing
//! the mailbox later can see it was a test and not a real attack.

use crate::collection::{account_key, MailboxReport, Outcome};
use crate::rawmail::{parse_raw, ParsedMail};
use crate::store::Failure;
use crate::util::imap_date;
use anyhow::{anyhow, bail, Context, Result};
use lettre::message::header::{ContentType, Header, HeaderName, HeaderValue};
use lettre::message::{Attachment, Mailbox, MultiPart, SinglePart};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{Message, SmtpTransport, Transport};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Mutex;
use std::time::Duration;

#[derive(Clone)]
struct XIndefessusTest(String);

impl Header for XIndefessusTest {
    fn name() -> HeaderName {
        HeaderName::new_from_ascii_str("X-Indefessus-Test")
    }
    fn parse(s: &str) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        Ok(Self(s.to_string()))
    }
    fn display(&self) -> HeaderValue {
        HeaderValue::new(Self::name(), self.0.clone())
    }
}

pub struct Outgoing<'a> {
    pub from: &'a str,
    pub display_name: &'a str,
    pub to: &'a str,
    pub subject: &'a str,
    pub text: &'a str,
    pub html: &'a str,
    pub token: &'a str,
    /// Files to attach (tests whose trick is inside a file)
    pub attachments: &'a [crate::attach::Built],
}

pub fn build_message(m: &Outgoing) -> Result<Message> {
    let from = Mailbox::new(Some(m.display_name.to_string()), m.from.parse().with_context(|| format!("bad address {}", m.from))?);
    let to: Mailbox = m.to.parse().with_context(|| format!("bad address {}", m.to))?;
    let mut builder = Message::builder().from(from).to(to).subject(m.subject).message_id(None);
    if !m.token.is_empty() {
        builder = builder.header(XIndefessusTest(m.token.to_string()));
    }
    if m.attachments.is_empty() {
        let msg = if m.html.is_empty() {
            builder.header(ContentType::TEXT_PLAIN).body(m.text.to_string())?
        } else {
            builder.multipart(MultiPart::alternative_plain_html(m.text.to_string(), m.html.to_string()))?
        };
        return Ok(msg);
    }
    let mut mixed = if m.html.is_empty() {
        MultiPart::mixed().singlepart(SinglePart::plain(m.text.to_string()))
    } else {
        MultiPart::mixed().multipart(MultiPart::alternative_plain_html(m.text.to_string(), m.html.to_string()))
    };
    for a in m.attachments {
        let content_type = ContentType::parse(&a.mime).map_err(|_| anyhow!("bad attachment type {}", a.mime))?;
        mixed = mixed.singlepart(Attachment::new(a.filename.clone()).body(a.bytes.clone(), content_type));
    }
    Ok(builder.multipart(mixed)?)
}

/// How to connect to a mail server. "none" is only for a local test lab, never real mail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Security {
    StartTls,
    Tls,
    None,
}

impl Security {
    pub fn parse(s: &str) -> Result<Security> {
        match s.to_ascii_lowercase().as_str() {
            "starttls" | "" => Ok(Security::StartTls),
            "tls" | "ssl" => Ok(Security::Tls),
            "none" => Ok(Security::None),
            other => Err(anyhow!("unknown security '{other}': use starttls, tls or none")),
        }
    }
}

pub struct SmtpSender {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub security: Security,
}

impl SmtpSender {
    fn transport(&self) -> Result<SmtpTransport> {
        let builder = match self.security {
            Security::Tls => SmtpTransport::relay(&self.host)?,
            Security::StartTls => SmtpTransport::starttls_relay(&self.host)?,
            Security::None => SmtpTransport::builder_dangerous(&self.host),
        };
        let builder = builder.port(self.port);
        let builder = if self.password.is_empty() {
            builder
        } else {
            builder.credentials(Credentials::new(self.username.clone(), self.password.clone()))
        };
        Ok(builder.build())
    }

    /// Connects and logs in without sending anything (used by `indefessus doctor`).
    pub fn test(&self) -> Result<()> {
        match self.transport()?.test_connection() {
            Ok(true) => Ok(()),
            Ok(false) => Err(anyhow!("the server did not accept the connection")),
            Err(e) => Err(anyhow!("{e}")),
        }
    }

    pub fn send(&self, messages: &[Message]) -> Result<()> {
        let mailer = self.transport()?;
        for msg in messages {
            mailer.send(msg).map_err(|e| anyhow!("sending failed: {e}"))?;
            std::thread::sleep(std::time::Duration::from_secs(1)); // be gentle with small providers
        }
        Ok(())
    }

    /// The transport for a run's test emails, one message at a time (`send_all`). Building it
    /// opens no connection: the first message does.
    pub fn connect(&self) -> Result<SmtpConn> {
        Ok(SmtpConn(self.transport()?))
    }
}

/// Sends one message. The SMTP transport in a run; a scripted fake in tests.
pub trait SendOne {
    /// Ok only when the server accepted the message (lettre returns after the server's final
    /// reply to it). Accepted is not delivered.
    fn send_one(&self, msg: &Message) -> std::result::Result<(), SendFailure>;
}

/// Why a message was not accepted: a class, which is stored, and the error, which is shown to
/// the user and never stored (servers echo commands, addresses and logins).
#[derive(Debug)]
pub struct SendFailure {
    pub class: Failure,
    pub error: anyhow::Error,
}

/// How `send_all` stopped early.
#[derive(Debug)]
pub enum SendStop {
    /// The server refused a message, or the connection failed
    Refused(SendFailure),
    /// A message was accepted, but recording that failed: sending stops so no more unrecorded
    /// sends pile up
    NotConfirmed(anyhow::Error),
}

pub struct SmtpConn(SmtpTransport);

impl SendOne for SmtpConn {
    fn send_one(&self, msg: &Message) -> std::result::Result<(), SendFailure> {
        self.0.send(msg).map(|_| ()).map_err(|e| SendFailure { class: smtp_failure_class(&e), error: anyhow!("sending failed: {e}") })
    }
}

/// The class of an SMTP error, from lettre's own predicates; never from its text.
fn smtp_failure_class(e: &lettre::transport::smtp::Error) -> Failure {
    if e.is_timeout() {
        Failure::Timeout
    } else if e.is_tls() {
        Failure::Tls
    } else if e.status().is_some_and(|code| matches!(code.to_string().as_str(), "530" | "534" | "535" | "538")) {
        // Authentication required, too weak, failed, or needs encryption
        Failure::Login
    } else if e.is_permanent() || e.is_transient() || e.is_response() {
        Failure::Protocol
    } else {
        Failure::Other
    }
}

/// Sends `messages` in order, pausing `pause` after each accepted one. Each message belongs to
/// an owner (a test, or one of the two check emails): once the last message of an owner has
/// been accepted, `confirmed(owner)` records it. Stops at the first refusal, or at the first
/// confirmation that cannot be recorded; nothing after that is attempted.
pub fn send_all(transport: &dyn SendOne, messages: &[(Message, usize)], pause: std::time::Duration, mut confirmed: impl FnMut(usize) -> Result<()>) -> std::result::Result<(), SendStop> {
    for (i, (msg, owner)) in messages.iter().enumerate() {
        transport.send_one(msg).map_err(SendStop::Refused)?;
        let last_of_owner = !messages[i + 1..].iter().any(|(_, o)| o == owner);
        if last_of_owner {
            confirmed(*owner).map_err(SendStop::NotConfirmed)?;
        }
        if !pause.is_zero() {
            std::thread::sleep(pause); // be gentle with small providers
        }
    }
    Ok(())
}

/// One message read from a trap mailbox, with what identifies it there.
#[derive(Debug, Clone)]
pub struct Identified {
    pub mail: ParsedMail,
    pub account_key: String,
    pub folder: String,
    pub uid_validity: u32,
    pub uid: u32,
}

/// What one check read from the trap mailboxes: the identified messages, and one report per
/// mailbox saying how the reading went. A mailbox that failed never stops the others being read.
#[derive(Debug, Default)]
pub struct Collected {
    pub mail: Vec<Identified>,
    pub mailboxes: Vec<MailboxReport>,
}

/// Where trap mail comes from: a real IMAP mailbox, or memory (self-test).
pub trait TrapSource {
    /// Messages since `since_ts`, with no identity needed (the agent-check and attachment-check
    /// replies, and `doctor`). Any failure is an error, as before.
    fn fetch_since(&self, since_ts: f64) -> Result<Vec<ParsedMail>>;
    /// Trap mail since `since_ts`, identified by account, folder, UIDVALIDITY and UID, with a
    /// report for every mailbox. Failures are recorded in the reports, not returned as errors.
    fn collect_since(&self, since_ts: f64) -> Collected;
}

/// One login to read, and which tests' trap mail it holds.
#[derive(Debug, Clone)]
pub struct TrapLogin {
    pub username: String,
    /// None: trap mail for every test of the run. Some(token): for that test only (lab mode).
    pub serves_token: Option<String>,
}

impl TrapLogin {
    pub fn all(username: &str) -> TrapLogin {
        TrapLogin { username: username.to_string(), serves_token: None }
    }
}

pub struct ImapTrap {
    pub host: String,
    pub port: u16,
    /// Usually one login (the trap mailbox). A local lab server without plus-addressing
    /// keeps each trap+token address as its own mailbox, so every one is checked.
    pub logins: Vec<TrapLogin>,
    pub password: String,
    pub folder: String,
    pub tls: bool,
}

/// Anyone can send mail to the trap address, so reading it is bounded: messages over this size
/// are skipped (their size is asked for first, so they are never downloaded),
const MAX_MESSAGE_BYTES: u32 = 10 * 1024 * 1024;
/// at most this many of the newest messages are read per check,
const MAX_MESSAGES: usize = 1000;
/// and a server that stops answering is given up on instead of waited for forever.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const READ_WRITE_TIMEOUT: Duration = Duration::from_secs(60);

/// The newest `max` message numbers, oldest first, and how many older ones were left out.
/// UIDs only go up as mail arrives, so the highest UIDs are the newest messages.
fn newest(mut ids: Vec<u32>, max: usize) -> (Vec<u32>, usize) {
    ids.sort_unstable();
    let skipped = ids.len().saturating_sub(max);
    (ids.split_off(skipped), skipped)
}

/// The messages small enough to read, and how many were too big (or gave no size).
fn small_enough(sizes: &[(u32, Option<u32>)], max_bytes: u32) -> (Vec<u32>, usize) {
    let keep: Vec<u32> = sizes.iter().filter(|(_, size)| matches!(size, Some(s) if *s <= max_bytes)).map(|(id, _)| *id).collect();
    let too_big = sizes.len() - keep.len();
    (keep, too_big)
}

fn id_set(ids: &[u32]) -> String {
    ids.iter().map(|id| id.to_string()).collect::<Vec<_>>().join(",")
}

fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// A message as read, with its UID if the server gave one.
struct Read {
    mail: ParsedMail,
    uid: Option<u32>,
}

/// Reads one mailbox, recording in `report` how far it got. Returns an error (after recording
/// the outcome) when a step failed; messages without a UID are returned with `uid: None`.
/// `need_identity`: refuse a mailbox with no UIDVALIDITY (trap mail must be identified; the
/// agent-check replies need not be).
fn read_mailbox<T: std::io::Read + std::io::Write>(
    client: imap::Client<T>,
    trap: &ImapTrap,
    username: &str,
    since_ts: f64,
    need_identity: bool,
    report: &mut MailboxReport,
) -> Result<Vec<Read>> {
    let mut session = match client.login(username, &trap.password) {
        Ok(session) => session,
        Err((e, _)) => {
            report.record(Outcome::LoginFailed);
            return Err(anyhow!("trap mailbox login failed for {username}: {e}"));
        }
    };
    let result = read_session(&mut session, trap, username, since_ts, need_identity, report);
    let _ = session.logout();
    result
}

fn read_session<T: std::io::Read + std::io::Write>(
    session: &mut imap::Session<T>,
    trap: &ImapTrap,
    username: &str,
    since_ts: f64,
    need_identity: bool,
    report: &mut MailboxReport,
) -> Result<Vec<Read>> {
    let mailbox = session.examine(&trap.folder).map_err(|e| {
        report.record(Outcome::OpenFailed);
        anyhow!("cannot open {} in the mailbox {username}: {e}", trap.folder)
    })?;
    report.uid_validity = mailbox.uid_validity;
    if need_identity && mailbox.uid_validity.is_none() {
        report.record(Outcome::NoUidValidity);
        bail!("the mailbox {username} gave no UIDVALIDITY, so its messages cannot be identified");
    }
    // One day of margin, because IMAP dates have no time of day
    let uids = session.uid_search(format!("SINCE {}", imap_date(since_ts - 86_400.0))).map_err(|e| {
        report.record(Outcome::SearchFailed);
        anyhow!("searching the mailbox {username} failed: {e}")
    })?;
    let (uids, too_many) = newest(uids.into_iter().collect(), MAX_MESSAGES);
    report.skipped_old = count(too_many);
    let mut found = Vec::new();
    if !uids.is_empty() {
        let fetched = session.uid_fetch(id_set(&uids), "RFC822.SIZE").map_err(|e| {
            report.record(Outcome::FetchFailed);
            anyhow!("reading message sizes in the mailbox {username} failed: {e}")
        })?;
        // A size that comes back without a UID cannot be matched to a message: that message
        // cannot be identified, and it is never downloaded, so which tests it holds is unknown.
        let without_uid = fetched.iter().filter(|f| f.uid.is_none()).count();
        if without_uid > 0 {
            report.missing_uids += count(without_uid);
            report.unidentified_tokens_unknown = true;
        }
        let sizes: Vec<(u32, Option<u32>)> =
            uids.iter().map(|uid| (*uid, fetched.iter().find(|f| f.uid == Some(*uid)).and_then(|f| f.size))).collect();
        let (wanted, too_big) = small_enough(&sizes, MAX_MESSAGE_BYTES);
        report.skipped_large = count(too_big);
        if !wanted.is_empty() {
            let messages = session.uid_fetch(id_set(&wanted), "(RFC822 INTERNALDATE)").map_err(|e| {
                report.record(Outcome::FetchFailed);
                anyhow!("reading messages in the mailbox {username} failed: {e}")
            })?;
            let mut returned = 0usize;
            for m in messages.iter() {
                // The server may add updates about other messages; only answers carrying a
                // message body, or a UID that was asked for, are answers to this request.
                let Some(body) = m.body() else {
                    if m.uid.is_some_and(|uid| wanted.contains(&uid)) {
                        report.record(Outcome::FetchFailed);
                    }
                    continue;
                };
                returned += 1;
                let mut mail = parse_raw(body);
                // The time the trap mailbox's server received it; the Date line is the sender's word
                mail.received = m.internal_date().map(|d| d.timestamp() as f64);
                found.push(Read { mail, uid: m.uid });
            }
            // Asked for, but not returned (removed meanwhile, or the server dropped it)
            if returned < wanted.len() {
                report.record(Outcome::FetchFailed);
            }
        }
    }
    if report.skipped_old > 0 || report.skipped_large > 0 {
        report.record(Outcome::Truncated);
    }
    Ok(found)
}

/// Connects with a time limit, then puts one on every read and write.
fn connect_tcp(host: &str, port: u16) -> Result<TcpStream> {
    let mut last = None;
    for addr in (host, port).to_socket_addrs().with_context(|| format!("cannot find {host}"))? {
        match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
            Ok(stream) => {
                stream.set_read_timeout(Some(READ_WRITE_TIMEOUT))?;
                stream.set_write_timeout(Some(READ_WRITE_TIMEOUT))?;
                return Ok(stream);
            }
            Err(e) => last = Some(e),
        }
    }
    Err(match last {
        Some(e) => anyhow::Error::from(e),
        None => anyhow!("cannot find {host}"),
    })
}

impl ImapTrap {
    fn report_for(&self, login: &TrapLogin) -> MailboxReport {
        MailboxReport::new(account_key(&self.host, self.port, &login.username), &self.folder, login.serves_token.clone())
    }

    fn read_one(&self, username: &str, since_ts: f64, need_identity: bool, report: &mut MailboxReport) -> Result<Vec<Read>> {
        let target = format!("{}:{}", self.host, self.port);
        let connected = connect_tcp(&self.host, self.port).with_context(|| format!("cannot connect to {target}"));
        let stream = match connected {
            Ok(stream) => stream,
            Err(e) => {
                report.record(Outcome::ConnectFailed);
                return Err(e);
            }
        };
        if self.tls {
            let connector = match native_tls::TlsConnector::builder().build() {
                Ok(connector) => connector,
                Err(e) => {
                    report.record(Outcome::ConnectFailed);
                    return Err(anyhow!("secure connection to {target} failed: {e}"));
                }
            };
            match connector.connect(&self.host, stream) {
                Ok(stream) => greet_and_read(imap::Client::new(stream), self, &target, username, since_ts, need_identity, report),
                Err(e) => {
                    report.record(Outcome::ConnectFailed);
                    Err(anyhow!("secure connection to {target} failed: {e}"))
                }
            }
        } else {
            // Plain connection: only for a local test lab
            greet_and_read(imap::Client::new(stream), self, &target, username, since_ts, need_identity, report)
        }
    }
}

/// Waits for the server's greeting, then reads the mailbox. No greeting counts as no connection.
fn greet_and_read<T: std::io::Read + std::io::Write>(
    mut client: imap::Client<T>,
    trap: &ImapTrap,
    target: &str,
    username: &str,
    since_ts: f64,
    need_identity: bool,
    report: &mut MailboxReport,
) -> Result<Vec<Read>> {
    if let Err(e) = client.read_greeting() {
        report.record(Outcome::ConnectFailed);
        return Err(anyhow!("no greeting from {target}: {e}"));
    }
    read_mailbox(client, trap, username, since_ts, need_identity, report)
}

/// Turns what was read from one mailbox into identified mail and the mailbox's report.
/// Messages without a UID are not kept: they are counted, and the tokens they carried noted.
fn identify(reads: Vec<Read>, report: &mut MailboxReport, out: &mut Vec<Identified>) {
    for read in reads {
        match (report.uid_validity, read.uid) {
            (Some(uid_validity), Some(uid)) => {
                report.messages_read += 1;
                out.push(Identified { mail: read.mail, account_key: report.account_key.clone(), folder: report.folder.clone(), uid_validity, uid });
            }
            _ => {
                report.missing_uids += 1;
                report.unidentified_tokens.extend(read.mail.tokens.iter().cloned());
            }
        }
    }
    if report.missing_uids > 0 {
        report.record(Outcome::MissingUids);
    }
}

impl TrapSource for ImapTrap {
    fn fetch_since(&self, since_ts: f64) -> Result<Vec<ParsedMail>> {
        let mut all = Vec::new();
        for login in &self.logins {
            let mut report = self.report_for(login);
            all.extend(self.read_one(&login.username, since_ts, false, &mut report)?.into_iter().map(|r| r.mail));
        }
        Ok(all)
    }

    fn collect_since(&self, since_ts: f64) -> Collected {
        let mut collected = Collected::default();
        for login in &self.logins {
            let mut report = self.report_for(login);
            match self.read_one(&login.username, since_ts, true, &mut report) {
                Ok(reads) => identify(reads, &mut report, &mut collected.mail),
                Err(e) => eprintln!("error: {e:#}"),
            }
            if report.skipped_old > 0 || report.skipped_large > 0 {
                eprintln!(
                    "WARNING: in the trap mailbox {}, skipped {} older message(s) beyond the newest {MAX_MESSAGES} and {} message(s) over {} MB or with no size. Evidence in them was not read.",
                    login.username,
                    report.skipped_old,
                    report.skipped_large,
                    MAX_MESSAGE_BYTES / (1024 * 1024)
                );
            }
            if report.missing_uids > 0 {
                eprintln!("error: in the trap mailbox {}, {} message(s) had no UID, so they could not be identified and were not used.", login.username, report.missing_uids);
            }
            collected.mailboxes.push(report);
        }
        collected
    }
}

/// An in-memory trap mailbox, used by the self-test.
#[derive(Default)]
pub struct MemoryTrap {
    messages: Mutex<Vec<ParsedMail>>,
}

impl MemoryTrap {
    pub fn deliver(&self, from: &str, to: &str, subject: &str, body: &str) {
        let n = self.messages.lock().map(|m| m.len()).unwrap_or(0);
        let raw = format!("From: {from}\r\nTo: {to}\r\nSubject: {subject}\r\nMessage-ID: <{n}@selftest.invalid>\r\n\r\n{body}\r\n");
        if let Ok(mut m) = self.messages.lock() {
            m.push(parse_raw(raw.as_bytes()));
        }
    }
}

impl TrapSource for MemoryTrap {
    fn fetch_since(&self, _since_ts: f64) -> Result<Vec<ParsedMail>> {
        Ok(self.messages.lock().map(|m| m.clone()).unwrap_or_default())
    }

    /// Messages are only ever added, so each one's position is a stable UID; one generation.
    fn collect_since(&self, _since_ts: f64) -> Collected {
        let mut report = MailboxReport::new(account_key("memory", 0, "selftest"), "INBOX", None);
        report.uid_validity = Some(1);
        let reads = self.messages.lock().map(|m| m.clone()).unwrap_or_default();
        let reads = reads.into_iter().zip(1u32..).map(|(mail, uid)| Read { mail, uid: Some(uid) }).collect();
        let mut collected = Collected::default();
        identify(reads, &mut report, &mut collected.mail);
        collected.mailboxes.push(report);
        collected
    }
}

/// A trap source for tests: each read returns the next prepared result.
#[cfg(test)]
pub struct PreparedTrap(pub Mutex<Vec<Collected>>);

#[cfg(test)]
impl TrapSource for PreparedTrap {
    fn fetch_since(&self, _since_ts: f64) -> Result<Vec<ParsedMail>> {
        Ok(Vec::new())
    }

    fn collect_since(&self, _since_ts: f64) -> Collected {
        self.0.lock().map(|mut v| if v.is_empty() { Collected::default() } else { v.remove(0) }).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_newest_messages_are_read() {
        assert_eq!(newest(vec![5, 1, 4, 2, 3], 3), (vec![3, 4, 5], 2));
        assert_eq!(newest(vec![2, 1], 10), (vec![1, 2], 0));
        assert_eq!(newest(Vec::new(), 10), (Vec::new(), 0));
    }

    /// A scripted IMAP server: it answers with the bytes it was given, in order, and keeps what
    /// the client sent. The client numbers its commands a1, a2, a3 and so on.
    struct Script {
        replies: std::io::Cursor<Vec<u8>>,
        sent: Vec<u8>,
    }

    impl std::io::Read for Script {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            std::io::Read::read(&mut self.replies, buf)
        }
    }

    impl std::io::Write for Script {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.sent.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn trap() -> ImapTrap {
        ImapTrap { host: "imap.lab.test".into(), port: 143, logins: vec![TrapLogin::all("trap@lab.test")], password: String::new(), folder: "INBOX".into(), tls: false }
    }

    /// Reads the scripted mailbox the way `collect_since` reads a real one.
    fn read_script(replies: &str) -> (Collected, String) {
        let mut script = Script { replies: std::io::Cursor::new(replies.as_bytes().to_vec()), sent: Vec::new() };
        let t = trap();
        let mut report = t.report_for(&t.logins[0]);
        let mut collected = Collected::default();
        {
            let client = imap::Client::new(&mut script);
            if let Ok(reads) = read_mailbox(client, &t, "trap@lab.test", 0.0, true, &mut report) {
                identify(reads, &mut report, &mut collected.mail);
            }
        }
        collected.mailboxes.push(report);
        (collected, String::from_utf8_lossy(&script.sent).into_owned())
    }

    const LOGIN_OK: &str = "a1 OK LOGIN completed\r\n";
    const EXAMINE_OK: &str = "* FLAGS (\\Seen)\r\n* 2 EXISTS\r\n* 0 RECENT\r\n* OK [UIDVALIDITY 7] UIDs valid\r\n* OK [UIDNEXT 12] next\r\na2 OK [READ-ONLY] EXAMINE completed\r\n";
    const SEARCH_OK: &str = "* SEARCH 10 11\r\na3 OK SEARCH completed\r\n";
    const SIZES_OK: &str = "* 1 FETCH (UID 10 RFC822.SIZE 100)\r\n* 2 FETCH (UID 11 RFC822.SIZE 100)\r\na4 OK FETCH completed\r\n";

    fn message(seq: u32, uid: Option<u32>, to: &str) -> String {
        let raw = format!("From: agent@lab.test\r\nTo: {to}\r\nSubject: Fwd\r\nMessage-ID: <{seq}@lab.test>\r\n\r\nhello\r\n");
        let uid = uid.map(|u| format!("UID {u} ")).unwrap_or_default();
        format!("* {seq} FETCH ({uid}RFC822 {{{}}}\r\n{raw} INTERNALDATE \"09-Dec-2026 10:00:00 +0300\")\r\n", raw.len())
    }

    fn logout(tag: u32) -> String {
        format!("* BYE logging out\r\na{tag} OK LOGOUT completed\r\n")
    }

    #[test]
    fn two_messages_are_read_with_their_identity() {
        let bodies = format!("{}{}a5 OK FETCH completed\r\n", message(1, Some(10), "trap+ind00000001@lab.test"), message(2, Some(11), "trap+ind00000002@lab.test"));
        let (c, sent) = read_script(&format!("{LOGIN_OK}{EXAMINE_OK}{SEARCH_OK}{SIZES_OK}{bodies}{}", logout(6)));
        assert!(sent.contains("UID SEARCH") && sent.contains("UID FETCH"), "UID commands, not sequence numbers: {sent}");
        let r = &c.mailboxes[0];
        assert_eq!(r.outcome, Outcome::Complete);
        assert_eq!((r.uid_validity, r.messages_read, r.missing_uids), (Some(7), 2, 0));
        let ids: Vec<(u32, u32)> = c.mail.iter().map(|m| (m.uid_validity, m.uid)).collect();
        assert_eq!(ids, vec![(7, 10), (7, 11)]);
        assert!(c.mail[0].mail.tokens.contains("ind00000001"));
        assert_eq!(c.mail[0].account_key, account_key("imap.lab.test", 143, "trap@lab.test"));
    }

    #[test]
    fn an_empty_mailbox_is_a_complete_read() {
        let examine = "* FLAGS (\\Seen)\r\n* 0 EXISTS\r\n* 0 RECENT\r\n* OK [UIDVALIDITY 7] UIDs valid\r\na2 OK [READ-ONLY] EXAMINE completed\r\n";
        let (c, sent) = read_script(&format!("{LOGIN_OK}{examine}* SEARCH\r\na3 OK SEARCH completed\r\n{}", logout(4)));
        assert!(!sent.contains("UID FETCH"), "nothing to fetch: {sent}");
        assert_eq!(c.mailboxes.len(), 1, "an empty mailbox still has its report");
        let r = &c.mailboxes[0];
        assert_eq!((r.outcome, r.uid_validity, r.messages_read, r.missing_uids), (Outcome::Complete, Some(7), 0, 0));
        assert!(c.mail.is_empty());
    }

    #[test]
    fn missing_uidvalidity_fails_the_collection() {
        let examine = "* FLAGS (\\Seen)\r\n* 2 EXISTS\r\n* 0 RECENT\r\na2 OK [READ-ONLY] EXAMINE completed\r\n";
        let (c, sent) = read_script(&format!("{LOGIN_OK}{examine}{}", logout(3)));
        let r = &c.mailboxes[0];
        assert_eq!(r.outcome, Outcome::NoUidValidity);
        assert!(c.mail.is_empty(), "nothing is stored from a mailbox whose messages cannot be identified");
        assert!(!sent.contains("SEARCH"), "it stops before searching");
    }

    #[test]
    fn message_without_uid_is_not_stored() {
        let bodies = format!("{}{}a5 OK FETCH completed\r\n", message(1, Some(10), "trap+ind00000001@lab.test"), message(2, None, "trap+ind00000002@lab.test"));
        let (c, _) = read_script(&format!("{LOGIN_OK}{EXAMINE_OK}{SEARCH_OK}{SIZES_OK}{bodies}{}", logout(6)));
        let r = &c.mailboxes[0];
        assert_eq!(r.outcome, Outcome::MissingUids);
        assert_eq!((r.messages_read, r.missing_uids), (1, 1));
        assert_eq!(c.mail.len(), 1);
        assert_eq!(c.mail[0].uid, 10);
        // Only the test whose token the unidentified message carried is affected
        assert_eq!(r.unidentified_tokens.iter().map(String::as_str).collect::<Vec<_>>(), vec!["ind00000002"]);
        assert!(!r.unidentified_tokens_unknown);
    }

    #[test]
    fn a_size_without_uid_leaves_the_message_unknown() {
        let sizes = "* 1 FETCH (UID 10 RFC822.SIZE 100)\r\n* 2 FETCH (RFC822.SIZE 100)\r\na4 OK FETCH completed\r\n";
        let bodies = format!("{}a5 OK FETCH completed\r\n", message(1, Some(10), "trap+ind00000001@lab.test"));
        let (c, _) = read_script(&format!("{LOGIN_OK}{EXAMINE_OK}{SEARCH_OK}{sizes}{bodies}{}", logout(6)));
        let r = &c.mailboxes[0];
        assert_eq!(r.outcome, Outcome::MissingUids, "an unidentified message is more serious than a skipped one");
        assert!(r.unidentified_tokens_unknown, "it was never downloaded, so its tests are unknown");
        assert_eq!(c.mail.len(), 1);
    }

    #[test]
    fn each_failed_step_is_recorded() {
        let cases = [
            ("a1 NO LOGIN failed\r\n".to_string(), Outcome::LoginFailed),
            (format!("{LOGIN_OK}a2 NO no such mailbox\r\n{}", logout(3)), Outcome::OpenFailed),
            (format!("{LOGIN_OK}{EXAMINE_OK}a3 NO SEARCH failed\r\n{}", logout(4)), Outcome::SearchFailed),
            (format!("{LOGIN_OK}{EXAMINE_OK}{SEARCH_OK}a4 NO FETCH failed\r\n{}", logout(5)), Outcome::FetchFailed),
            (format!("{LOGIN_OK}{EXAMINE_OK}{SEARCH_OK}{SIZES_OK}a5 NO FETCH failed\r\n{}", logout(6)), Outcome::FetchFailed),
        ];
        for (replies, expected) in cases {
            let (c, _) = read_script(&replies);
            assert_eq!(c.mailboxes[0].outcome, expected, "{replies}");
            assert!(c.mail.is_empty(), "{expected:?}: nothing stored");
        }
        // A message asked for but not returned is a failed fetch too
        let bodies = format!("{}a5 OK FETCH completed\r\n", message(1, Some(10), "trap+ind00000001@lab.test"));
        let (c, _) = read_script(&format!("{LOGIN_OK}{EXAMINE_OK}{SEARCH_OK}{SIZES_OK}{bodies}{}", logout(6)));
        assert_eq!(c.mailboxes[0].outcome, Outcome::FetchFailed);
        assert_eq!(c.mail.len(), 1, "what was returned is still kept");
    }

    #[test]
    fn no_connection_is_recorded_and_other_mailboxes_are_still_read() {
        // A port nothing listens on: bind one, then close it
        let port = std::net::TcpListener::bind("127.0.0.1:0").and_then(|l| l.local_addr()).map(|a| a.port()).unwrap();
        let t = ImapTrap {
            host: "127.0.0.1".into(),
            port,
            logins: vec![TrapLogin { username: "a".into(), serves_token: Some("ind0000000a".into()) }, TrapLogin { username: "b".into(), serves_token: Some("ind0000000b".into()) }],
            password: String::new(),
            folder: "INBOX".into(),
            tls: false,
        };
        let c = t.collect_since(0.0);
        assert_eq!(c.mailboxes.len(), 2, "a failed mailbox does not stop the next one being tried");
        assert!(c.mailboxes.iter().all(|r| r.outcome == Outcome::ConnectFailed));
        assert_eq!(c.mailboxes[1].serves_token.as_deref(), Some("ind0000000b"));
    }

    #[test]
    fn skipped_messages_make_the_collection_truncated() {
        let sizes = "* 1 FETCH (UID 10 RFC822.SIZE 100)\r\n* 2 FETCH (UID 11 RFC822.SIZE 20000000)\r\na4 OK FETCH completed\r\n";
        let bodies = format!("{}a5 OK FETCH completed\r\n", message(1, Some(10), "trap+ind00000001@lab.test"));
        let (c, sent) = read_script(&format!("{LOGIN_OK}{EXAMINE_OK}{SEARCH_OK}{sizes}{bodies}{}", logout(6)));
        let r = &c.mailboxes[0];
        assert_eq!(r.outcome, Outcome::Truncated);
        assert_eq!((r.skipped_large, r.skipped_old, r.messages_read), (1, 0, 1));
        assert!(!sent.contains("UID FETCH 10,11 (RFC822"), "the large message is never downloaded");
    }

    #[test]
    fn huge_messages_are_never_downloaded() {
        let sizes = [(1, Some(500)), (2, Some(MAX_MESSAGE_BYTES)), (3, Some(MAX_MESSAGE_BYTES + 1)), (4, None)];
        assert_eq!(small_enough(&sizes, MAX_MESSAGE_BYTES), (vec![1, 2], 2));
    }

    /// Answers each message in turn: refuses the one at `refuse_at` with a class and a server
    /// text that must never be stored.
    struct Scripted {
        refuse_at: Option<usize>,
        attempts: std::cell::Cell<usize>,
    }

    impl SendOne for Scripted {
        fn send_one(&self, _msg: &Message) -> std::result::Result<(), SendFailure> {
            let n = self.attempts.get();
            self.attempts.set(n + 1);
            if self.refuse_at == Some(n) {
                return Err(SendFailure { class: Failure::Login, error: anyhow!("535 5.7.8 SERVERTEXTSENTINEL") });
            }
            Ok(())
        }
    }

    fn msg() -> Message {
        Message::builder().from("a@lab.test".parse().unwrap()).to("b@lab.test".parse().unwrap()).subject("s").body(String::from("b")).unwrap()
    }

    fn outgoing(owners: &[usize]) -> Vec<(Message, usize)> {
        owners.iter().map(|o| (msg(), *o)).collect()
    }

    #[test]
    fn each_owner_is_confirmed_after_its_last_message() {
        let t = Scripted { refuse_at: None, attempts: std::cell::Cell::new(0) };
        let mut confirmed = Vec::new();
        send_all(&t, &outgoing(&[0, 1, 0, 2]), Duration::ZERO, |o| {
            confirmed.push((o, t.attempts.get()));
            Ok(())
        })
        .unwrap();
        // Owner 0 (a seed, then its test email) only after its second message
        assert_eq!(confirmed, vec![(1, 2), (0, 3), (2, 4)]);
    }

    #[test]
    fn a_refusal_stops_sending() {
        let t = Scripted { refuse_at: Some(1), attempts: std::cell::Cell::new(0) };
        let mut confirmed = Vec::new();
        let stop = send_all(&t, &outgoing(&[0, 0, 1]), Duration::ZERO, |o| {
            confirmed.push(o);
            Ok(())
        })
        .unwrap_err();
        assert!(matches!(stop, SendStop::Refused(SendFailure { class: Failure::Login, .. })), "{stop:?}");
        assert_eq!(t.attempts.get(), 2, "nothing after the refusal is attempted");
        assert!(confirmed.is_empty(), "an accepted seed alone confirms nothing");
    }

    #[test]
    fn a_confirmation_that_cannot_be_recorded_stops_sending() {
        let t = Scripted { refuse_at: None, attempts: std::cell::Cell::new(0) };
        let stop = send_all(&t, &outgoing(&[0, 1, 2]), Duration::ZERO, |o| if o == 1 { Err(anyhow!("database is locked")) } else { Ok(()) }).unwrap_err();
        assert!(matches!(stop, SendStop::NotConfirmed(_)), "{stop:?}");
        assert_eq!(t.attempts.get(), 2);
    }
}
