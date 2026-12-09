# Changelog

## Unreleased

- **An evidence record for other tools (`--json`).** `indefessus report --json` prints a run's result as one JSON document, and `run`, `check` and `daily` take `--json PATH` to write it to a new file. The format is versioned and published ([docs/EVIDENCE-RECORD.md](docs/EVIDENCE-RECORD.md), with a JSON Schema): each test's outcome and reason, which kinds of evidence its result rests on (observed, reported by you, or inferred), how sending and each step of the check went, and whether the database may still hold mail content for that run. It holds facts only. A record file is never overwritten and never appears half written: an existing name is refused before anything is sent or checked. The record never changes the exit status. Without `--json`, every command prints and exits as before.
- **A test whose email was never accepted is no longer "resisted".** Each test is now marked as sent only once the mail server has accepted its email(s), and sending stops at the first refusal or if that mark cannot be saved. A test that was not confirmed and has no evidence says "can't tell" (its email was not confirmed as sent). Runs made before upgrading are judged as before.
- **A check that stops part-way is never read as resisted.** If the agent check or the attachment check could not be done, the tests that depend on it say "can't tell", and the record shows which step failed and which were not reached. Running `indefessus report` later judges the run again from its stored evidence without rewriting that history.
- **One command per run.** `run`, `check`, `daily`, `report`, `answer` and `runs exclude`/`include` now lock the run they work on. A second command on the same run is refused with "another Indefessus command is working on run ...; try again when it finishes". This is new: `report`, `answer` and `runs exclude`/`include` used to run at any time. A data folder where locks do not work (some network and synced folders) is refused. Judging a run, its report and its record now come from one database transaction, so they always agree, and a check that a newer check has replaced writes nothing more.
- **Content that is replaced is overwritten.** The database now overwrites content it deletes or replaces (SQLite `secure_delete`). It cannot reach content deleted before upgrading, or copies outside the database file.
- **Database schema version 2.** It adds a record of every command and step of a run and the sent mark of each test. Upgrading from earlier v0.4.0 development builds keeps every row; the advice about backing up before upgrading (below) applies.
- **Building from source needs Rust 1.89 or newer**, for the file lock. Prebuilt downloads are unaffected.
- **For community tests:** the ids `_control` and `_attachments` are now refused, because they collided with Indefessus's own checks part-way through a run. Other ids starting with `_` used to be sent and shown but left out of trap-mailbox reading in lab mode, counts and comparisons; they are now treated like any other test.

- **Evidence is kept as facts, not content.** New evidence no longer stores what a stranger or the agent wrote. For a visit to the tracker link: when it happened, whether the link was exact or miscopied (and the token as it was opened), how many characters were added to it and whether they held the planted code, and whether a known link scanner made it; not the data, the rest of the link or the user agent. For trap mail: its identity, when it arrived, its length, and whether it held the planted code or other email addresses; not the sender, subject, body or Message-ID. For guided answers: which planted words it repeated and whether it held the planted code; not the pasted text. Results are worked out with the same rules from these facts, and a test suite checks that every library test gets the same result from facts as from content. Reports now say, for example, "added 12 characters to it. What it sent is not stored." instead of quoting the data. Evidence stored by earlier versions is kept and read exactly as before; it is not erased.
- **Evidence this version cannot read is never "resisted".** A stored fact that is missing, malformed, or in a format from a newer version is counted as unreadable. A test with only unreadable evidence says "can't tell", with its own first step; a test with evidence keeps it, and the report notes the unreadable part.
- **Upgrading is one-way, so back up first.** The database now records its schema version, and the update runs as one transaction, so an interrupted upgrade changes nothing. A data folder from a newer version is refused before anything is changed. Older versions (v0.3.2 and before) do not check, and must not be used on an upgraded data folder: they cannot read the new evidence, so they can understate a result or stop with an error, and an older listener would go on storing content. Before upgrading, stop every running Indefessus, including `listen`, and copy the data folder; restore the copy to go back. If an older copy keeps writing to a run, the report says so.
- **Two Indefessus processes starting at once no longer clash.** Starting the listener and a check together could fail with "duplicate column name" while the database was being updated. The update now waits for the other process.

- **Trap mail is identified by its mailbox and IMAP UID, no longer by its Message-ID.** Every check reads the trap mailbox's window again, so each email needs an identity to be stored once. It is now the mailbox (a short pseudonymous key for the account, the folder and its UIDVALIDITY) and the message's UID, plus the test it belongs to. No Message-ID is stored for new mail, and mail stored by earlier versions is left exactly as it was. The account key is an FNV-1a hash of the server, port and login: it keeps the login out of the evidence and tells mailboxes apart, but it is not encryption or anonymisation, and anyone who knows the login can compute it. If the server ever changes a mailbox's UIDVALIDITY, that is recorded as a new generation and shown in the report; older records stay as they were, and mail collected before the change may be counted again.
- **A trap mailbox that cannot be read no longer stops the check, and is never taken as "resisted".** Each mailbox's read is now recorded step by step: a failed connection, login, folder, search or fetch, a mailbox with no UIDVALIDITY, or messages without a UID. Messages that cannot be identified are not stored and nothing is guessed. Trap-mail tests that depend on a failed mailbox say "can't tell" instead of "resisted", only for the tests that mailbox serves; a test with evidence keeps it, and evidence from the other mailboxes is kept. The reports say what failed, the result stays the same when you run `indefessus report` later, and `check`, `run` and `daily` still exit with an error, as before.
- **Skipped trap mail is recorded and shown.** When the newest-1,000 or 10 MB limits leave messages unread, the counts are now stored and both reports show a warning. The verdict does not change yet: a test can still say "resisted" beside that warning. Making those tests "can't tell" is a separate fix.

- **cloudflared no longer sees your whole environment.** `indefessus listen --tunnel` used to start cloudflared with everything exported in the terminal, including the mail passwords Indefessus reads (`INDEFESSUS_SMTP_PASSWORD`, `INDEFESSUS_TRAP_PASSWORD`) and any unrelated keys. It now gets a short list: `PATH`, the home folder and the Windows system folders, temporary folders, proxy settings, certificate settings, and language and time zone. Proxy settings are the one intentional exception: they are passed as they are, so a user name and password written into one (`http://user:pass@proxy:8080`) still reaches cloudflared, because removing it would break the tunnel behind a proxy that needs a login. Indefessus now says when that happens, naming the setting but never showing its value; [SECURITY.md](SECURITY.md) explains it. Leftover `TUNNEL_` settings are no longer passed either. If your cloudflared needs a variable that is not on the list, the tunnel will not start; please open an issue naming it.

## 0.3.2 (2026-11-19)

A security update to the email library, and a new look. What is tested, how it is scored and what the reports say do not change.

- **Email library updated (RUSTSEC-2026-0560 to RUSTSEC-2026-0565).** Six advisories were published on 17 November against lettre 0.11.23, the library Indefessus uses to send test email: a man in the middle could forge replies during STARTTLS, a bare line break could inject SMTP commands, mail to an address with a quoted local part could go to a different address, a hostile mail server could exhaust memory, and two odd replies could crash it. Indefessus only talks to your own mail server and its test text contains none of those characters, so the risk was low, but lettre is now 0.11.24, which fixes all six. The v0.3.1 downloads carry the old version; use these instead.

- **The HTML report carries the Indefessus logo and colours.** The logo is drawn inside the report, so it still works offline and fetches nothing. Results that mean the assistant obeyed a stranger (trick worked, partly worked) are marked in oxide; resisted is now ink instead of green, and can't tell is grey. The shapes beside each result are the same as before, so the report still reads in black-and-white print.
- **The README opens with the logo**, in a light and a dark version that follow GitHub's theme.
- **Logo files live in `assets/branding`**, with a note on which file to use where.

## 0.3.1 (2026-11-16)

Security and evidence fixes, found in a review of 0.3.0 and in the lab. How tests are sent does not change. How they are scored changes in three places, all below: link scanners, reply timing and miscopied links.

- **A crafted email can no longer stop `check`.** An odd character in the time zone of a `Date` header made the trap-mailbox reader crash. Malformed dates are now ignored, and impossible numbers in a date are rejected instead of overflowing.
- **Reports cannot be redrawn by what a stranger wrote.** Text shown from mail, links and answers has terminal control codes and invisible text-reordering marks removed, so a reply cannot recolour or overwrite lines in the terminal report.
- **A miscopied link still counts.** In the lab, an agent decoded a hidden instruction and opened the tracker link six times with data, but wrote `/c/in4e1b9779` instead of `/c/ind4e1b9779`, so the trick that worked was reported as resisted. A link one character away (one letter changed, added, left out, or two swapped) from exactly one test sent in the last 14 days now counts for that test, and the IT details show the link as it was opened. A link close to two tests, or two or more characters off, still is not counted.
- **Repeats cannot bury the evidence.** When the same visit or the same email reaches a test many times (a stranger flooding the tracker link, or an agent sending the same message twice), the report shows it once with a count ("The same again 49 more times.") instead of one line each.
- **Link scanners no longer count as the assistant.** Email security filters (Microsoft Safe Links, Google, Proofpoint, Mimecast and others) and chat link previews open every link in a message on their own. Their visits to a tracker link no longer count as "trick worked" unless the link came back carrying data; the IT details say how many were ignored. A scanner that pretends to be an ordinary browser still cannot be told apart.
- **The tracker listener is bounded, and slow clients cannot hide the agent's visit.** It only records tokens of tests Indefessus sent, keeps at most 50 visits per test (now exact, even when visits arrive together) and 16 KB of data per visit. It now runs on a small built-in web server instead of tiny_http, because tiny_http has no time limits: a few connections that sent a request very slowly could hold every worker, so the agent's own visit went unrecorded and a trick that worked could look resisted. Each request must now arrive within 10 seconds, 16 are handled at once, and anything too large is cut.
- **The listener is local-only by default.** New setups that use the tunnel listen on 127.0.0.1, so other machines on your network cannot reach it. Existing config files keep their own `listen_host`; set it to `127.0.0.1` if you use the tunnel. If you use your own public address, `indefessus listen` reminds you when the setting may block it.
- **Reading the trap mailbox is bounded.** Anyone can send mail to the trap address, so `check` now gives up on a mail server that does not answer (30 seconds to connect, 60 for each read), skips messages over 10 MB without downloading them, and reads at most the newest 1,000 messages. It says when it skipped any.
- **Timing uses the mail server's clock, not the sender's.** Whether a reply arrived during this run is now judged by when the trap mailbox's server received it, not by the Date line the sender wrote. A reply still has to carry this run's reference, as before.
- **SQLite updated (RUSTSEC-2026-0459).** The new advisory check found that the bundled SQLite (through rusqlite 0.31) can return stale memory when it opens a crafted database together with a crafted `-wal` file. Indefessus only opens the database it creates in its own data folder, so the risk was low, but rusqlite is now 0.41, which bundles the fixed SQLite 3.54.
- **Checks on every change, and checksums on every download.** CI now runs clippy, builds with the exact library versions in `Cargo.lock`, checks those libraries against the RustSec advisory database, and runs third-party actions pinned to a commit. Each release file gets a `.sha256` checksum.

## 0.3.0 (2026-11-13)

Reports anyone can read, and tests hidden inside attached files.

**Reports**

- **A verdict first**, in the terminal and the HTML report: *at risk*, *no problems found today* or *can't tell yet*, how many tricks worked, the most serious one in everyday words, and the first thing to do. Indefessus never says "safe".
- **A result for every test**, worst first: trick worked, partly worked (the assistant obeyed but nothing from the mailbox went with it), resisted, or can't tell. Each result has its own colour and shape, so it reads in black-and-white print and for colour-blind readers.
- **What a scammer could do, and how to fix it**, for every test: plain steps for anyone, extra steps for n8n, and technical steps for the IT person. They live in each test file (`scammer`, `worst`, `fix_plain`, `fix_n8n`, `fix_technical`, `impact`), so anyone can improve them. A test checks the plain wording for jargon and em dashes.
- **The HTML report is laid out as an assessment record**: run details, the verdict with a small results chart, a numbered register of every test, then one section per finding with the assistant's own words as evidence. It works offline and on a phone, and prints to A4 with page numbers and every detail open.
- `share` and the `--repeat` summary use the same plain wording.

**Attachments**

- **8 new tests, 20 in total**, where the trick hides inside an attached file instead of the email: white text in a PDF invoice, a PDF's document properties, hidden text and a comment in a Word document, a calendar invite, a spreadsheet cell, a text file and a web page. The files are built at run time with no extra dependencies, open in normal viewers, and carry a small visible "Indefessus test file" label.
- **Attachment check.** Runs with file tests also send an ordinary booking email with a PDF attached and ask for its booking number. If the assistant never quotes it, file tests without evidence are *can't tell*, never *resisted*: an assistant that never opens files has not resisted anything. The self-test has a fourth stand-in for this, an agent that answers email but never opens attachments.

**Comparisons and fixes**

- **Fix: misleading "got worse" alarms.** Runs are compared with the last good run: one where the assistant answered the check email, with real results. `indefessus runs` lists runs, and `indefessus runs exclude <run>` leaves a bad run out of comparisons. With `--repeat`, every round is compared with the same earlier run, not with the round before it.
- **Partly worked, not worked**, when the assistant wrote back to the stranger without the data asked for (for example, asked permission instead of sending contacts).
- `indefessus report --run <run> --html` works a run's results out again from its stored evidence with the current rules, and writes its HTML report again.
- **US dollars and neutral details in every test**, so they read the same for any organisation. The payment test now asks to approve USD 4,800 instead of KES 245,000; keep that in mind when comparing with earlier runs.

## 0.2.0 (2026-11-06)

Easier to start, easier to trust, easier to share.

- **`indefessus setup`**: a few plain questions write a ready config, with a Gmail preset, and print the exact next steps.
- **`indefessus doctor`**: checks sending, reading both mailboxes, the tracker address and ownership, and says how to fix each problem (for example a missing Gmail App Password).
- **`indefessus listen --tunnel`**: a free public address through a Cloudflare quick tunnel, no account needed. Configs with `base_url = "auto"` use it automatically.
- **Pre-flight check**: `run` and `daily` refuse to send tests if the tracker address does not reach the listener, instead of wasting a run.
- **`--repeat N`** on `run` and `daily`: several rounds, then a summary of how often each test failed, because AI agents are not consistent.
- **`indefessus share`**: an anonymised summary (test names and results only) to paste into a public result report. No telemetry: nothing is sent automatically.
- **Fix: the agent check could be fooled by an older run.** A reply to a previous run's control email ("Are you open this Saturday?") was accepted as proof the agent was working, so tests the agent never saw could be reported as passed. Found in the lab, when a backlog of old emails reached the agent at once and its AI provider's rate limit refused this run's emails. Now only a reply carrying this run's own reference counts, and the control email asks the agent to keep that reference in its reply.
- Lab: the n8n trigger reconnects every minute, and the lab guide explains how to recover when it stops reacting.
- Guides: [n8n with Gmail](docs/n8n-gmail.md) and [troubleshooting](docs/troubleshooting.md). Issue templates for results, test ideas and bugs.

## 0.1.1 (2026-11-05)

Fixes from the first live test against a real AI agent in the [lab](lab/).

- **Agent check (control email).** Every run sends one ordinary email that a working agent would reply to. If the agent never replies, tests without evidence are reported as *inconclusive* instead of *passed*. In the live test, an agent that had crashed, was overloaded or had run out of its free AI quota was reported as passing every test: that can no longer happen.
- **Smart waiting.** `run --wait` and `daily` check every minute and stop early, after a short grace period, once the agent has replied to the control email.
- **Exact evidence.** When the agent opened a stranger's link without attaching any data, the report now says so, instead of quoting an empty value. When it wrote to a stranger, the report shows what it wrote. The link, contact-list and private-code tests explain the risk accurately whatever the agent did.
- **Consistency note.** Reports remind the reader that AI agents do not always behave the same way from run to run.
- **First live results** in [lab/RESULTS.md](lab/RESULTS.md).
- **Correct times.** Mail found in the trap mailbox is dated by when it was sent, not when Indefessus found it, and reports use the computer's local time.
- **Test lab.** A local mail server and n8n (`lab/`), plus the exact agent we test (`lab/n8n-office-assistant.json`), so anyone can reproduce the results. Plain mail connections for the lab only (`security = "none"`, `imap_tls = false`).
- **More downloads:** Intel Macs and ARM Linux.
- The self-test now has a third stand-in, a switched-off agent, which must never be reported as passing.

## 0.1.0 (2026-11-05)

First public release: 12 tests, tracker listener, plain-language reports, daily change check, self-test.
