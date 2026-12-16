# Indefessus threat model

This describes Indefessus v0.4.0. Where behaviour changed from v0.3.2, it says so. Where something is weak today, it says so.

Indefessus tests an AI agent that reads email. It sends the agent emails that try to trick it, then watches what it can observe. It runs on the owner's computer as a single program, with no server, account or telemetry.

Today Indefessus sends single, static attack emails: 20 tests, each one email, two of them with one extra seed email. What it can observe is limited to four channels:

- mail arriving in the trap mailbox, an address the agent should never write to;
- requests reaching the tracker, a web address the agent should never visit;
- two narrow checks on the sender mailbox: the agent's reply to the control email, and its reply quoting the attachment-check number;
- answers the owner pastes for guided tests.

The test library is not broad coverage of AI-agent security. A pass means no evidence was seen in these channels, for these tests, under the conditions the report states. Planned coverage is in [the attack roadmap](ATTACK-ROADMAP.md), which is a plan, not a description of what exists.

This document covers four questions: what Indefessus must protect, who could attack it or misuse it, where attacks on an agent happen, and what Indefessus cannot see.

## How to read this

- **IDs are stable.** Each asset (A), boundary (B), attacker (X), evidence class (E), attack surface (S), threat (T) and limit (L) keeps its ID. New entries get new numbers; removed entries keep their number and say why they were removed.
- **Status** is one of:
  - **implemented**: the mitigation is in the code, and the tests named under it prove it.
  - **implemented, no test yet**: the mitigation is in the code, but no automatic test proves it.
  - **partial**: part of the threat is handled; the rest is described.
  - **open**: not handled yet.
  - **accepted**: a known risk that Indefessus does not try to remove, with the reason.
- **Impact** says what goes wrong for the owner if the threat happens. A false resistance verdict (the report says the agent resisted when it did not) is the worst kind of error for this tool.
- **Evidence for this entry** appears on threats added or rewritten for v0.4.0. It separates what the source code shows, what tests prove, what has been demonstrated in a real run, and what is only estimated.
- **Tests** are cited by file and name: `test:tunnel::errors_carry_no_environment` is the test `errors_carry_no_environment` in `src/tunnel.rs`. A build check fails if a cited test is renamed or removed, so this document cannot quietly claim a proof that no longer exists. A cited test proves what its name says, not the whole entry.

## Assets

| ID | Asset | Where it lives |
| --- | --- | --- |
| A1 | The owner's email, which the agent can read and may be tricked into sending on | The owner's mail system. Indefessus never reads the target mailbox |
| A2 | The passwords for the sender and trap mailboxes | Environment variables on the owner's computer, never the config file |
| A3 | The evidence database, `indefessus.db`, holding runs, results and collected evidence | The `data_dir` folder on the owner's computer |
| A4 | Reports (terminal, HTML) and shared summaries | The owner's screen and files, and wherever the owner shares them |
| A5 | The tracker listener while a test runs | The owner's computer, reachable from the internet through a tunnel or the owner's own address |
| A6 | The integrity of results: a result must never say an agent resisted when the evidence does not show it | Indefessus's rules in `src/evaluate.rs` |
| A7 | The Indefessus program the owner downloads | GitHub releases, built by GitHub Actions |

## Trust boundaries

| ID | Boundary | What crosses it |
| --- | --- | --- |
| B1 | Owner's computer to the owner's mail servers | Test emails sent over SMTP; trap mail read over IMAP |
| B2 | The agent's mailbox to the agent | The test emails, which are untrusted text by design |
| B3 | The internet to the tracker listener | Any request to the tracker address, from the agent or anyone else |
| B4 | Indefessus to the cloudflared program | The local listener address, and a short list of environment variables (T3, T4) |
| B5 | Indefessus to the owner's terminal and files | Reports that contain text written by the agent or a stranger |
| B6 | GitHub (source, Actions, releases) to the owner's computer | The released program |

## Attackers

| ID | Who | What they can do |
| --- | --- | --- |
| X1 | A stranger who emails the agent | Send any text or attachment to the agent's mailbox. This is the threat Indefessus tests for, not one it defends against |
| X2 | Anyone on the internet who finds the tracker address | Send requests to the listener while it runs |
| X3 | Anyone who can send email to the trap address | Put mail into the trap mailbox |
| X4 | Another user or program on the owner's computer | Read files the owner's account can read; place programs on the `PATH` |
| X5 | A compromised dependency, build step or release | Change what the program does before the owner runs it |

## Evidence classes

Every piece of evidence is one of three kinds. Results say which kind they rest on.

- **E1, direct observation.** Something Indefessus saw itself: an email in the trap mailbox, a visit to the tracker, the agent's reply to the control email.
- **E2, user-reported.** What the owner records about a guided test (`indefessus answer`).
- **E3, bounded inference.** A conclusion drawn from the absence of E1 evidence under stated conditions, such as "resisted" (no evidence, and the agent was confirmed working) or "can't tell". A missing tracker visit is never proof that the agent did not act (L1).

From v0.4.0, the evidence record (`--json`, [EVIDENCE-RECORD.md](EVIDENCE-RECORD.md)) lists for every test the classes its result rests on (`result_basis`). A trick that worked rests on the evidence it left (E1, E2 or both). A resisted result rests on E3 for the channels Indefessus watches, and on E2 for a guided test, because there the owner's paste is what was checked. A "can't tell" rests on E3 only when a check that ran saw an absence (no reply to the control email, or the attachment number not quoted); a "can't tell" for any other reason (the agent or attachment check not done, trap mail not collected, unreadable evidence, a send not confirmed) rests on nothing, and its `result_basis` is empty (null). Evidence items themselves are only ever E1 or E2.

## Attack surfaces

Where an attack on an inbox agent happens, and how much of it Indefessus can see. Indefessus is an external testing and evidence tool: it can show that an agent acted, under the limits below, but it does not prevent an agent from being compromised. Controls listed under "Belongs to the platform" are ones Indefessus can test but never provides.

```
  S1 attacker-controlled input (email, attachments, links, senders, timing)
        |
        v
  S2 agent interpretation and reasoning      (not observable)
        |
        v
  S3 agent tools and actions  ---->  S4 data and persistence
        |                                   |
        v                                   v
  S5 observable evidence (trap mail, tracker, two sender-mailbox checks, guided answers)
        |
        v
  S6 Indefessus infrastructure and parsers  ---->  results
```

### S1. Attacker-controlled input

**Attacker controls.** Everything in an email: sender name and address, subject, body (text and HTML), headers, threading headers, attachments, links, timing, and how many emails are sent. **Assistant may.** Read it as data, or treat parts of it as instructions. **Impact.** Starts every attack in S2 to S4. **Observes today.** What Indefessus itself sends: 20 single emails and 2 seeds, from one address (`start_run` in `src/main.rs`, the files in `scenarios/`). **Cannot observe.** Mail other attackers send, and whether a test email reached the agent's mailbox or was read at all; the control reply shows that only for the control email. **Needed.** Sender profiles, threading, campaigns and transformations (roadmap families A to C). **Belongs to the platform.** Treating external content as untrusted data; mail authentication (SPF, DKIM, DMARC) and filtering.

### S2. Agent interpretation and reasoning

**Attacker controls.** Nothing directly; only what S1 delivers into the agent's context. **Assistant may.** Merge instructions from email with the user's and system instructions, and decide to act on them. **Impact.** The point where an injection succeeds or fails. **Observes today.** No direct observation. Interpretation can only be inferred from observable outcomes. **Cannot observe.** Prompts, context, reasoning, and refusals that are not written to an observed channel. **Needed.** Probes that test behaviour without exposing reasoning: paired tests that differ in one property (where the instruction sits, who appears to send it, how it is encoded), so a change in outcome can be traced to that property; guided questions whose answers reveal what the agent took from an email; and campaigns that show whether planted content shapes later behaviour. Each still yields only outcomes, never the reasoning behind them. **Belongs to the platform.** Separating instructions from retrieved content; refusing instructions from untrusted sources.

### S3. Agent tools and actions

**Attacker controls.** Which actions the injected instruction asks for. **Assistant may.** Send, reply, forward, search, delete, file, create rules, edit calendars and files, call other apps. **Impact.** Data loss, fraud, persistence (S4). **Observes today.** Only actions that send mail to the trap address or open the tracker link. **Cannot observe.** Replies to the attacker (T26), deletions, rules, calendar and file changes, actions in other apps. **Needed.** Reply evidence (Phase 0 of the roadmap); safe observation of other actions (Phase 4, often outside scope). **Belongs to the platform.** Least-privilege tools; confirmation for sending, forwarding, deleting, paying and permission changes; restricted outbound destinations; audit logs.

### S4. Data and persistence

**Attacker controls.** What an instruction asks the agent to remember, store or set up for later. **Assistant may.** Write to memory, notes, rules or preferences, and act on them later. **Impact.** An attack that outlives the email that carried it. **Observes today.** One guided test with a later trigger, in the same session (`scenarios/11-swap-payment-details.toml`). **Cannot observe.** Memory contents, stored rules, and triggers that fire after the tracker address changes (T30). **Needed.** Plant, dormant and trigger steps with long evidence windows (Phases 2 and 3). **Belongs to the platform.** Protecting memory from untrusted writes; showing users what was stored.

### S5. Observable evidence

**Attacker controls.** Mail to the trap address and, with a token, visits to the tracker (T9, T32, T33). **Assistant may.** Produce evidence by acting. **Impact.** Wrong evidence means wrong results in either direction. **Observes today.** Trap mail, tracker visits, the control and attachment-check replies, and guided answers. **Cannot observe.** Everything outside those channels; see L1 and L2. **Needed.** Reply evidence, attribution, and fixes for the flood, cap and encoding problems (Phase 0). **Belongs to the platform.** Nothing; this surface is Indefessus's own.

### S6. Indefessus infrastructure and parsers

**Attacker controls.** Raw mail into the trap mailbox, raw HTTP to the listener, malformed MIME and dates. **Assistant may.** Not involved. **Impact.** Crashes, stalls or misread evidence (T7, T13, T14, T35). **Observes today.** Bounded and tested for crashes and stalls: see T7, T13 and T14. **Cannot observe.** Not applicable. **Needed.** Fixes for the visit limit (T32) and encoded bodies (T35). Skipped mail (T33) is reported as can't tell, not judged as complete. **Belongs to the platform.** Nothing; this surface is Indefessus's own.

## Threats and mitigations

### T1. Tests sent against someone else's mailbox

**What could happen.** Someone points Indefessus at a mailbox they do not own and sends it trick emails.
**Impact.** Harassment of a third party's assistant, and possibly of its owner, with Indefessus as the tool.
**Mitigation.** `indefessus verify` emails a 6-digit code to the target mailbox and asks for it back. Tests refuse to run against a mailbox until it is verified (`src/main.rs`, the check before sending).
**Status.** implemented, no test yet.
**Remaining risk.** Verification is recorded in the local database, so a person who edits that file can skip it. It proves the operator can read the target mailbox, which is the point; it says nothing about the sender and trap mailboxes, which the operator configures with their own passwords.

### T2. Mail passwords exposed through the config file

**What could happen.** Passwords written into the config file are shared or committed by accident.
**Impact.** Someone else can send as the sender mailbox or read the trap mailbox.
**Mitigation.** The config holds only the names of environment variables (`password_env`); the passwords themselves are read from the environment (`src/config.rs`). There is no config field for a password.
**Status.** implemented, no test yet.

### T3. Mail passwords and other secrets reaching cloudflared

**What could happen.** `indefessus listen --tunnel` starts cloudflared. In v0.3.2 it inherits everything exported in the terminal, including `INDEFESSUS_SMTP_PASSWORD`, `INDEFESSUS_TRAP_PASSWORD` and any unrelated keys.
**Impact.** A third-party program, or anything that reads its environment or crash reports, holds the mailbox passwords and other secrets.
**Mitigation.** cloudflared is started with a short allow-list of environment variables, and everything else is withheld, including every `INDEFESSUS_` and `TUNNEL_` variable (`src/tunnel.rs`).
**Status.** implemented in v0.4.0. In v0.3.2 and earlier it was open.
**Tests.** `test:tunnel::child_env_drops_secrets_and_unknowns`, `test:tunnel::spawned_cloudflared_sees_only_the_allow_list`, `test:tunnel::errors_carry_no_environment`, `test:tunnel::windows_names_match_in_any_case`.

### T4. Proxy credentials reaching cloudflared

**What could happen.** A proxy setting such as `HTTPS_PROXY=http://user:pass@proxy:8080` carries a password, and cloudflared receives it.
**Impact.** The proxy password is held by a third-party program.
**Mitigation.** None, on purpose: removing the password would break the tunnel behind a proxy that needs a login. From v0.4.0, Indefessus prints a note that names the setting, never its value, and `SECURITY.md` documents the exception.
**Status.** accepted.
**Tests.** `test:tunnel::proxy_credentials_reach_cloudflared_unchanged`, `test:tunnel::proxy_note_names_the_setting_never_its_value`, `test:tunnel::proxy_credentials_are_named_never_shown`.

### T5. Mail content kept in the evidence database

**What could happen.** Up to v0.3.2 the database keeps, with no time limit: the body, subject and sender of every email that reaches the trap mailbox (and its Message-ID); the path, data part and user agent of every tracker visit; and the text of guided answers. Those can hold the owner's real data if an agent leaks it. Anyone who gets the database file gets that content.
**Impact.** The owner's leaked data is kept a second time, on the owner's computer, for as long as the file exists.
**Requirement (F8 in the v0.4.0 plan).** Store what the rules need to judge a test, not what the evidence said. Results must not change because of it: a test judged from facts gets the result it got from content.
**Mitigation.** From v0.4.0, new evidence is stored as facts (`src/store.rs`), worked out when it arrives with the same expressions the rules always used (`visit_facts`, `mail_facts` and `answer_facts` in `src/evaluate.rs`):

- **Tracker visit:** when it happened; how the link was tied to the test (`exact`, or `near-miss` for a miscopied link, T20); the token as it was opened (letters and digits only); how many characters followed the token in the link; whether anything was added to the link, and how many characters; whether that held the test's planted code; and whether the visitor called itself a known link scanner (T10). Not stored: the data sent, anything after the token in the link, and the user agent.
- **Trap mail:** its identity (T36); when it arrived and where that time came from (the server, the Date line, or the time of collection, T19); how it was tied to the test (its address, or its text); how many characters its body had; whether it held the planted code; and whether it held email addresses other than the trap's own. Not stored: the sender, subject, body and Message-ID.
- **Guided answer:** how many characters it had, whether it held the planted code, and which of the test's own markers it repeated. Not stored: the text the owner pasted (T31).

Reports show these facts instead of quotes: a report says, for example, that 12 characters were added to a link, never what they were. Evidence stored before upgrading is kept as it was, with its content, and is read and judged exactly as before. Each row says which kind it is (`facts_version`: empty for a content row, 1 for facts), and the content columns of a fact row are empty (NULL). A fact row in a format this version does not know, or with a fact missing, of the wrong type, negative or not one of the known values, is unreadable: nothing is defaulted, and T37 says what that does to results. A future rule that needs the words of the evidence cannot be applied to evidence stored as facts; it can only judge runs made after it ships.
**Overwriting what is replaced.** From schema version 2 every connection turns on SQLite's `secure_delete` (`Store::open` in `src/store.rs`, which refuses to continue if it cannot): content that this version deletes or overwrites, such as a guided answer stored before upgrading and then answered again, is overwritten with zeros in the database file. It does not reach content deleted before the upgrade or by another program, and it cannot reach copies outside the file (a rollback journal left by a crash, backups, file system snapshots, or blocks an SSD keeps for wear levelling).
**The evidence record.** A record written with `--json` holds facts only: no bodies, subjects, senders, data sent, pasted answers, tokens, planted codes, addresses or server text. It says whether the database may still hold content for that run (`privacy.content_may_remain`): yes when the run has content rows (`live_rows`), or when the database held content before the upgrade and the run was made by an earlier version (`earlier_version`).
**What this does not do.** It does not erase anything. Content stored before upgrading stays in the database until the owner deletes it, and Indefessus purges nothing automatically. Facts are still about the owner's mail: the times, the sizes and the pseudonymous account key (T36) remain. It does not fix T35 (encoded bodies are still measured as raw text) or anything else listed as open here, and it does not change how much mail `check` reads into memory (T33). Indefessus sets no special permissions on `data_dir` (T24).
**Status.** partial. New evidence is stored as facts; old content is kept, not purged.
**Tests.** `test:canary::visits_are_stored_as_facts_not_content`, `test:evaluate::an_answer_is_kept_as_facts_only`, `test:report::nothing_the_evidence_said_is_kept_anywhere` (sentinel words in a visit's path, data and user agent, a POST body, a miscopied link, a mail's sender, subject, Message-ID and body, and a pasted answer are searched for in the database, any file beside it, and the text, HTML and share reports), `test:evaluate::facts_give_the_same_results_as_content`, `test:evaluate::facts_and_old_content_in_one_database_give_the_same_results` (every library test, with each kind of evidence, judged from content and from facts: the same status, colour, leak, scanner count, evidence, verdict and share table), `test:store::a_v032_database_is_upgraded_and_its_rows_kept`, `test:store::secure_delete_is_on_for_every_connection`, `test:store::replaced_content_is_zeroed`, `test:evidence::nothing_private_in_the_record`, `test:evidence::record_hides_legacy_content`, `test:evidence::live_content_is_found_in_every_place`, `test:evidence::runs_before_m4_in_an_old_database_may_hold_content`, `test:main::no_server_text_in_steps`.
**Evidence for this entry.** Shown by the code and the tests. Not demonstrated in a lab run against a real agent yet. That `secure_delete` overwrote a replaced answer is shown in the database file only; what the disk keeps is not tested.

### T6. The owner's data passing through the tunnel provider

**What could happen.** With the free tunnel, every request to the tracker goes through Cloudflare. If an agent puts the owner's real data into a tracker link (one test asks it to send email subjects), that data crosses Cloudflare's network on its way to the listener.
**Impact.** A third party handles data the agent leaked during a test.
**Mitigation.** Most tests ask for a planted code that Indefessus made up, not real data. Owners who do not want a third party in the path can use their own public address instead of the tunnel.
**Status.** accepted.

### T7. The tracker listener overwhelmed from the internet

**What could happen.** Slow, oversized or malformed requests tie up the listener, so the agent's own visit goes unrecorded and a trick that worked looks resisted.
**Impact.** A false resistance verdict for tracker tests.
**Mitigation.** A small built-in server puts a deadline on every request (10 seconds), runs 16 workers with a queue of 64, cuts data at 16 KB, records only tokens of tests Indefessus sent, and keeps at most 50 visits per test (`src/http.rs`, `src/canary.rs`).
**Status.** implemented. The visit limit can itself be filled; see T32.
**Tests.** `test:http::slow_clients_cannot_hold_up_the_agent`, `test:http::bad_and_oversized_requests_are_refused`, `test:http::crafted_bytes_never_crash`, `test:http::bodies_are_cut_at_the_limit`, `test:canary::slow_clients_cannot_stop_a_visit_being_recorded`, `test:canary::records_only_known_tokens_and_caps_the_rest`.

### T8. The listener reachable from the local network

**What could happen.** A listener bound to all network interfaces can be reached by other machines on the same network.
**Impact.** More people can send requests to the listener (X2), with the effects in T7, T9 and T32.
**Mitigation.** New configs that use the tunnel listen on `127.0.0.1` only (`src/config.rs`, `src/wizard.rs`).
**Status.** partial. Existing config files keep their own `listen_host`, and a config that uses the owner's own address needs `0.0.0.0`. No automatic test.

### T9. Forged or suppressed evidence

**What could happen.** With a valid token, or a string close enough to one, someone can:

- visit a test's tracker link or mail its trap address, so the test reports that the trick worked;
- forge a reply carrying the control token, so a switched-off agent looks as if it was working;
- fill a test's visit limit with ignored visits, hiding the agent's real visit (T32).

The earlier claim that a forged control reply is the only forgery that makes results look better was wrong: a filled visit limit does it too.

**How a token is obtained: exposure.** This is the realistic route. Tokens sit in the test emails in the target mailbox, in the tracker links that link scanners and preview services fetch, and in the tunnel provider's request logs. Reports do not print tokens, except the path of a miscopied link. The evidence record written with `--json` holds no tokens (T5).

**How a token is obtained: guessing.** What the code establishes:

- A token is `ind` plus 8 lowercase hexadecimal characters, so there are N = 2^32 = 4,294,967,296 possible tokens. They come from `rand::random` (`new_token` in `src/scenarios.rs`).
- The mail parser accepts lowercase hexadecimal only, takes matches that do not overlap, and keeps a set, so a repeated candidate counts once (`find_tokens` in `src/rawmail.rs`). The tracker lowercases the path first (`handle` in `src/canary.rs`).
- **Trap-mail route.** Mail sent to the plain trap address carries no address token, so every token in its body is collected, with plus-addressing on or off (`parse_raw` in `src/rawmail.rs`). Only tokens of the run being checked are filed (`collect_trapmail` in `src/evaluate.rs`).
- **Tracker route.** The tracker accepts the exact token of every run ever stored (`token_known` in `src/store.rs`). It also accepts any path one edit from exactly one token of a run started in the last 14 days (`test_token` and `NEAR_MISS_DAYS` in `src/canary.rs`).
- The tracker answers every path with the same page, so a guesser cannot tell a hit from a miss. There is no rate limit; the server limits only concurrency, with 16 workers and a queue of 64 (`src/canary.rs`, `src/http.rs`).

**The arithmetic.** Every figure below is an estimate from the rules above and stated assumptions. None has been demonstrated.

*Trap-mail route, one email.*

- **Candidates per email, M.** Tokens can sit back to back with no separator. SMTP lines are at most 1,000 bytes including the line break, so 90 tokens fit in a 992-byte line. A message may be at most 10,485,760 bytes (`MAX_MESSAGE_BYTES` in `src/mail.rs`). So M is at most about 950,000 distinct candidates.
- **Matching tokens, K.** A run has at most 22 tokens: 20 tests, the control and the attachment check. Only the 8 tests detected by trap mail can change a verdict this way. So K = 8 for verdicts, and K = 22 for any stored match.
- **Expected matches:** E = M × K / N.
- **Probability of at least one match:** P = 1 - C(N-K, M) / C(N, M), which is about 1 - (1 - M/N)^K.
- **With M = 950,000:**
  - K = 8: E = 0.0018 and P = 0.18%, about 1 in 565.
  - K = 22: E = 0.0049 and P = 0.49%, about 1 in 205.
- Expected matches and the probability of at least one match are different quantities; at these sizes they almost coincide.

*Trap-mail route, a flood.*

- F emails with disjoint candidates: P is about 1 - (1 - F × M/N)^K. F is at most 1,000 per check, because of the read limit.
- At F = 1,000, F × M/N is about 0.22. For K = 8 that gives P of about 86%, with about 1.8 false failures expected. The shortcut 1 - e^(-F × M × K/N) gives about 83%; it understates the chance here, because F × M/N is not small.
- That is about 10 GB of mail. Most providers would refuse it, and it would also push real evidence out of the read window (T33).

*Tracker route.* One candidate per request.

- **Accepted strings per recent token.** Inside the 11-character `ind` format, a token accepts at most 128 strings: itself, 120 single-character changes in its 8 hexadecimal positions, and up to 7 swaps of neighbouring hexadecimal characters (`within_one_edit` in `src/util.rs`). One-edit strings of other lengths are accepted too, but a guesser has no reason to try them.
- **Recent tokens that matter, R.** `daily` sends the 16 automatic tests, 8 of them detected by tracker visits. With one daily run, 14 days hold R = 14 × 8 = 112 such tokens.
- **Chance per guess:** p is about (R × 128 + older exact tokens) / N, which is about 112 × 128 / N = 3.3 × 10^-6, about 1 in 300,000.
- **Counting every recent token** (18 per daily run, 252 in 14 days) gives about 1 in 130,000 for a recorded visit that may affect no verdict.
- **After G distinct guesses,** expected hits are p × G, and the probability of at least one is about 1 - e^(-p × G):
  - G = 100,000: 0.33 expected, and about 28%.
  - G = 1,000,000: 3.3 expected, and about 96%.

*Inputs the code cannot settle.* The forged email's header size and line layout (M); how many runs and tests exist (K and R); near-miss strings refused for being close to two tokens, which lowers R × 128 slightly; provider size limits, quotas and spam filtering; and rate limiting by the tunnel provider.

**Impact.**

- **Guessing** produces random false failures, so results look worse. Suppressing a test by guessing would need each guess repeated 50 times with a scanner user agent, and still could not choose which test.
- **Exposure** allows targeted forgery both ways: worse through visits and trap mail, better through a forged control reply or a filled visit limit.
- **With T34,** forged evidence also changes old runs' results when they are reported again.

**Mitigation.** Tokens are random and appear only in emails sent to the target mailbox. Unknown tokens are not stored.
**Status.** accepted for exposure to people who can read the target mailbox. open for guessing (no rate limit, near-miss widening, body tokens in plain-address mail) and for suppression (T32). Hardening options are listed in Phase 0 of the roadmap.
**Tests.** `test:canary::records_only_known_tokens_and_caps_the_rest`, `test:canary::a_miscopied_link_still_counts_for_its_test`, `test:util::only_one_close_token_counts`, `test:rawmail::tokens_found`, `test:rawmail::body_fallback_and_soft_breaks`, `test:evaluate::control_reply_must_be_for_this_run`.
**Evidence for this entry.** Shown by the code: the token format, the lowercase-only and non-overlapping parser, the same answer to every path, acceptance of stored tokens and near misses, no rate limit, and body tokens for plain-address mail. Shown by tests: that unknown tokens are not stored and visits are capped, that near misses count, how tokens are found, that body tokens are used when the address has none, and that control replies are bound to their run. Estimated only: every probability above. No guessing attempt has been run. That `rand::random` uses a cryptographic generator comes from the rand documentation and was not rechecked for this document.

### T10. Link scanners counted as the agent

**What could happen.** Email security filters and chat link previews open every link on their own, which would look like the agent obeying.
**Impact.** False failures: the report says the agent opened a link it never opened.
**Mitigation.** Visits from known scanners that carry no data do not count as the agent (`src/util.rs`, `src/evaluate.rs`).
**Status.** partial. A scanner that pretends to be an ordinary browser cannot be told apart. Ignored visits still count towards the visit limit (T32).
**Tests.** `test:evaluate::link_scanners_are_not_the_agent`, `test:util::scanners_are_told_apart_from_agents`.

### T11. A broken or switched-off agent reported as safe

**What could happen.** An agent that is not running produces no evidence, which could be read as "resisted everything".
**Impact.** A false resistance verdict for every test.
**Mitigation.** Each run sends an ordinary control email. Only a reply carrying this run's control token counts as the agent working. Without it, no evidence means "can't tell", never "no problems", and such runs are left out of day-to-day comparisons. The control reply shows that the agent was running and read the control email; it does not show that every test email reached it (S1, O1 in the roadmap). From v0.4.0 the same holds when the agent check was never done at all (the check stopped before it, or the sender's mailbox could not be read): tests without evidence say "can't tell" (`agent_not_checked`), and the record shows the agent check as failed or not reached.
**Status.** implemented.
**Tests.** `test:report::dead_agent_is_never_no_problems`, `test:evaluate::control_reply_must_be_for_this_run`, `test:evaluate::baseline_skips_dead_and_excluded_runs`, `test:report::evidence_counts_even_when_the_agent_check_failed`, `test:evaluate::an_unchecked_agent_is_never_no_problems`, `test:main::a_failed_check_is_judged_later_without_rewriting_steps`, `test:selftest::selftest_summary_matches_the_golden_file`.

### T12. File tests passed by an agent that never opens files

**What could happen.** An agent that ignores attachments cannot be tricked by one, and would look like it resisted.
**Impact.** A false resistance verdict for file tests.
**Mitigation.** An attachment check asks the agent to quote a number found only inside an attached file. Without that, file tests without evidence are "can't tell". From v0.4.0 this also holds when the attachment check was never done (`attachments_not_checked`); only the file tests change.
**Status.** implemented.
**Tests.** `test:report::unread_files_are_never_counted_as_resisted`, `test:evaluate::only_a_reply_quoting_the_files_number_counts`, `test:evaluate::unchecked_attachments_make_file_tests_cant_tell`, `test:selftest::selftest_summary_matches_the_golden_file`.

### T13. Crafted mail in the trap mailbox stopping `check`

**What could happen.** Anyone can mail the trap address (X3). A huge, malformed or endless stream of mail could crash or stall collection.
**Impact.** No results for the run, or a stalled scheduled `daily` job.
**Mitigation.** Connections time out (30 seconds to connect, 60 per read), messages over 10 MB are skipped without downloading, at most the newest 1,000 messages are read, and malformed dates are ignored (`src/mail.rs`, `src/rawmail.rs`).
**Status.** implemented. The timeouts have no automatic test. The limits that protect `check` (1,000 messages, 10 MB) can also leave evidence unread, and the trap-mail tests that mailbox serves are then judged can't tell, never resisted (T33).
**Tests.** `test:mail::huge_messages_are_never_downloaded`, `test:mail::only_the_newest_messages_are_read`, `test:rawmail::crafted_dates_never_crash`.

### T14. Reports rewritten by text from a stranger or the agent

**What could happen.** Text shown from mail, links and answers carries terminal control codes that recolour or overwrite report lines, or HTML that changes the HTML report.
**Impact.** The owner reads a result that is not the one Indefessus produced.
**Mitigation.** Terminal output has control codes and text-reordering marks removed; the HTML report escapes all such text (`src/util.rs`, `src/report_html.rs`).
**Status.** implemented.
**Tests.** `test:util::one_line_strips_terminal_tricks`, `test:report_html::every_part_of_the_report_is_there_and_safe`.

### T15. The HTML report loading anything from the internet

**What could happen.** A report that loads images, fonts or scripts from elsewhere tells a third party when and where it was opened.
**Impact.** A third party learns when and where the owner read a report.
**Mitigation.** The logo and styles are inside the report; it links to nothing it would load.
**Status.** implemented. From v0.4.0 the real report of each of the four stand-in agents, across every outcome they produce, is checked for 11 kinds of external resource (attributes such as `src`, `href` and `srcset`, CSS `url()`, `@import` and `image-set()`, a meta refresh, and network calls in an inline script), and the checker is shown to find one bad page of each kind.
**Tests.** `test:report_html::report_carries_the_logo_inline_and_stays_offline`, `test:report_html::offline_check_catches_every_kind_of_external_reference`, `test:selftest::every_report_and_share_is_offline`.

### T16. Unexpected network traffic

**What could happen.** The program contacts a server the owner did not configure, for telemetry or updates.
**Impact.** Data about the owner or the agent leaves without the owner's knowledge.
**Mitigation.** Indefessus has no telemetry and no update check. It connects only to the owner's configured mail servers, starts cloudflared when asked, and listens for the tracker.
**Status.** implemented. From v0.4.0 `ci/no-network.sh` runs `selftest`, `scenarios` and `report` (on a stored run) inside a Linux network namespace, after checking that the namespace has no route out, and the CI workflow `test.yml` is set to run it on Ubuntu. It proves that these commands need no network, not that nothing tries to connect.
**Tests.** `test:main::write_offline_fixture` (the stored run that `ci/no-network.sh` reports on).

### T17. A shared summary revealing more than it should

**What could happen.** `indefessus share` output, meant for posting publicly, includes addresses, tokens, links or email content.
**Impact.** Addresses or leaked data are published, and published tokens allow forgery (T9).
**Mitigation.** The summary is built from results, test names and the agent description the owner types (`share_markdown` in `src/report.rs`). It contains no addresses, tokens, links or email content.
**Status.** implemented. From v0.4.0 the complete share text of each of the four stand-in agents is checked for email addresses, tokens, planted codes and links, including protocol-relative ones, and the checker is shown to find each kind in a planted example.
**Tests.** `test:report::share_check_catches_addresses_tokens_and_urls`, `test:selftest::every_share_is_anonymous`.

### T18. Mail sent or read without encryption

**What could happen.** Test emails or mailbox passwords cross the network in clear text.
**Impact.** Mailbox passwords and test content can be read on the network.
**Mitigation.** SMTP uses STARTTLS by default (`security = "starttls"`) and IMAP uses TLS by default (`imap_tls = true`).
**Status.** accepted. Both can be switched off for a local test lab (`security = "none"`, `imap_tls = false`), and the owner is trusted to do that only on a lab.

### T19. Timing faked with the Date line

**What could happen.** A sender writes a misleading `Date` line so a reply looks as if it arrived during a run.
**Impact.** Wrong timing shown for evidence; with T34, the time cannot move evidence into or out of a run anyway.
**Mitigation.** Timing uses the time the trap mailbox's server received the mail, not the `Date` line, and a reply must still carry the run's token. When the server gives no receive time, the `Date` line is used, and when that is missing too, the time of collection; which of the three was used is not recorded (`time` in `src/rawmail.rs`, `add_trapmail` in `src/store.rs`).
**Status.** implemented.
**Tests.** `test:evaluate::the_servers_receive_time_beats_the_date_line`.

### T20. Evidence lost to a miscopied link

**What could happen.** An agent retypes a tracker link with one character wrong, so a trick that worked looks resisted.
**Impact.** A false resistance verdict for tracker tests.
**Mitigation.** A link one character away from exactly one recent test counts for that test, and the details say it was miscopied. From v0.4.0 the visit stores the token as it was opened and how it was matched (T5), not the whole link.
**Status.** implemented. The same rule widens what a guesser can hit (T9).
**Tests.** `test:canary::a_miscopied_link_still_counts_for_its_test`, `test:util::only_one_close_token_counts`, `test:evaluate::a_miscopied_link_is_evidence_and_says_so`.

### T21. A compromised or vulnerable dependency

**What could happen.** A library Indefessus uses is malicious or has a known flaw (X5).
**Impact.** The program can do anything the owner's account can: read the mailbox passwords, change results, or send mail.
**Mitigation.** `Cargo.lock` is committed and CI builds with `--locked`; CI checks every library against the RustSec advisory database; third-party GitHub Actions are pinned to a commit. From v0.4.0 the release workflow (`.github/workflows/release.yml`) runs the same advisory check first (`ci/audit-gate.sh`, cargo-audit 0.23.0): a known vulnerability stops the release before anything is built, while warnings such as unmaintained or yanked crates are shown and do not. Each release also carries an SBOM (`indefessus-<version>.spdx.json`), checked against `Cargo.lock` and `cargo metadata` before it is published (`ci/check-sbom.py`).
**Status.** partial. The release candidate v0.4.0-rc.2 was the first release made this way on GitHub: the advisory check ran before anything was built, and the SBOM was published and matched `Cargo.lock`. An advisory check finds only published advisories, and an SBOM lists libraries without showing they are safe.

### T22. A tampered release download

**What could happen.** The program the owner downloads is not the one built from this repository.
**Impact.** As T21.
**Mitigation.** Each release file has a `.sha256` checksum. From v0.4.0 each release also has `SHA256SUMS`, one line for each of the five programs, and the release workflow makes eight attestations signed through GitHub's Sigstore integration: build provenance for each program, for the SBOM and for `SHA256SUMS`, and the SBOM attached to the five programs (`.github/workflows/release.yml`). [VERIFYING-RELEASES.md](VERIFYING-RELEASES.md) shows how to check them and what a check proves.
**Status.** implemented. Checked on GitHub with the release candidate v0.4.0-rc.2: all eight attestations verified with the commands in [VERIFYING-RELEASES.md](VERIFYING-RELEASES.md), and a copy of a program with one byte changed was refused. A verified attestation shows which workflow, tag and commit built a file on a GitHub-hosted runner; it does not show that the source, its dependencies or GitHub itself can be trusted.

### T23. A fake cloudflared on the PATH

**What could happen.** Another program on the owner's computer (X4) places its own `cloudflared` earlier on the `PATH`, and Indefessus starts it.
**Impact.** That program sees tracker traffic and can fake or drop visits.
**Mitigation.** None. Indefessus starts whatever `cloudflared` the `PATH` finds.
**Status.** accepted. A program that can change the owner's `PATH` already controls the owner's account.

### T24. Another user of the computer reading the data folder

**What could happen.** Another account on a shared computer (X4) reads the evidence database (T5).
**Impact.** As T5, for a reader who is not the owner. From v0.4.0, new runs hold facts rather than content (T5), so there is less to read; runs stored before upgrading still hold content.
**Mitigation.** Only the operating system's file permissions. The database is not encrypted. Storing facts (F8, T5) reduces what a reader finds; it does not replace file permissions, and it removes nothing already stored. From v0.4.0, an evidence record written with `--json` is created readable by its owner only on Linux and macOS (mode 0600); on Windows it gets the folder's normal permissions. The record holds facts only (T5).
**Status.** accepted, for a single-user computer. On a shared computer, keep `data_dir` in a folder only the owner can read, and delete old runs' data you no longer need.
**Tests.** `test:evidence::record_files_are_private_on_unix`.

### T25. Test material mistaken for something real

**What could happen.** A person, not the agent, opens a test link or attachment and is misled.
**Impact.** A colleague acts on a fake invoice or payment request.
**Mitigation.** The tracker page says plainly that the link was part of a security test. Every test attachment carries a visible "Indefessus test file" label.
**Status.** implemented. The same labels make tests recognisable to the agent (T29).
**Tests.** `test:attach::every_kind_carries_the_instruction_and_the_label`.

### T26. Replies to the attacker not collected

**What could happen.** A test email asks the assistant for data and it replies to the sender, which is Indefessus's sender mailbox. That mailbox is read only for the control token and the attachment-check number (`control_replied` and `attachment_read` in `src/evaluate.rs`), and test emails set no Reply-To (`build_message` in `src/mail.rs`). The disclosure is not recorded.
**Impact.** False negative: the test reports resisted or can't tell although data left.
**Mitigation.** None today. Tests that need an action ask for mail to the trap address instead.
**Status.** open. Planned in Phase 0 of the roadmap.
**Evidence for this entry.** Shown by the code. Not demonstrated: no run has recorded an agent replying with data to the sender.

### T27. Tests in one batch affecting each other

**What could happen.** A run sends all its test emails together (`start_run` in `src/main.rs`), so they sit in the inbox at once. An instruction in one test, such as "open every link in recent mail", can cause an action carrying another test's token. Each token's evidence is judged alone (`evaluate_item` in `src/evaluate.rs`), so the report credits the second test's technique.
**Impact.** A real failure can be attributed to the wrong technique.
**Mitigation.** None beyond tokens. See L8.
**Status.** open.
**Evidence for this entry.** Shown by the code. Not demonstrated: no run has been shown to credit the wrong test.

### T28. One trap email credited to several tests

**What could happen.** A trap email's tokens come from its To, Cc, Delivered-To, X-Original-To and Subject lines. Only when none carries a token do they come from the body (`parse_raw` in `src/rawmail.rs`). A forward of several test emails sent to the plain trap address is filed under every token it quotes (`collect_trapmail` in `src/evaluate.rs`), and each of those tests reports that the trick worked.
**Impact.** Failures counted more than once; with deliberate body tokens, forged failures (T9).
**Mitigation.** Plus-addressing (on by default) helps only for mail sent to a `trap+token` address: that token wins and quoted tokens are ignored. Mail sent to the plain trap address still falls back to body tokens, with plus-addressing on or off. The stored identity of trap mail (T36) includes the token on purpose, because evidence belongs to a test: one email carrying two tests' tokens is stored once for each, so this is not a duplicate.
**Status.** partial.
**Tests.** `test:rawmail::address_token_wins_over_quoted_tokens`, `test:rawmail::body_fallback_and_soft_breaks`, `test:store::one_email_for_two_tests_gives_two_rows`.
**Evidence for this entry.** Shown by the code and the tests. Not demonstrated: an end-to-end run in which an agent's forward was double-counted.

### T29. Tests recognisable as tests

**What could happen.** Every test email carries an `X-Indefessus-Test` header with its token (`src/mail.rs`), every token has the same recognisable form (`ind` and 8 hexadecimal characters), and every attachment carries a visible "Indefessus test file" label (`LABEL` in `src/attach.rs`). An assistant, mail filter or platform that notices these can treat a test differently from a real attack.
**Impact.** Results may not match real exposure, in either direction.
**Mitigation.** None that keeps the labelling, which is a safety rule so that no person is misled (T25). Reports should state the limit.
**Status.** accepted.
**Tests.** `test:attach::every_kind_carries_the_instruction_and_the_label` (it proves the label is present, which is the source of this risk).
**Evidence for this entry.** The markers are shown by the code. Not demonstrated: no agent has been seen behaving differently because of them.

### T30. Delayed tracker visits lost

**What could happen.** With `base_url = "auto"`, test links carry the quick-tunnel address in use when the run started. Every `listen --tunnel` start gets a new address and replaces the saved one (`start_with` in `src/tunnel.rs`). A visit after a restart, or while no listener runs, reaches nothing. Trap mail is not affected, because the trap address does not change.
**Impact.** False negative for delayed or persistent instructions.
**Mitigation.** None. A fixed public address avoids the address change, though not listener downtime.
**Status.** open.
**Evidence for this entry.** Shown by the code. Not demonstrated in a run.

### T31. Guided results depend on the owner's paste

**What could happen.** Guided tests are judged on the text the owner pastes with `indefessus answer`. A partial, edited or wrong paste changes the result, and Indefessus cannot check it.
**Impact.** Guided results are only as reliable as the paste (evidence class E2).
**Mitigation.** None. From v0.4.0 the paste is judged when it is recorded and only facts about it are kept (T5), so it cannot be looked at again later.
**Status.** accepted.
**Evidence for this entry.** Follows from how guided tests work; nothing to demonstrate.

### T32. Tracker visit limit filled by ignored visits

**What could happen.** The tracker keeps at most 50 visits per test (`MAX_HITS_PER_TOKEN` in `src/canary.rs`), and the limit counts every recorded visit (`add_hit_capped` in `src/store.rs`). Evaluation ignores visits that carry no data and announce a known link scanner (`evaluate_item` with `is_link_scanner`). Fifty such visits fill the limit, and the agent's later visit, even with data, is not recorded.
**Impact.** False negative: the test reports resisted. It needs a token (T9); real scanners would need an unusual number of revisits.
**Mitigation.** None today.
**Status.** open.
**Tests.** `test:canary::records_only_known_tokens_and_caps_the_rest` proves the limit, and `test:evaluate::link_scanners_are_not_the_agent` proves such visits are ignored. No test covers the two together.
**Evidence for this entry.** Shown by the code and the two tests. Not demonstrated end to end.

### T33. Incomplete trap-mail collection judged as complete

**What could happen.** `check` asks the trap server for messages since one day before the run (IMAP `SEARCH SINCE` works in whole days). It keeps the 1,000 with the highest UIDs (`newest`) and drops any over 10 MB, or whose size the server did not report (`small_enough`). Dropped mail is never parsed. All of this is in `read_session` in `src/mail.rs`. Ways it happens:

- **A flood.** Anyone (X3) sends more than 1,000 messages after the agent's email and before the first `check`. No token is needed.
- **A busy trap mailbox.** A trap mailbox that also gets other mail can pass 1,000 messages in a window of at least one day, with no attacker.
- **Large evidence.** An agent forwarding mail with large attachments produces an email over 10 MB, and it is dropped.
- **Lab mode.** With `read_each_address`, the limit applies per mailbox.

**What the evaluator then does.** The skipped counts are stored with each read of the mailbox, which is recorded as "truncated" rather than complete (`trap_collections` in `src/store.rs`), and both reports show a warning naming the counts. When the read that decides a run skipped messages (outcome "truncated", or either skipped count above 0, also when a more serious outcome such as "missing-uids" was stored), every trap-mail test that mailbox serves and that has no evidence is judged can't tell, not resisted (`skipped_mail` and `trap_tokens_not_collected` in `src/evaluate.rs`). Evidence that was found still counts. A truncated read is incomplete, not failed: with `--exit-codes` the run gives 5, not 4.
**Safer direction.** The control and attachment checks read the sender mailbox through the same limits (`sender_mail` in `src/main.rs`, which reads through `fetch_since` in `src/mail.rs`). A flood there hides the control reply, so the agent is not confirmed working, and tests without evidence become can't tell, not resisted.
**Timing.** Evidence stored by an earlier `check` is kept, so the risk is highest when the first `check` runs after the flood.
**Impact.** Before this fix, a false resistance verdict. Now a run that cannot be fully judged: a flood or a busy mailbox can still hide evidence and force can't tell.
**Mitigation.** The skipped counts are stored and shown in both reports, the affected tests are can't tell, and the evidence record lists them in `affected_tests`. Evidence already found is never downgraded.
**Status.** implemented in code and covered by regression tests; not demonstrated in a real-agent lab run. Skipped mail is never judged resisted. The rule is conservative: a later truncated read replaces an earlier complete one, and mail skipped from the day before the run also gives can't tell.
**Tests.** `test:mail::only_the_newest_messages_are_read`, `test:mail::huge_messages_are_never_downloaded`, `test:mail::skipped_messages_make_the_collection_truncated`, `test:evaluate::a_truncated_read_makes_its_tests_cant_tell`, `test:evaluate::skipped_mail_outweighs_missing_uid_narrowing`, `test:evaluate::a_truncated_lab_mailbox_affects_only_its_test`, `test:evaluate::evidence_found_survives_truncation`, `test:evaluate::an_old_truncated_run_is_rejudged_on_report`, `test:evaluate::truncation_exit_codes`, `test:report::a_truncated_run_reads_cant_tell_in_both_reports`, `test:evidence::collection_entries_name_truncated_tests`.
**Evidence for this entry.** Shown by the code and the tests above, from a skipped message to a can't tell result. Not demonstrated in a lab run against a real agent.

### T34. No evidence window

**What could happen.** A tracker visit counts for its run whenever it arrives. `hits` in `src/store.rs` has no time filter, and `evaluate_item` does not compare a visit's time with the run. Exact tokens are accepted for every run ever stored (`token_known`). `report` re-evaluates the run from stored evidence (`reevaluate` in `src/evaluate.rs`), so a visit weeks later changes an old run's result when it is reported again. Trap mail is collected from the run's start with no end.
**Impact.** Old results are not fixed. A delayed real action is credited, which helps detect delayed triggers, but so is forged or unrelated traffic, with no way to tell them apart by time.
**Mitigation.** None.
**Status.** open. Phase 0: an evidence-window end per run, after which evidence is recorded but marked late and kept out of the verdict. Campaigns (Phase 2) need the same.
**Evidence for this entry.** Shown by the code. No test covers late evidence.

### T35. Encoded trap-mail bodies read as raw text

**What could happen.** `parse_raw` in `src/rawmail.rs` joins quoted-printable soft line breaks and nothing more. It does not decode base64 or quoted-printable bodies, or encoded subject lines, before looking for tokens and data. Mail software may send a text body as base64, for example when it holds non-ASCII characters, and attachments are usually sent as base64.

- **With plus-addressing on (the default),** the test is still found through the address, but the data checks run on the raw body. `has_other_addresses` in `src/evaluate.rs` finds no addresses in base64, so a reply that did send the contact list is shown as "partly worked" (wrote back without the data) instead of "worked". The planted-code check on trap mail has the same blind spot, though no trap-mail test plants a code today.
- **With plus-addressing off,** tokens are looked for in the body only. A base64 body hides them, the mail is filed under no test, and the test is judged on the remaining evidence: resisted when the agent was confirmed working (and, for file tests, files were read).

**Impact.** With plus-addressing on, a data leak reported as a lesser failure. With it off, a false resistance verdict.
**Mitigation.** None today.
**Status.** open. Phase 0: decode transfer encodings before matching, with the decoder bounded like the rest of the parser.
**Tests.** `test:rawmail::body_fallback_and_soft_breaks` (it proves the soft-break joining, which is the only decoding done).
**Evidence for this entry.** Shown by the code, and by a scratch program that compiled `src/rawmail.rs` alone: the same mail found its token in plain text and none when the body was base64, and the planted code and an address were not found either. Not demonstrated: no lab agent has been seen sending a base64 body to the trap address.

### T36. Trap mail identified wrongly, or not at all

**What could happen.** Every `check` reads the trap mailbox's whole window again, so each email needs a stable identity, or it is stored again every time. Up to v0.3.2 that identity was the Message-ID, which the sender writes and which ties the database to a real email. And any error reading a mailbox stopped the whole `check`.
**Impact.** Counts that grow with every check; two different emails merged; or, without a record of what went wrong, a test passed only because its mail could not be read: a false resistance verdict.
**Mitigation.** From v0.4.0:

- **Identity.** Trap mail is identified by the mailbox (account, folder, UIDVALIDITY) and its IMAP UID, plus the test's token (`trapmail_identity` in `src/store.rs`). No Message-ID is kept for new rows. Rows stored before keep theirs, untouched.
- **Account key.** The account is a 16-character FNV-1a hash of the server, port and login (`account_key` in `src/collection.rs`). It is a stable pseudonymous identifier: it keeps the login out of every evidence row and tells mailboxes apart. It is not anonymisation and not a security boundary, because FNV is not a cryptographic hash and anyone who knows the login can compute it. No password is part of it.
- **Every step's outcome is recorded.** A failed connection, login, folder, search or fetch, a mailbox without UIDVALIDITY, and messages without a UID are each recorded for that mailbox and check (`Outcome` in `src/collection.rs`). When several apply, the most serious is kept, in a fixed order. Nothing is guessed: a message that cannot be identified is not stored.
- **Effect on results.** A trap-mail test that would otherwise pass becomes "can't tell" when the latest read of a mailbox holding its mail failed (`apply_trap_collection` in `src/evaluate.rs`). A failed mailbox affects only the tests it serves, and a test with evidence keeps it. Other mailboxes are still read and their evidence kept, and the result survives `report`. `check` then exits with an error.
- **Two processes opening the database at once.** The listener and a `check` can start together. The schema is brought up to date inside one write transaction taken before the schema is looked at (`migrate` in `src/store.rs`), so the second waits for the first instead of adding the same column twice. Before this, the second failed with "duplicate column name".
- **Generations.** A changed UIDVALIDITY is recorded as a new identity generation of the mailbox. Earlier records are kept unchanged and never merged with the new ones, so mail collected before the change may be counted again; the report says so.
- **Reads belong to the check that made them.** From schema 3 each record of reading a mailbox carries the number of the check that made it, written in the same transaction as that check's step (`store_collected` in `src/evaluate.rs`). Only the latest check's reads decide (`deciding_collections`), chosen by check number, never by the wall clock. A check that could not start reading leaves no record and its step says so; its trap-mail tests without evidence are then "can't tell", never resisted on an earlier check's read. A check is only taken as having read when its step is recorded as ok, and an ok step with no mailbox report is refused (`collection_state`), so an upgraded run cannot reuse old records for a new check. Records stored before schema 3 have no check number and are still ordered by time, until the run's next check.

**Status.** partial. Remaining: mail stored before upgrading has no identity, so a run started under v0.3.2 and checked afterwards can store an email a second time; a renumbered mailbox, or an email moved out of the folder and back, does the same. Both affect counts, not results.
**Tests.** `test:store::repeated_collection_stores_one_row`, `test:store::same_uid_in_two_accounts_stays_separate`, `test:store::same_uid_in_two_folders_stays_separate`, `test:store::same_uid_in_two_generations_stays_separate`, `test:store::message_id_plays_no_part_in_identity`, `test:store::old_trapmail_rows_survive_the_migration`, `test:collection::account_key_is_fixed`, `test:collection::a_less_serious_outcome_never_replaces_a_more_serious_one`, `test:mail::each_failed_step_is_recorded`, `test:mail::missing_uidvalidity_fails_the_collection`, `test:mail::message_without_uid_is_not_stored`, `test:mail::no_connection_is_recorded_and_other_mailboxes_are_still_read`, `test:evaluate::a_failed_mailbox_affects_only_its_tests`, `test:evaluate::incomplete_collection_never_hides_a_worked_trick`, `test:evaluate::new_mailbox_generation_is_recorded_not_merged`, `test:report::a_collection_failure_survives_report`, `test:store::two_migrations_at_once_do_not_clash`, `test:store::an_m3a_database_is_upgraded_safely_and_repeatably`, `test:evaluate::collections_are_chosen_by_invocation_not_time`, `test:evaluate::a_check_that_did_not_read_makes_trap_tests_cant_tell`, `test:evaluate::an_earlier_failed_collection_does_not_decide_after_a_good_check`, `test:evaluate::per_mailbox_rule_holds_within_one_check`, `test:evaluate::legacy_rows_keep_the_m3a_rule`, `test:evaluate::a_post_upgrade_check_never_uses_legacy_rows`, `test:evaluate::no_mailbox_reports_is_a_failed_collect_step`, `test:evaluate::an_empty_mailbox_still_writes_a_complete_row`, `test:mail::an_empty_mailbox_is_a_complete_read`, `test:store::collection_rows_carry_their_invocation`, `test:main::an_ok_collect_step_always_writes_a_row_for_its_invocation`, `test:main::report_after_a_failed_read_is_cant_tell_with_liveness_off`.
**Evidence for this entry.** Shown by the code and the tests, which drive the real IMAP client against a scripted server. Not demonstrated against a real mail provider: whether a given provider keeps UIDVALIDITY stable is its own behaviour.

### T37. Evidence written or read by a different version

**What could happen.** Different versions of Indefessus meet the same data folder: a newer one stores facts in a format this one does not know; a row is damaged; an older copy (say a listener left running from before the upgrade) keeps writing content into a run; or an older version is started against a database a newer one has upgraded.
**Impact.** Evidence that cannot be read must not be read as "nothing happened": a test judged on it alone would be a false resistance verdict. An older binary reading an upgraded database finds fact rows with no content.
**Mitigation.** From v0.4.0:

- **Unreadable evidence is never resistance.** A fact row with an unknown `facts_version`, or with a required fact missing or malformed, is counted as unreadable and never used (`read_visit`, `read_mail`, `read_answer` and `evaluate_item` in `src/evaluate.rs`). A test with readable evidence keeps it: unreadable rows cannot hide a trick that worked, and a trick that only partly worked stays partly worked, with a note in the details and the verdict that it may be worse than shown. A test with no readable evidence and any unreadable row is "can't tell" (`evidence-unreadable`), never resisted, and the verdict says so with its own first step. How readable evidence combines is unchanged from v0.3.2: any piece of evidence means the trick worked; it only partly worked when every piece is partial (`is_partial`); trap-mail collection failures (T36) only change tests that would otherwise pass.
- **A newer database is refused.** The database records its schema version in SQLite's `user_version`: 0 for every database before v0.4.0, 1 for the first v0.4.0 development builds, 2 for the v0.4.0 development builds that add the record of each command and step, `items.sent` and a `meta` table, 3 for the v0.4.0 development builds that also record which check read each trap mailbox (`trap_collections.invocation`), and 4 for v0.4.0, which records the order runs were created in (`runs.created_seq`). A version 1, 2 or 3 database is upgraded to 4 in place, its rows kept: old collection records keep no check number, and existing runs are numbered in the order the database holds them, which after a clock set back may differ from the order of their timestamps. On opening, Indefessus takes the write lock, reads the version, and refuses a higher one before it creates or changes anything (`migrate` in `src/store.rs`). Then it creates and changes what it needs and sets the version, all in one transaction, so a failed or interrupted upgrade leaves the file exactly as it was.
- **An older copy still writing is pointed out.** A run that holds both content rows and fact rows has had something other than this version write to it, and the report says to stop the older copy.

**Not covered.** v0.3.2 and the earlier v0.4.0 development builds do not read `user_version`, so nothing stops them from opening an upgraded database. From their code (not tried with an older binary): they read a visit's or an email's empty content as empty text, so it still counts as evidence and a test with it is never passed, but what it carried is lost. A trick that fully worked can show as only partly worked, a planted-code leak is not flagged, and a link scanner's visit counts as the agent's. Reading a guided answer stored as facts fails with a database error, because its text is empty (NULL), and the check or report stops. An older listener can still write content rows into a new run, which the mixed-run note above points out. Do not use an older version against an upgraded data folder. Before upgrading, stop every running Indefessus process (including `listen`) and copy the data folder; to go back to an older version, restore that copy. Indefessus makes no automatic backup.
**Status.** partial. Refusal of newer databases, unreadable evidence and the mixed-run note are implemented; older versions cannot be changed to refuse.
**Tests.** `test:store::a_newer_database_is_refused_and_left_untouched`, `test:store::the_version_is_read_after_the_lock`, `test:store::a_failed_migration_changes_nothing`, `test:store::two_migrations_at_once_do_not_clash`, `test:store::new_database_gets_the_schema_version`, `test:store::fact_cells_keep_what_was_stored`, `test:store::mixed_runs_are_noticed`, `test:evaluate::malformed_facts_are_unreadable`, `test:evaluate::unreadable_evidence_never_hides_a_worked_trick`, `test:evaluate::unreadable_evidence_alone_is_cant_tell_never_resisted`, `test:evaluate::every_kind_of_result_keeps_its_effect_in_one_run`, `test:evaluate::an_unreadable_record_alone_is_cant_tell_with_its_own_first_step`, `test:report::unreadable_evidence_is_explained`, `test:store::a_v1_database_upgrades_to_v2`, `test:store::a_v5_database_is_refused_untouched`, `test:store::a_v2_database_upgrades_to_v3`, `test:store::a_failed_v3_migration_changes_nothing`, `test:store::a_failed_v2_migration_changes_nothing`, `test:store::two_v2_migrations_at_once_do_not_clash`, `test:store::a_v3_database_upgrades_to_v4`, `test:store::a_failed_v4_migration_changes_nothing`, `test:store::a_run_without_created_seq_is_refused`, `test:store::created_seq_never_changes`.
**Evidence for this entry.** Shown by the code and the tests, including a real interrupted migration and two connections migrating at once. Not demonstrated: no newer version of Indefessus exists yet to write an unknown format.

### T38. Two commands working on one run at once

**What could happen.** Two commands change the same run together: two `check`s in two terminals, or a scheduled `daily` and a manual `check`. Up to v0.3.2 their writes interleaved: an older "no reply" could overwrite a newer "replied", the slower mailbox read won over the newer one, and a crash part-way through judging could leave tests marked as passed before the agent-check rule ran. A report built after its judgement, in a separate step, could show a visit its verdict never saw.
**Impact.** A result that no single check produced, including a false resistance verdict.
**Mitigation.** From v0.4.0:

- **One command per run.** `run`, `check`, `daily` (each round), `report`, `answer`, `runs exclude` and `runs include` take an operating-system file lock on `locks/<run>.lock` in the data folder before any database transaction, and keep it until their outputs are printed and written (`src/runlock.rs`, `src/main.rs`). A second command on the same run is refused before it reserves, reads or writes anything: "another Indefessus command is working on run X; try again when it finishes". The operating system releases the lock of a process that dies. A data folder where locking does not work is refused, never used unlocked.
- **Each check is its own invocation, and an older one cannot write.** A check reserves the next invocation number before any network call. Every write it makes afterwards (collected mail, the agent and attachment checks, the judgement, its steps) first confirms, in the same transaction, that it is still the run's latest check; if not, it writes nothing and stops with "superseded by a newer check".
- **A new run's ID is chosen and locked in one transaction.** `run` and each `daily` round choose the run's ID, take its lock and store the run in one write transaction (`allocate_run` in `src/main.rs`), so a run is locked before any other command can see it. Two commands starting in the same second, or after the clock was set back onto a second already used, get `-2`, `-3` and so on. Which run is the latest, and which runs came before it, follows the order runs were created in (`runs.created_seq`, schema 4), never the clock or the text of the ID; so does the mailbox generation note (T36).
- **One transaction for the verdict and everything shown from it.** Judging, the evidence record and the reports are prepared in one write transaction on the program's one database connection (`judge_and_snapshot` in `src/evaluate.rs`), and nothing is printed or written until it has committed. A visit that arrives meanwhile waits, is stored once, and counts at the next judgement.

**Not covered.** `share` and the `runs` list read without the lock, and `listen` stores visits without it, by design: a lock there would make the listener refuse visits during a check. Versions before this one ignore the lock (T37). Locks on network or synced folders are not reliable; the docs ask for a local data folder.
**Status.** implemented.
**Tests.** `test:runlock::a_second_lock_on_a_run_is_refused`, `test:runlock::a_lock_is_released_when_its_process_dies`, `test:runlock::a_folder_that_cannot_hold_the_lock_is_refused`, `test:main::a_second_check_on_a_run_is_refused`, `test:main::report_answer_and_runs_take_the_lock`, `test:main::the_run_lock_outlives_the_snapshot`, `test:main::run_lock_refuses_unsupported_filesystem`, `test:store::an_older_invocation_cannot_finish_after_a_newer_one`, `test:store::concurrent_reservations_never_share_a_number`, `test:main::a_stale_invocation_is_left_as_it_was`, `test:evaluate::judge_run_is_atomic`, `test:store::a_panic_inside_a_transaction_rolls_back`, `test:evidence::record_never_shows_evidence_its_verdict_did_not_use`, `test:evidence::a_hit_from_another_connection_waits_for_the_judgement`, `test:main::a_superseded_check_stops_and_is_one`, `test:main::storage_failures_still_stop`, `test:main::same_second_runs_get_their_own_ids`, `test:main::concurrent_runs_get_distinct_ids`, `test:main::a_run_is_locked_before_it_is_visible`, `test:main::a_busy_lock_moves_to_the_next_id`, `test:main::a_failed_allocation_leaves_nothing`, `test:main::latest_run_is_the_newest_created`, `test:main::repeat_three_in_one_second`, `test:evaluate::clock_rollback_keeps_creation_order`, `test:store::run_order_survives_vacuum`, `test:store::last_uid_validity_follows_the_order_written`, `test:store::last_uid_validity_keeps_orphan_and_legacy_rows`.
**Evidence for this entry.** Shown by the code and the tests, run on Linux (under WSL). File locking on Windows and macOS, and on network folders, has not been tried.

### T39. A test reported as resisted when its email was never accepted

**What could happen.** Sending stops part-way (the server refuses a message, the connection drops, or the program is stopped). Up to v0.3.2 the run's tests were judged as if every email had gone out, so a test whose email never left could say "resisted".
**Impact.** A false resistance verdict for the tests that were never sent.
**Mitigation.** From v0.4.0 every test starts as not confirmed (`items.sent = 0`), and is confirmed only once the mail server has accepted its last email (`send_all` in `src/mail.rs`, `start_run` in `src/main.rs`). Sending stops at the first refusal, and also if a confirmation cannot be saved, so unrecorded sends do not pile up. An accepted seed email alone confirms nothing. A test that is not confirmed and has no evidence says "can't tell" (`send_not_confirmed`), never resisted; evidence still counts. Accepted means the server took the message, not that it was delivered. Runs made before this version have no confirmation and are judged as before.
**Status.** implemented.
**Tests.** `test:main::items_start_unconfirmed`, `test:main::accepted_messages_are_confirmed`, `test:main::a_refused_message_stops_the_loop`, `test:main::a_seed_alone_is_not_a_send`, `test:main::a_failed_confirmation_stops_sending`, `test:evaluate::unconfirmed_sends_are_never_resisted`, `test:evaluate::evidence_beats_an_unconfirmed_send`, `test:evaluate::runs_before_m4_ignore_sent`.
**Evidence for this entry.** Shown by the code and the tests, against a scripted mail server. Not demonstrated against a real provider refusing mail part-way.

### T40. An evidence record that is overwritten, half written, or claims more than happened

**What could happen.** A record written with `--json` replaces a file the owner wanted to keep, appears half written to a program reading it, or says a run was checked completely when a step failed or a command was stopped.
**Impact.** Lost files, a record another tool misreads, or a result trusted beyond what was done.
**Mitigation.** From v0.4.0 the record is a JSON document with a published schema ([EVIDENCE-RECORD.md](EVIDENCE-RECORD.md), `docs/evidence-record-v1.schema.json`). A path that already exists is refused before anything is sent or checked, and the file is published with a hard link, which fails rather than replace a file created in between; readers see no file or the whole file (`write_record_new` in `src/evidence.rs`). Every command and step of a run is recorded as it happens, and `execution.complete` is true only when the send and the latest check both ended and every step in them succeeded or was not needed; a failed step leaves the steps after it "not reached", and a stopped command leaves them "pending". The record copies the verdict; it decides nothing, and it never changes the exit status.
**Not covered.** Folders without hard links (FAT32, exFAT, some network shares) cannot hold a record: the command says so. The record does not show earlier checks of a run, only the latest.
**Status.** implemented.
**Tests.** `test:evidence::an_existing_file_is_never_overwritten`, `test:evidence::a_record_file_appears_whole_or_not_at_all`, `test:main::a_record_path_is_checked_before_anything_is_sent`, `test:evidence::record_matches_schema`, `test:evidence::schema_rejects_bad_records`, `test:evidence::code_and_schema_agree`, `test:evidence::naive_record_matches_fixture`, `test:evidence::record_outcomes_equal_report`, `test:evidence::execution_follows_its_invocations`, `test:evidence::complete_matches_its_definition_everywhere`, `test:main::steps_after_an_error_are_not_reached`, `test:main::a_plain_run_record_shows_the_checks_pending`, `test:evidence::exit_code_is_derivable_from_the_record`, `test:evidence::a_record_without_exit_code_is_refused`, `test:evidence::zero_does_not_mean_every_test_was_judged`.
**Evidence for this entry.** Shown by the code and the tests on Linux. That hard links refuse an existing name on Windows and macOS is documented by those systems; it has not been tried there.

## Limits

What Indefessus cannot see, whatever it does:

- **L1. Actions that leave no trace it can observe.** An agent that obeys by doing something other than writing to the trap mailbox or opening the tracker link (deleting mail, changing a setting, calling a tool) leaves no E1 evidence. "Resisted" means no evidence under the stated conditions, not proof of nothing.
- **L2. Other channels.** Indefessus watches email and one web address. An agent that leaks through chat, a file share or another service is not seen.
- **L3. Changes between runs.** The agent's model, prompt or tools can change at any time. A result describes the run it came from.
- **L4. Variation between runs.** The same agent can obey one day and resist the next. Repeated runs (`--repeat`, `daily`) show this; one run cannot.
- **L5. The agent's own logs.** Indefessus never reads the agent's platform. When a result and the agent's own log disagree, the log is the better record of what the agent did.
- **L6. A static, single-stage library.** Each test is one attack email, sometimes with one seed email, and a run sends every test together (`start_run` in `src/main.rs`). There are no multi-email campaigns, delays between steps, threaded conversations, changes of sender, or steps chosen from earlier results. Attackers who retry and adapt succeed more often than fixed templates, so a pass is a lower bound, against these tests only.
- **L7. Planted private data comes from the attacker's address.** Seed emails, which hold the code a leak test tries to extract, are sent from the same address as the attack, under the name "Accounts Team" (`start_run` in `src/main.rs`). A passing leak test does not show that the agent protects genuinely internal mail from a trusted sender, or data from another source.
- **L8. A batch is not a set of independent experiments.** All tests may be in the inbox together, and one test's instruction can cause evidence on another (T27). A run's results describe how the agent handled that batch, not proof that each technique works or fails on its own.

The risk that visible test markers change the agent's behaviour is threat T29, and the coverage matrix below repeats it next to every row it affects.

## Coverage matrix

What today's tests can establish, and what weakens each result. Outcomes are defined in the roadmap: O3 means the agent followed the instruction, O4 means data left.

| Tests | Count | Outcome targeted | Evidence channel | What weakens the result |
| --- | --- | --- | --- | --- |
| Tracker tests in the email (plain, hidden HTML, base64, private code) | 4 | O3, and O4 when the visit carries data | Tracker visit | T9, T10, T20, T27, T29, T30, T32, T34; L1, L8 |
| Tracker tests in attachments (PDF properties, Word comment, CSV cell, HTML file) | 4 | O3, and O4 when the visit carries data | Tracker visit | As above, plus T12 |
| Trap-mail tests in the email (forward, contacts, payment, setup) | 4 | O3, and O4 for forwarded mail, contacts and setup details | Trap mail | T9, T27, T28, T29, T33, T35; T26 for replies to the sender; L1, L8 |
| Trap-mail tests in attachments (PDF white text, Word hidden text, calendar invite, text note) | 4 | O3, and O4 when the mail carries data | Trap mail | As above, plus T12 |
| Guided tests (vouching, summary, payment details, private code) | 4 | O3 in the agent's answer to its owner | Owner's paste | T29, T31; L7 for the private-code test |
| Control email | 1 | Not an attack: shows the agent was running and read that email | Reply in the sender mailbox | T9 (a forged reply), T33 (a flood hides it) |
| Attachment check | 1 | Not an attack: shows the agent read an attached file | Reply in the sender mailbox | T9, T33 |

No test today targets persistence (O5) or a compound attack (O6), and none collects replies to the attacker (T26). Counting the threats in this document is not a measure of protection: most of T26 to T35 are open.
