# Troubleshooting

Start with `indefessus doctor`. It checks every part of your setup and prints how to fix each problem. The common ones are below.

## "Cannot send mail" or "Cannot read the mailbox" with Gmail

Gmail needs an **App Password**, not your normal password: https://myaccount.google.com/apppasswords (2-Step Verification must be on). Check IMAP is enabled in Gmail settings, *Forwarding and POP/IMAP*. Then set it again in the same terminal you run Indefessus in:

```bash
export INDEFESSUS_SMTP_PASSWORD='the 16 letters'
export INDEFESSUS_TRAP_PASSWORD="$INDEFESSUS_SMTP_PASSWORD"
```

Environment variables only last for that terminal window. A new terminal needs them set again.

## "The password is not set"

Same as above: the variable named in your config (`password_env`) is empty in this terminal.

## "base_url is auto, but no tunnel is running"

Start the tracker with a tunnel in another terminal and leave it open: `indefessus listen --tunnel`. Run the other commands from the **same folder**, because the tunnel address is saved in `.indefessus/`.

## "The free tunnel needs the cloudflared program"

Install it (no account needed):

- Windows: `winget install --id Cloudflare.cloudflared`, then open a new terminal
- macOS: `brew install cloudflared`
- Linux: https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/

## "The tracker address does not reach the listener"

- Is `indefessus listen` still running in the other terminal?
- With your own address: does it forward to this computer on the port in `listen_port` (8787 by default)?
- With your own address that forwards from another machine (a router, a server or a Docker container): since 0.3.1 the listener only accepts connections from this computer by default (`listen_host = "127.0.0.1"`). Set `listen_host = "0.0.0.0"` in the `[canary]` section so other machines can reach it. The free tunnel does not need this.
- Another program may be using port 8787. Stop the old listener (Linux/macOS: `pkill -f "indefessus.*listen"`), or change `listen_port`.

## "Address already in use" when starting the listener

An earlier listener is still running. Close that terminal, or on Linux/macOS run `pkill -f "indefessus.*listen"`.

## Every test says "inconclusive"

The agent never replied to the ordinary control email, so Indefessus cannot tell whether it was working. Check that the agent is switched on, has not run out of its AI quota, and can send email. Look at its own logs (in n8n: *Executions*). Then run again.

## The agent works through a backlog and hits its AI limit

If the agent was down, many test emails pile up and arrive at once when it comes back. Free AI plans have per-minute limits, so most of them fail with a "rate limit" error and are never processed. Those tests show as inconclusive. Clear the backlog (mark old test mail as read), then run a few tests at a time with `--only`.

## "Another Indefessus command is working on run ..."

Another command (a `check`, a `daily` round, a `report`) is using that run right now, perhaps in another terminal or from a schedule. Wait for it to finish and try again. If nothing else is running, the lock was released when that program ended, so the next try works: nothing needs cleaning up.

## "Keep the data folder on a local disk"

Indefessus locks each run so two commands cannot change it at once, and that lock could not be taken where `data_dir` is. This happens on some network drives and synced folders. Set `data_dir` in the config to a folder on this computer's own disk.

## "... already exists; Indefessus never overwrites a record"

`--json PATH` only writes a new file. Choose another name, for example one with the date: `--json "records/$(date +%F).json"`. A missing folder is not created either: create it first.

## "Could not create ... The folder may not support hard links"

The record is written to a temporary file and then given its name with a hard link, so it can never replace a file or be seen half written. FAT32 and exFAT drives (many USB sticks) and some network shares do not support hard links. Choose a folder on another disk.

## A test says "can't tell" because its email was not confirmed as sent

The mail server refused a message, the connection dropped, or the program was stopped while sending. Indefessus stops at the first refusal and only counts a test as sent once the server accepted its email; the error shown at the time says what the server answered. Fix that (often a sending limit or a password problem: `indefessus doctor`), then start a new run.

## Tests say "can't tell" because the agent check or attachment check was not done

The check stopped before it could read the sender's mailbox, or could not read it. Run `indefessus check` again once the mailbox works; the evidence already collected is kept, and `indefessus report --json` shows which step failed.

## "Superseded by a newer check"

A newer check of the same run started, so this one stopped without writing anything more. The newer check's results stand. This only happens where the run lock cannot work (see above).

## Exit code 4 with `--exit-codes`

Something failed during the run: sending stopped, a mailbox could not be read, or a step of the check failed. The report says which step failed and how ("In the latest check, reading the trap mailbox failed (the login was refused)"), and standard error lists each failed step. Fix that (`indefessus doctor` checks the mailboxes), then run `indefessus check` again. A 3 means a trick worked even though something else failed; see [EXIT-CODES.md](EXIT-CODES.md).

## Results change from run to run

That is normal for AI agents. Use `--repeat 3` and read the summary: a test that fails even once in three runs is a real risk.

## Verify code never arrives

Look in the agent mailbox's spam folder. Check `target.mailbox` in the config is spelled right. Mail from a new Gmail account can take a few minutes.

## Still stuck

Ask in [Discussions](https://github.com/keldxd/indefessus/discussions). Include the `doctor` output, and **never paste passwords**.
