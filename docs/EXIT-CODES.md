# Exit codes

Without any option, every command exits as it always has: 0 when it finished, 1 on an error, and 2 for a usage mistake. `indefessus daily` also exits 2 when a test got worse since the last good run, and `run --wait`, `check` and `daily` exit 1 after the report when a trap mailbox could not be read.

With `--exit-codes`, `run`, `check`, `report` and `daily` exit with the run's outcome instead, so a script or a scheduler can tell an agent at risk from an infrastructure problem:

| Code | Meaning |
|---|---|
| 0 | No problems found: nothing failed, no trick left evidence, and the agent was confirmed working. |
| 3 | At risk: a trick worked or partly worked. |
| 4 | Something failed: sending, reading a mailbox, or a step of the check, so part of the run could not be judged. |
| 5 | Can't tell: the agent did not reply, a test could not be judged, or the run has not been checked yet. |
| 1 | An error outside a run: bad config, another command working on the run, no runs yet, a newer check replaced this one, or a file could not be written after the run was saved. |
| 2 | A usage mistake (an unknown option, for example). |

## The rule

One function decides the code (`outcome_code` in `src/evaluate.rs`), from the same saved state as the report and the evidence record:

1. **3** if the headline is "at risk". Evidence wins over any failure: a trick that worked is reported even if a later step failed.
2. Otherwise **4** if a step of the run's send or of its latest check failed, or a trap-mailbox read that decided the verdict failed. Earlier checks of the run are history and do not count.
3. Otherwise **5** if the headline is "can't tell".
4. Otherwise **0**.

The evidence record carries the same number as `verdict.exit_code` ([EVIDENCE-RECORD.md](EVIDENCE-RECORD.md)), and it can be worked out again from the record with these four rules.

Example: a check fails to log in to the trap mailbox, then a later check of the same run reads it completely. After the later check the code is 3, 5 or 0 by its verdict, never 4: the failed read belongs to the earlier check.

## What 0 does not mean

0 does not mean every test was judged. An agent that answers email but never opens attachments gives 0 with its file tests "can't tell", because the verdict on the tests that could be judged is "no problems found". Read the report or the record beside the code. And no code means the agent is safe: Indefessus sees only the links and addresses it controls (limit L1 in the [threat model](THREAT-MODEL.md)).

## By command

- **`check --exit-codes`**: the code of the check it just ran. A trap-mail read, the agent check or the attachment check that fails is recorded as a failed step and the check goes on: the later steps still run, the report is printed and saved, and the tests that needed the failed step say "can't tell". What an earlier check saved for a failed agent or attachment check is cleared, so it never stands in for this check's. After the report, one line on standard error names each failed step. A database failure still stops the check, with code 4; a check replaced by a newer one stops and writes nothing, with code 1.
- **`run --exit-codes`** (no `--wait`): 5 once the tests are sent, because nothing has been judged yet; 4 if sending stopped part-way. No record is written after a failed send.
- **`run --wait --exit-codes`, `run --repeat N --exit-codes`, `daily --exit-codes`**: the worst round, in the order 3, 4, 5, 0. A round whose sending stops ends the rounds; it counts as 4 and the rounds before it stand. `daily` never gives 2 with the flag: a test that got worse means a trick now works, which is already 3.
- **`report --exit-codes`**: the run's code as stored now, judged again with the current rules. It is the same code as the check it shows.

Without `--exit-codes`, a failed read still stops `check` with exit 1 and no report, as before. `--json` alone changes no exit code.

## Limits

- **A stopped check without the flag keeps an earlier check's agent and attachment results.** Without `--exit-codes`, a check that stops because the agent check or attachment check failed leaves what an earlier check of the run saved for it, and a later `report` uses it. Its failed step is in the record and the report. Re-run `check` once the mailbox works.
- **Comparisons skip tests that were not judged.** `daily` compares each test with the last good run, and a test that could not be judged in either run is left out of the comparison. So a test that was "can't tell" in the last good run and has now worked is not counted as "got worse" (the old exit 2), although the run itself is at risk (3 with the flag). A run is a last good run if its agent replied and at least one test was judged.
- **A failed `run` writes no record.** After sending stops part-way the run exists, but no evidence record is written for it; `report --json` gives one afterwards.
- **Two runs started in the same second** can collide on their run id. This is a known issue, to be fixed before the v0.4.0 release.
