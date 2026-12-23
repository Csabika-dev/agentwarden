# The record checks itself

AgentWarden keeps an activity record: every entry carries a fingerprint (hash) of its own content and of
the entry before it. Somebody who changes one entry breaks that chain. Somebody who rewrites the whole
file, and the small file next to it that remembers where it ends, does not. For that case AgentWarden
writes a fingerprint of the record's newest entry into the system's own log, outside its data folder. This
part reads those fingerprints back and compares.

## What it does

- **At every start**, in the background: the start does not wait for it. Until there is a result, the page
  says "Checking the record…", and nothing calls the record unchanged. A record of more than 10,000 entries is
  opened by its end: the newest 10,000 must fit each other, and the last one the small file next to the
  record. If they do not, everything is read before AgentWarden writes anything new.
- **It holds nothing up**: actions of your AI tools are checked and answered while the record is read, however
  long it is.
- **While the page is open**, the record's own chain is looked at again about once a minute. Up to where it was
  found to fit, that reads only what was added. The whole record is read again after five minutes, or later
  when it is so long that this would keep the PC busy (a reading of 2 seconds is repeated after 10 minutes).
  Asking for a check, an export and an incident report always read all of it.
- **On one click**: **Settings > The record checks itself > Check now**. This also works during lockdown.
- **It says one sentence**, for example:
  - "The record is unchanged since Dec 3."
  - "Record #1234 was changed after Dec 5, 14:02."
  - "The record was rewritten after Dec 5, 14:02: something in records #1201 to #1300 was changed, added
    or removed." (The chain fits, only the fingerprint does not. The exact entry cannot be told then.)
  - "The newest records are missing: on Dec 5, 14:02, the record went up to #1300, now it ends at #1250."
  - "The record's own chain fits together, but it could not be compared with the macOS log: …" It is never
    called intact when nothing could be compared.
- **Everywhere the same**: the light, the Activity page, the exported record, the readable report, an incident
  report and `warden-verify` on an export use one answer. It is made of the record's own chain, read for this
  answer, and of the last comparison with the system's log. A report waits up to 5 seconds for a comparison that
  is under way. They call the record:

  | Called | When |
  |---|---|
  | unchanged | It fits together, and the comparison found nothing. Or it began with this start of AgentWarden |
  | not compared yet | It fits together, and the comparison of this start is not finished |
  | not confirmed | It fits together, but there was nothing to compare it with: entries that were changed or removed while AgentWarden was stopped would not be noticed |
  | needs a look | "It cannot tell", below |
  | changed or damaged | The chain or the comparison does not fit. Also when you said that you know about it: whoever gets the file does not know |
  | not complete | New entries do not reach the disk |

- **How far it was checked**: the page says "78 entries (57 KB), the first 12 checked 5 minutes ago, 66 written
  since" when the last reading of the whole record is older than its newest entries.
- **Something does not match**: a critical entry in the record, and the light turns red. "Mark as seen"
  ends the red light until the next start. **I know about this** ends the alarm for this finding; the page
  goes on saying what is wrong, every start writes a medium entry about it (a critical one when the chain
  itself is broken), and another change raises a new alarm. AgentWarden's own entries after the change are not
  another change.
- **It cannot tell**: a medium entry and a yellow light, and the page says "Have a look" with both
  explanations. Three cases:
  - An earlier record is gone and everything in the folder seems to be new. That is what removing AgentWarden
    with its data looks like, and also what somebody can make it look like.
  - Fingerprints written under another folder's name fit only a part of the record: the folder is a copy of
    one that went on being used, or the record was changed.
  - Not every fingerprint could be read, because the system's log holds more than 200,000 lines in
    AgentWarden's name or took longer than 45 seconds. Nothing is called intact then.
- **Try it**: "Show me" copies the newest entries into memory, changes one digit and shows that it is
  noticed. The record itself is not touched.

## warden-verify: check an export without AgentWarden

`warden-verify` is a small separate program next to `wardend`. It needs no running AgentWarden, no settings
and no network, reads the one file it is given and writes nothing.

```
warden-verify agentwarden-forensic.ndjson
INTACT: all 13 records fit together, …
```

Change one character in a copy and run it again:

```
CHANGED: record #5 is not what AgentWarden wrote. Its content does not match its own fingerprint.
```

On Windows you can also drop the file onto the program. It ends with:

| Exit code | Meaning |
|---|---|
| 0 | Nothing wrong found in a full export, and AgentWarden called its record unchanged when it was exported |
| 1 | Changed, or not complete |
| 2 | Not a record |
| 3 | The entries in the file fit together, but that is not all there is to know: the export of one sandbox, `audit.jsonl` itself, or an export made when AgentWarden did not call its record unchanged. If it knew of a problem, the text begins with "HAVE A LOOK" and says which |

It checks the file alone and does not look at the system's log. Two things get past it:

- Somebody who recomputes every fingerprint after a change.
- Somebody who edits the **first line**. It says how many entries the file must have, and nothing protects it:
  with the right number in it, a shortened export is "INTACT" without recomputing anything.

So the program prints the number and the fingerprint of the last entry. Compare them with the same entry in
AgentWarden's activity list, or ask the sender for them another way.

## Where the fingerprints are, and who can read them

| System | Read back with | Rights |
|---|---|---|
| Windows | Windows Event Log API, Application log, source AgentWarden | Your own; no administrator |
| Linux | `journalctl -t agentwarden` | Your own user journal; where the system keeps none, membership in `systemd-journal`, `adm` or `wheel` |
| macOS | `log show` with a narrow filter: the last day, then 7, then 30 days | An administrator account. For others macOS returns an empty list without an error; AgentWarden says so |

Reading stops after 45 seconds or 200,000 lines (AgentWarden itself writes about 150 a day at most, plus one
per 1,000 entries). Then the result is "Have a look", not "intact". On a Mac, reading a longer period often
takes too long; the page says then how many days were looked at. When the system's log could
not be read to its end, the page says that too.

## Limits

- It shows that the record still **matches what was written down** in the system's log. It does not show that
  the record is complete, or that what an AI tool reported was true.
- The system's log reaches back only so far: it drops old entries when it is full. A change made before the
  oldest fingerprint that is left is not noticed by the comparison. The sentence says how far back it goes.
- Entries newer than the newest fingerprint are covered by the chain alone. Fingerprints are written at the
  start, at the end, on lockdown, and every 10 minutes or 1,000 entries in between.
- A program running as you can write entries into the system's log too. With that it can:
  - cause a false alarm;
  - fill the log until its oldest entries, and with them the older fingerprints, are dropped. When they are
    gone, nothing shows that they were there. The sentence then reaches back less far, and that is all;
  - imitate the fingerprint that belongs to an "I know about this", if it changes the record as well. Changing
    AgentWarden's folder alone is not enough. Settings shows since when AgentWarden believes that you know.

  It can also stop AgentWarden, or replace AgentWarden's programs. Nothing here prevents any of this. It cannot
  remove single fingerprints on Windows without administrator rights; on Linux and macOS that depends on who
  owns the journal's files.
- Somebody who changes an older entry **while AgentWarden is running** is noticed at the next reading of the
  whole record, not at once: the page can say "unchanged" for some minutes more. The answer names the time of
  the last full check.
- "I know about this" needs the system's log. Where it cannot be read back, the answer holds until the next
  start, and the same once its fingerprint has been dropped from the log.
- Fingerprints written by versions before this one do not name the record they belong to. They can confirm
  it, but a mismatch with them raises no alarm.
- **Record deleted, or whole folder deleted?** When other files in the folder are older than the record, only
  the record was deleted: an alarm. When everything is new, the light is yellow and you are asked. This rests
  on the times of the files and in the record, which any program running as you can set. So it decides only
  between red and yellow, never that all is well.
- When the system's log cannot be read, a deleted record is noticed only by those times.
- A data folder that is moved gets a new name in the system's log. Fingerprints under its old name still count
  when AgentWarden is started with the old path (a link in its place), when one of them fits the record, or
  when the record names that folder. If none of this is true, they are not used, and the page says how many
  there are.
- "After Dec 5, 14:02" is the clock of this PC. If the clock was wrong then, so is the time. Which
  entries match does not depend on the clock.
- Tested against the real log on Windows only. On Linux and macOS the readers' parsing is tested with
  stand-in output, not against a real journal or macOS log.

## What is recorded

- `daemon.start` at every start. `audit_chain_ok` in it is `null` when the record is long: it has not been read
  to its beginning then, and the result follows in the next entry.
- `auditcheck.checked` once per start, with the sentence and the numbers.
- `auditcheck.mismatch` (critical), once per finding and start.
- `auditcheck.unclear` (medium), once per finding and start, until you say that you know about it.
- `auditcheck.known` when you say that you know about a finding, with a fingerprint of its own in the system's
  log.

## For developers

- The record itself: `warden_core::audit::AuditLog`. `check_full()` reads all of it, `check()` what was added
  since the last check (or all of it when that is due, or when anything is not as it was), `standing()` answers
  from memory. What they compare with is copied under the log's lock; the file is read without it.
- Comparison: `warden_core::auditcheck` (pure): `check(&Input) -> Verdict`, `anchor_text` / `parse_anchor`,
  `log_id`, `try_change`, `check_file`. The chain itself is read by `warden_core::audit::scan`; `Reading` looks
  on, so the daemon reads the file once for both.
- Reading the system's log: `warden_platform::oslog::read`. It writes nothing.
- Daemon: `wardend/src/auditcheck.rs`. It keeps no file: whoever can change the record could change that too.
  The fingerprints are read before the record, so none can be newer than what is compared.
- API: `GET /api/auditcheck`, `GET /api/auditcheck/try`; for the signed-in person only:
  `POST /api/auditcheck/check`, `POST /api/auditcheck/known {key}`.
- One answer for all: `auditcheck::with_comparison(app, report)` joins a check of the chain with the last
  comparison. `state` is `unchanged`, `not_compared_yet`, `not_confirmed`, `needs_a_look`, `changed` or
  `not_complete`, and `says` the sentence. Whoever writes a new report goes through `auditcheck::full(app)`.
- API of the record: `GET /api/audit/verify` reads the whole record; `?quick=1` is for a page that asks again and
  again. `ok`, `state` and `says` are the joined answer. It also says which reading it was (`full`), when the whole
  record was last read (`checked`) and how much it covers (`bytes`). `GET /api/status` has the same without reading:
  `audit: {seq, head_hash, bytes, state, checked, checked_seq}`, `state` being `checking`, `intact`, `changed`,
  `unclear` or `unconfirmed`, and `checked_seq` the last entry that was there when the whole record was read.
- `node tests/record-load.mjs <folder with wardend.exe>` tries all this with 200,000 entries.
- Tests use a list in memory in place of the system's log. Unit tests never read the real one through this
  part, and write nothing into it.
