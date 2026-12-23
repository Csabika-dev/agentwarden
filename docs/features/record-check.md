# The record checks itself

AgentWarden keeps an activity record: every entry carries a fingerprint (hash) of its own content and of
the entry before it. Somebody who changes one entry breaks that chain. Somebody who rewrites the whole
file, and the small file next to it that remembers where it ends, does not. For that case AgentWarden
writes a fingerprint of the record's newest entry into the system's own log, outside its data folder. This
part reads those fingerprints back and compares.

## What it does

- **At every start**, in the background: the start does not wait for it. Until there is a result, the page
  says "Checking the record…".
- **On one click**: **Settings > The record checks itself > Check now**. This also works during lockdown.
- **It says one sentence**, for example:
  - "The record is unchanged since 3 December."
  - "Record #1234 was changed after 5 December 14:02."
  - "The record was rewritten after 5 December 14:02: something in records #1201 to #1300 was changed, added
    or removed." (The chain fits, only the fingerprint does not. The exact entry cannot be told then.)
  - "The newest records are missing: on 5 December 14:02 the record went up to #1300, now it ends at #1250."
  - "The record's own chain fits together, but it could not be compared with the macOS log: …" It is never
    called intact when nothing could be compared.
- **Something does not match**: a critical entry in the record, and the light turns red. "Mark as seen"
  ends the red light until the next start. **I know about this** ends the alarm for this finding; the page
  goes on saying what is wrong, every start writes a medium entry about it, and another change raises a new
  alarm. AgentWarden's own entries after the change are not another change.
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
| 0 | Nothing wrong found in a full export |
| 1 | Changed, or not complete |
| 2 | Not a record |
| 3 | Nothing wrong found, but the file cannot tell whether entries are missing: the export of one sandbox, `audit.jsonl` itself, or an export made while the record already had a problem |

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
- "After 5 December 14:02" is the clock of this PC. If the clock was wrong then, so is the time. Which
  entries match does not depend on the clock.
- Tested against the real log on Windows only. On Linux and macOS the readers' parsing is tested with
  stand-in output, not against a real journal or macOS log.

## What is recorded

- `auditcheck.checked` once per start, with the sentence and the numbers.
- `auditcheck.mismatch` (critical), once per finding and start.
- `auditcheck.unclear` (medium), once per finding and start, until you say that you know about it.
- `auditcheck.known` when you say that you know about a finding, with a fingerprint of its own in the system's
  log.

## For developers

- Comparison: `warden_core::auditcheck` (pure): `check(&Input) -> Verdict`, `anchor_text` / `parse_anchor`,
  `log_id`, `try_change`, `check_file`. The chain itself is read by `warden_core::audit::scan`.
- Reading the system's log: `warden_platform::oslog::read`. It writes nothing.
- Daemon: `wardend/src/auditcheck.rs`. It keeps no file: whoever can change the record could change that too.
  The fingerprints are read before the record's length, so none can be newer than what is compared.
- API: `GET /api/auditcheck`, `GET /api/auditcheck/try`; for the signed-in person only:
  `POST /api/auditcheck/check`, `POST /api/auditcheck/known {key}`.
- Tests use a list in memory in place of the system's log. Unit tests never read the real one through this
  part, and write nothing into it.
