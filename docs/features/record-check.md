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
  - "The record is intact back to 3 December."
  - "Record #1234 was changed after 5 December 14:02."
  - "The record was rewritten after 5 December 14:02: something in records #1201 to #1300 was changed, added
    or removed." (The chain fits, only the fingerprint does not. The exact entry cannot be told then.)
  - "The newest records are missing: on 5 December 14:02 the record went up to #1300, now it ends at #1250."
  - "The record's own chain fits together, but it could not be compared with the macOS log: …" It is never
    called intact when nothing could be compared.
- **Something does not match**: a critical entry in the record, and the light turns red. "Mark as seen"
  ends the red light until the next start. **I know about this** ends the alarm for this finding; the page
  goes on saying what is wrong, and another change raises a new alarm.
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

It ends with 0 (nothing wrong found), 1 (changed or not complete) or 2 (not a record). On Windows you can
also drop the file onto the program. It takes the full export, the export of one sandbox (entries in between
are left out there, so it can check each entry but not that none is missing) and `audit.jsonl` itself.
It checks the file alone and does not look at the system's log: somebody who recomputes every fingerprint in
the file gets past it.

## Where the fingerprints are, and who can read them

| System | Read back with | Rights |
|---|---|---|
| Windows | Windows Event Log API, Application log, source AgentWarden | Your own; no administrator |
| Linux | `journalctl -t agentwarden` | Your own user journal; where the system keeps none, membership in `systemd-journal`, `adm` or `wheel` |
| macOS | `log show` with a narrow filter: the last day, then 7, then 30 days | An administrator account. For others macOS returns an empty list without an error; AgentWarden says so |

Reading stops after 45 seconds or 20,000 lines, and the page says when not everything was read.

## Limits

- It shows that the record still **matches what was written down** in the system's log. It does not show that
  the record is complete, or that what an AI tool reported was true.
- The system's log reaches back only so far: it drops old entries when it is full. A change made before the
  oldest fingerprint that is left is not noticed by the comparison.
- Entries newer than the newest fingerprint are covered by the chain alone. Fingerprints are written at the
  start, at the end, on lockdown, and every 10 minutes or 1,000 entries in between.
- A program running as you can write entries into the system's log too. It can cause a false alarm. It cannot
  take a fingerprint back out on Windows without administrator rights; on Linux and macOS that depends on who
  owns the journal's files. It can also stop AgentWarden, or replace AgentWarden's programs; nothing here
  prevents that.
- Fingerprints written by versions before this one do not name the record they belong to. They can confirm
  it, but a mismatch with them raises no alarm.
- When the whole data folder is deleted, the record begins again. AgentWarden notes that an earlier one
  existed, without an alarm: that is also what removing AgentWarden with its data looks like. When only the
  record was deleted, it is an alarm.
- A data folder that is moved gets a new name in the system's log, so older fingerprints no longer apply.
- "After 5 December 14:02" is the clock of this PC. If the clock was wrong then, so is the time. Which
  entries match does not depend on the clock.
- Tested against the real log on Windows only. On Linux and macOS the readers' parsing is tested with
  stand-in output, not against a real journal or macOS log.

## What is recorded

- `auditcheck.checked` once per start, with the sentence and the numbers.
- `auditcheck.mismatch` (critical), once per finding and start.
- `auditcheck.known` when you say that you know about a finding.
- `auditcheck.earlier_gone` when an earlier record of the folder is gone with the whole folder, once.

## For developers

- Comparison: `warden_core::auditcheck` (pure): `check(&Input) -> Verdict`, `anchor_text` / `parse_anchor`,
  `log_id`, `try_change`, `check_file`. The chain itself is read by `warden_core::audit::scan`.
- Reading the system's log: `warden_platform::oslog::read`. It writes nothing.
- Daemon: `wardend/src/auditcheck.rs`; remembered state in `<data>/auditcheck/state.json`. The fingerprints
  are read before the record's length, so none can be newer than what is compared.
- API: `GET /api/auditcheck`, `GET /api/auditcheck/try`; for the signed-in person only:
  `POST /api/auditcheck/check`, `POST /api/auditcheck/known {key}`.
- Tests use a list in memory in place of the system's log. Unit tests never read the real one through this
  part, and write nothing into it.
