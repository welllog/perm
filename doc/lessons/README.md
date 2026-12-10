# Lessons Learned Workflow

## Goal
Persist hard-won, recurring knowledge without bloating context: `INDEX.md` is the default lookup
surface; entry files load strictly on demand.

## Layout
- `doc/lessons/INDEX.md` — one line per entry: `- <id> | <keywords> | doc/lessons/<id>.md`. Always cheap to inspect.
- `doc/lessons/<id>.md` — one file per entry using the template below.
- `AGENTS.md` — trigger and pointer only; never embed entry bodies.

## Load Policy (mandatory for code/config changes and debugging)
1. **Scope**: Skip for pure Q&A or trivial prose edits.
2. **Never full-load** `doc/lessons/` and never read all entry files.
3. Before investigating or editing, inspect `doc/lessons/INDEX.md` (read directly when compact;
   grep with path/symbol/error/test tokens when large; skip repeat checks if already confirmed empty
   in the current session).
4. Open **only** matched `<id>.md` file(s). No match → proceed without reading entry files.
5. Never auto-inject lessons into `AGENTS.md`; keep local details out of always-on context.

## Capture Trigger (check before declaring done on debugging/change tasks)
Any one signal backed by concrete evidence (command output, commit hash, log slice, or entry id):

| Signal | Evidence |
| --- | --- |
| Same verification target failed >=2 times before passing | command + failure outputs |
| Same error signature reappeared after a fix attempt | identical error text/code, twice |
| Same path/hunk repeatedly fixed or reverted | in-session rework or `git log --oneline -20 -- <path>` |
| Non-obvious invariant or toolchain trap solved after multi-step debugging | root cause + verification output |
| Index lookup hit an existing entry needing new scope/evidence | entry id + new evidence |
| Fix conflicted with or was reverted by an `AGENTS.md` rule | rule number |

Exclude: one-shot trivial fixes, transient environment flakiness, secrets, or PII.

## Approval Gate & Index Sync
- Draft any new entry, update, rename, or deletion and present it to the user; write or delete **only
  after explicit approval**.
- Every approved change to `<id>.md` MUST synchronously update `doc/lessons/INDEX.md` (remove
  `- (no entries yet)` when adding the first entry; restore it if the last entry is deleted).
- The user may also request creating, updating, or deleting an entry at any time.

## Dedupe
When an existing entry covers the same root cause or symptom, update that `<id>.md` (append
evidence, refresh `updated`, and sync keywords in `INDEX.md`) instead of adding a near-duplicate.
Rename `<id>` only when it becomes misleading.

## Template (`doc/lessons/<id>.md`)
```markdown
# <short title>

- id: <kebab-case-id>
- keywords: <module/path | symbol | error code | error text | test name>
- created: YYYY-MM-DD
- updated: YYYY-MM-DD
- evidence: <commit hash / command / log ref>

## Symptom
## Root Cause
## Fix
## Prevention
## Affected Paths
```

## Promotion & Staleness
- Generalizable lesson → propose a single-line imperative under `AGENTS.md` `Strict Constraints & Rules`
  via its `Interactive Review & Approval` flow; keep local/module details in `doc/lessons/`.
- Propose deleting entries whose preconditions no longer hold (via the Approval Gate, syncing `INDEX.md`).
