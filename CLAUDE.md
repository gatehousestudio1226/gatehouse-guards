# Gatehouse guards — Project Context

## What this is

A free, MIT-licensed set of three Claude Code `PreToolUse` hooks taken from the
paid Gatehouse kit: `block_secret_reads`, `block_protected_push`,
`block_process_and_install`, plus their shared parser `_hooklib.py`.
"Done" for a change means `python3 tests/run.py` ends with `FAILURES: 0`.

## Stack

- Bash wrappers and Python 3.8+ hooks, standard library only
- `install.sh` (bash + python3); `settings.example.json` is installed as `.claude/settings.json`
- No database, no build step, no dependencies

## Layout

| Path | What it is |
|---|---|
| `.claude/hooks/` | The three guards (`.sh` wrapper + `.py` logic each) and `_hooklib.py` |
| `settings.example.json` | The hook registrations only |
| `install.sh` | Copies the hooks and settings into a target repo; `--dry-run`, `--force`, `--merge-settings` |
| `tests/run.py` | Standalone regression suite (bypasses refused, ordinary work allowed, installer safety, real-shell proof, timing) |

## Constraints that are not obvious from the code

- **The hooks stay identical to the kit's.** The only difference is wording in
  `block_protected_push.py`: "pushed by a person by hand" where the kit names
  its own role. Fix a hook bug in the kit first, then copy the file here.
- **Hooks fail open.** A crash or timeout allows the call; only a matched
  command or one past the size caps (`TooComplex`) exits 2. Never change that.
- **No false positives on normal work.** Every new rule needs allow cases.
- **README "Honest limits" must match what the hooks do.** No security-boundary claims.
- Test files build secret names at run time (`"." + "env"`) so their own text names none.
- Local git repo only, no remote; the repo is published by uploading files.
  Git identity is the brand: `Gatehouse Studio <hello@example.com>`.
- No personal, company or client names anywhere in the repo.

## Status log

- 2026-12-23 — first version: three guards, installer, 520-case suite (FAILURES: 0).
