# Security review

A pre-publication review of the guards, the installer and the README was run
on 2026-12-23. It found no Critical or High issue. What it found, and what was
done:

| Severity | Finding | Done |
|---|---|---|
| Medium | The Claude Code Grep tool searching a folder (no `path`, or a folder `path`, no `glob`) returns lines from a `.env` file there whenever git does not ignore it; the guard judges only the names in `path` and `glob`. The README implied Grep was covered. | Documented in the guard section and in Honest limits; the installer now warns when it finds a `.env` file git does not ignore. Keep `.env*` in `.gitignore`. |
| Low | The process guard reads fewer shapes than a reader might assume (`pkill vite`, `killall nuxt`, `kill -9 -1`, port kills without `-sTCP:LISTEN`, yarn/pnpm/bun installs pass). | Documented in Honest limits; pinned by allow cases in the tests. |
| Low | `--merge-settings` replaced a linked `.claude/settings.json` with a plain file (a dangling link with no message). | Refused with a message; nothing is changed. |
| Low | A hook entry that is not an object passed the pre-check, so the merge failed with a traceback after the hooks were copied. | Checked before any file is copied. |
| Low | The merged `settings.json` came out mode 0600; `--force` wrote through a hard-linked hook file. | The original mode is kept; each destination is removed before the copy. |
| Low | The timing tests used a 1 s budget and failed on a loaded machine. | Budget 10 s (the default hook timeout is 600 s); answer and timing are separate checks. |
| Info | README said a second `--merge-settings` run "adds nothing" (it stops, and its message suggested the flag already given); an exported `CDPATH` with a relative target gave a confusing refusal; the README did not list NotebookEdit and `mcp__terminal__run_in_terminal`. | README and installer message corrected; `CDPATH` cleared for every `cd`; tools listed. |

Not re-reviewed here: the hook parser and guard logic, which are unchanged
from the reviewed Gatehouse kit. The limits accepted there are listed in the
README under Honest limits.

Version 1.1.0 (the plugin packaging) was checked on 2026-12-24: no Critical, High
or Medium issue. The hook logic is unchanged. Three wording and metadata fixes
were made to the README and the plugin manifest.

Version 1.1.1 fixes faults that both earlier versions had, found on 2026-12-25: a file in
your repo named like a Python module, such as json.py, could switch the guards off when
PYTHONPATH contained its folder, and with asdf or an old pyenv the guards could fail to
start at all. `CHANGELOG.md` lists them, and the two ways that remain. Each fixed one has a
test in `tests/run.py` that fails on 1.1.0.

The guards are pattern checks, not a security boundary. Report a bypass by
opening an issue.
