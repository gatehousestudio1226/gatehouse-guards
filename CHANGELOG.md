# Changelog

## 1.1.1 — 2026-12-25

### Fixed
- A file in your repo named like a Python module, such as json.py, could switch the guards off when
  PYTHONPATH contained its folder, such as `.` or `src`.
- So could a `sitecustomize.py` found the same way, a `.pth` file or `sitecustomize.py` in
  a virtual environment that was active, a `usercustomize.py` where `PYTHONUSERBASE` lay in
  the repo, a `PYTHONHOME` without a Python in it, `PYTHONINSPECT`, `PYTHONSAFEPATH`, and a `json.py` beside
  the hooks in `.claude/hooks/`.
- With asdf, or pyenv 2.4 and older, `python3` may not start in your repo; the guards then let everything
  through. They now try `/usr/bin/python3` too, and say so when no Python starts.
- `set -e` in a `BASH_ENV` file, or an exported `SHELLOPTS=errexit`, turned a refusal into a warning.
- A command with a letter that your language setting does not have went through unchecked.
- `install.sh`, run from inside a repo, ran a `json.py`, `random.py` or `types.py` that lay there.

1.0.0 and 1.1.0 are affected, as a plugin and with the script. No call was refused that should
have gone through; calls went through that should have been refused, and nothing told you.
The guards now start Python without these settings and files, and look for Python's own
modules first.

### Documented
- Two ways that remain, under Honest limits: a file named `python3` in a repo folder that
  comes first on your `PATH`, and a `BASH_ENV` that points into the repo.
- Without `lsof`, as in slim Linux images, the process guard cannot see a running dev server.

### Update
- **Plugin:** `claude plugin marketplace update gatehouse-studio`, then
  `claude plugin update gatehouse-guards@gatehouse-studio`, then a new session. Until now the
  README left out the first command; without it the second can answer that you are up to date.
- **Script:** `bash install.sh --force --merge-settings /path/to/your-repo` from a fresh clone.

## 1.1.0 — 2026-12-24
- The guards can also be installed as a Claude Code plugin. The hooks did not change.

## 1.0.0 — 2026-12-23
- First version: three guards, the installer and the tests.
