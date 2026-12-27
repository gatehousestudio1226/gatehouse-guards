# Gatehouse guards

Three Claude Code hooks that catch an agent's ordinary slips before they happen:
reading your `.env`, pushing to `main`, and killing every `node` process on the
machine. Plain bash and Python 3 standard library, no dependencies, MIT licensed.

```
BLOCKED: '.env' holds secrets and is never read by an agent; read .env.example for the variable names instead.
```

They are pattern checks on the text of a tool call, not a sandbox. Read
[Honest limits](#honest-limits) before you rely on them.

The owner of [Build with Claude](https://github.com/davepoon/buildwithclaude), a
public plugin marketplace, read the hook scripts before adding version 1.1.1:
[the check](https://github.com/davepoon/buildwithclaude/pull/1214#issuecomment-8095013637).

**Free, and they stay free.** They work on their own, and come from a whole team
of agents: one plans, two build, the others review, check security and test that
work. See
[one job done by it](https://github.com/gatehousestudio1226/setup-example/pull/4),
with the report of every check. The team is a
[kit for US$29](https://gatehousestudio.gumroad.com/l/kit?utm_source=github&utm_medium=readme&utm_campaign=guards), or we
[set it up in your repository](https://gatehousestudio.gumroad.com/l/setup?utm_source=github&utm_medium=readme&utm_campaign=guards) from US$149.

## The guards

Each guard is a `PreToolUse` hook: Claude Code runs it before the tool call, and
exit code 2 refuses the call and shows the agent the reason.

### `block_secret_reads`

Runs before Read, Grep, Glob, NotebookEdit, Bash and
`mcp__terminal__run_in_terminal`. Refuses reads of `.env`, `.env.*`,
`.env-*`, `*.env` (not `.example`, `.sample` or `.template`), private keys,
keystores, `.netrc`, `.pgpass`, `.git-credentials` and `~/.aws/credentials`.

A Read, Grep, Glob or NotebookEdit call is refused only when its `path`,
`file_path` or `glob` names one of these files. **A Grep that searches a whole
folder is not refused, and reads every `.env` file there that git does not
ignore**, so keep `.env*` in your `.gitignore`. The installer warns when it
finds one git does not ignore. On macOS, Linux and WSL, Claude Code leaves the
Grep tool out by default and searches with `grep` through Bash, which this guard
does check.

Refused:

```bash
cat .env
echo "$(cat .env.local)"          # substitutions inside quotes are read too
grep -r API_KEY .                 # recursive grep with no .env exclusion
```

Also refused: the Read tool on `.env`, `sh -c 'cat .env'`, heredocs and
`echo '…' | sh` fed to a shell, `git show HEAD:.env`, `node --env-file=.env`.

Allowed: `cat .env.example`, `ls -la .env`, `rm .env`, `cp .env.example .env`,
`rg process.env src`, `grep -r --exclude='.env*' API_KEY .`,
`grep -rn --include='*.ts' TODO src/`.

Note that `grep -rn TODO src/` counts as recursive and is refused; add an
`--include`, an `--exclude='.env*'`, or use `rg` (which skips dotfiles by default).

### `block_protected_push`

Runs before Bash and `mcp__terminal__run_in_terminal`. Refuses pushes it can
see would move a protected branch (default `main`, `master`, `staging`,
`production`) and `gh pr merge`.

Refused:

```bash
git push origin main
git push origin feature:refs/heads/main
git checkout main && git push origin HEAD   # push in a command that changes branch
```

Also refused: `git push --all` / `--mirror`, a bare `git push` whose push
config lands on a protected branch, git aliases that push, a branch name built
at run time (`git push origin $b`), `gh pr merge 12`, and `gh api` calls to a
pull request's `/merge`.

Allowed: `git push origin feature/x`, `git push -u origin HEAD` on a feature
branch, `git push origin $(git branch --show-current)` (resolved to the current
branch), `git push --tags`.

Any push in a command that also changes branch (`checkout`, `switch`,
`rebase`, …) is refused, even `git checkout -b feature/x && git push -u origin
feature/x`. Run the push in its own command.

### `block_process_and_install`

Runs before Bash and `mcp__terminal__run_in_terminal`. Written for setups
where several agents (or you and an agent) run dev servers on one machine.

Refused:

```bash
pkill -f node                        # matches every agent's server, not just yours
ps aux | grep vite | awk '{print $2}' | xargs kill
npm ci                               # in a main checkout: deletes node_modules under a running server
```

Also refused: `killall node`, `kill $(pgrep node)`, and `npm install` /
`nuxi prepare` while a dev server (nuxt, vite, next dev) is running from that
directory.

Allowed: `lsof -ti tcp:3000 -sTCP:LISTEN | xargs kill` (stop by port),
`kill 12345`, `npm install` with no dev server running there, and `npm ci`
inside a Claude Code worktree (`.claude/worktrees/…`), which has its own
`node_modules`.

## Install as a plugin

Requires `bash`, `python3` 3.8 or newer and `git`, on macOS or Linux (Windows:
use WSL). In a Claude Code session:

```text
/plugin marketplace add gatehousestudio1226/gatehouse-guards
/plugin install gatehouse-guards@gatehouse-studio
/reload-plugins
```

From your shell, put `claude` in front instead of the slash
(`claude plugin marketplace add …`), then start a new session. The plugin is on
in every project on your machine; add `--scope project` or `--scope local` to
the shell install to keep it to one repository.

Then check that it runs. Do this in a repository with **no real `.env`** in it,
so nothing leaks if a guard is not working. Ask Claude:

| Ask | What happens |
|---|---|
| Run `cat .env` | Refused with `BLOCKED: '.env' holds secrets …` |
| Run `git push --dry-run origin main` | Refused with `BLOCKED: … could move a protected branch` |
| Read `.env.example` | Works as usual |

**If the first one is not refused, the guards are not running.** Check that
`python3` is on your `PATH`: the hooks fail open, so without it they allow
everything, and a plugin install cannot check for it. `/plugin` lists load
errors under **Errors**.

What the plugin runs: the same three scripts in `.claude/hooks/` as the
installer below, and nothing else. They make no network requests and send
nothing anywhere. They run read-only `git` queries, `pgrep` and `lsof` to reach
a decision, and write only the crash log named under
[Honest limits](#honest-limits). The plugin always turns on all three guards;
to run only some of them, use the installer. It has been tested in Claude Code
in the terminal on macOS, not in the desktop app or Cowork.

The plugin does not warn you about a `.env` file that git does not ignore, as
the installer does. Add `.env*` to your `.gitignore` yourself.

### If you have both

A repository set up with `install.sh` keeps its own copy of the hooks, so with
the plugin on as well every check runs twice. That is slower but not harmful: a
call is refused if either copy refuses it. Keep one:

- **Keep the plugin:** delete the three `block_…` entries from the repository's
  `.claude/settings.json`, then the seven files (`block_*` and `_hooklib.py`)
  from its `.claude/hooks/`.
- **Keep the repository's copy:** turn the plugin off there with
  `claude plugin disable gatehouse-guards@gatehouse-studio --scope local`.

To remove a plugin installed for all your repositories:
`claude plugin uninstall gatehouse-guards@gatehouse-studio`. If you installed it
for one project, add `--scope project` or `--scope local`.

**Update if you have 1.1.0 or older:** a file in your repo could switch the guards
off without a word. [CHANGELOG.md](CHANGELOG.md) says how.

To update the plugin, run both lines, then start a new session. The first fetches
our list of versions; without it the second can say you already have the latest.

```bash
claude plugin marketplace update gatehouse-studio
claude plugin update gatehouse-guards@gatehouse-studio
```

Claude Code does not update plugins from this marketplace by itself unless you
turn that on. A copy made with the script is updated with
`bash install.sh --force --merge-settings /path/to/your-repo` from a fresh clone.

## Install with the script

This puts the hooks inside one repository, where you can commit them for
everyone who works on it. Same requirements as the plugin.

```bash
git clone https://github.com/gatehousestudio1226/gatehouse-guards && bash gatehouse-guards/install.sh /path/to/your-repo
```

That copies the hooks to `/path/to/your-repo/.claude/hooks/` and
`settings.example.json` to `.claude/settings.json`. Start Claude Code in that
repository and the guards run.

The installer never overwrites without asking:

| Flag | What it does |
|---|---|
| `--dry-run` | Lists what would be copied; changes nothing |
| (none) | Stops without changing a file if any target file already exists (a symbolic link counts) |
| `--merge-settings` | You already have a `.claude/settings.json`: adds the three hook entries to it (backed up first) and leaves everything else alone. Refuses a linked `settings.json`. A second run stops because the hook files now exist; `--force --merge-settings` refreshes them (backed up first) and adds no entry that is already there |
| `--force` | Backs up every conflicting file to `.gatehouse-backup/<timestamp>.XXXX/`, then overwrites it |

It also refuses to write through a linked `.claude/` folder that leads outside
your repository, warns if a settings file sets `disableAllHooks`, and warns
when it finds a `.env` file that git does not ignore. Add `.gatehouse-backup/`
to your `.gitignore`.

To install by hand instead, copy `.claude/hooks/` into your repository and the
`hooks` block of `settings.example.json` into `.claude/settings.json`.

## Set your protected branches

Add an `env` block to `.claude/settings.json` (it works for the plugin and the
installer alike; with the plugin, leave the `hooks` part out):

```json
{
  "env": { "GATEHOUSE_PROTECTED_BRANCHES": "main release" },
  "hooks": { … }
}
```

Space or comma separated. The list replaces the default, so name every branch
you want protected. Branch names are compared without regard to case.

To turn one guard off, delete its entry from `.claude/settings.json` (installer
only; the plugin runs all three).

## Tests

```bash
python3 tests/run.py
```

About 600 cases: every known bypass must be refused, ordinary work must be
allowed, no file of your repo may take the place of the guards' Python, the
installer's safety rules hold, and every path in the plugin's manifests exists. A real-shell group first proves
that each bypass really reads a canary `.env` or really moves a throwaway bare
remote's `main` in zsh and bash, then asserts the guard refuses it. Exits 1 on
any failure. The suite has been run on macOS; cases that need a tool your
machine lacks (`caffeinate` on Linux) are skipped and listed.

## Honest limits

**Turn on branch protection on your Git host.** That is the real control: it
holds whatever an agent types. The push guard is the early warning that stops
an ordinary slip before it reaches the remote.

These guards are guardrails for an agent's ordinary slips, a `cat .env` while
debugging or a `git push origin main` out of habit. They are **not a security
boundary** against an agent that is trying to get round them. Out of their
reach, or refused rather than read:

- **The hooks fail open.** If a hook crashes or times out, the call is
  allowed (crashes are logged to `~/.cache/gatehouse/hook-errors.log`), so a
  broken hook never locks you out. A command too large or tangled to check in
  time (over 64 KB, more than 64 heredocs, shells nested more than three deep)
  is refused as "too complex" instead of waved through.
- **Your `PATH` and your shell are trusted.** The guards start `bash`, `python3`,
  `git`, `pgrep` and `lsof` from your `PATH`. If a folder of the repo comes first
  on it (`./bin`, `node_modules/.bin`), a file there with one of these names runs
  instead and can switch a guard off. So can a `BASH_ENV` that points to a file in
  the repo. An active virtual environment is fine if its Python is 3.8 or newer.
- **Seeing a running dev server takes `pgrep` and `lsof`.** Slim Linux images have
  no `lsof`; there `npm install` is let through beside a running server.
- **Very long commands are slow to check:** thousands of `git push` or
  `git -C` parts, up to the 64 KB cap, can take the push check a minute or
  more. That is inside Claude Code's default hook timeout; do not set a lower
  `timeout` on these hooks, or a slow check lets the command through.
- **The Grep tool searching a folder reads `.env` files there unless git
  ignores them.** Claude Code's Grep includes hidden files and skips only
  git-ignored ones, and the guard refuses a Grep only when its `path` or
  `glob` names a secret. Keep `.env*` in `.gitignore`; the installer warns
  when it finds a `.env` file git does not ignore, the plugin does not.
- **The process guard reads only a few shapes:** `pkill -f` (any pattern),
  `pkill` or `killall` aimed at `node`, a kill fed by a name search for node,
  nuxt, vite or next, `npm ci` in a main checkout, and `npm install` /
  `nuxi prepare` beside a running dev server. Other process names
  (`pkill vite`, `killall nuxt`), `kill -9 -1`, a port kill without
  `-sTCP:LISTEN` (`lsof -ti:3000 | xargs kill` also stops clients connected to
  that port, such as your browser), and `yarn`, `pnpm` or `bun` installs pass.
- **Names built at run time:** a variable (`f=.env; cat $f`),
  `cat $(echo .env)`, piped input (`echo .env | xargs cat`), a script the agent
  wrote first and then runs, or code that assembles the name (`'.'+'env'`).
  Run-time push refspecs are refused rather than read, except the three
  current-branch idioms.
- **Commands that print or bundle files without naming them:** `env`,
  `printenv`, `docker compose config`, `find . -exec grep … {} +`,
  `tar`/`zip`/`rsync` of a whole folder, `git grep` on a `.env` you committed.
- **Interpreter code:** pushes made from inside Python or Node
  (`subprocess.run(['git','push',…])`) are not read. Literal secret names in
  `python -c` or `node -e` code are refused, so a harmless
  `python3 -c "print('add .env to .gitignore')"` is refused too.
- **Exotic shell grammar:** the hooks are not a shell. Unusual quoting, shell
  aliases and functions defined in the same command, and similar forms may slip
  past.
- **Other git clients and APIs:** a git alias defined in the same command, an
  existing alias that calls another alias to change branch, libgit2-based
  tools, `curl` to the GitHub API, or any other way to merge on your Git host
  except `gh pr merge` and `gh api …/merge(s)`.
- **Credential files other than** `.env` files, private keys, `.netrc`,
  `.pgpass`, `.git-credentials` and `~/.aws/credentials` (for example `.npmrc`,
  `*.tfvars`, Docker or `gh` config) are not covered. MCP file tools are not
  covered.
- **An agent can turn them off.** Nothing here stops an Edit, Write or Bash
  call from changing `.claude/settings.json` or the hooks themselves,
  setting `disableAllHooks`, or disabling the plugin. Review every change under
  `.claude/`. A repository you clone can do it too: its own `.claude/settings.json` may
  set `disableAllHooks` or turn the plugin off, and nothing tells you.

For real protection, keep secrets out of the working tree, protect branches on
your Git host, and review what your agents change.

## Support

Report a bug or a bypass by
[opening an issue](https://github.com/gatehousestudio1226/gatehouse-guards/issues).
These guards come from the paid Gatehouse agent-team kit: https://gatehousestudio.gumroad.com/l/kit?utm_source=github&utm_medium=readme&utm_campaign=guards

To see them inside a whole team, read
[setup-example](https://github.com/gatehousestudio1226/setup-example): a small
made-up app, set up and then worked on, as pull requests.

## License

MIT, see [LICENSE](LICENSE).
