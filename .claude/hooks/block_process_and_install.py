"""Refuse commands that break other agents' running work.

- `pkill -f` and `killall node` match by name, so they kill a sibling agent's
  server as readily as your own. Stopping by port touches only that server.
- `npm ci` deletes node_modules, which pulls the floor out from under any dev
  server in that checkout. A worktree has its own node_modules and is fine.
- `npm install` and `nuxi prepare` rewrite node_modules and .nuxt in place, so
  they are refused only while a dev server is running from that directory.

Known limitation, accepted: the search-then-kill rule looks at the whole
command line, so an unrelated `pgrep -f vite` next to `kill <pid>` is refused
too. Splitting it into two commands gets round it.
"""
import sys

# The standard library first, this folder last: a json.py beside the hooks must not replace Python's own.
sys.path.append(sys.path.pop(0))

import os
import re
import subprocess

import _hooklib as lib

HOOK = "block_process_and_install"
KILL_TARGETS = {"node"}
KILL_COMMANDS = {"kill", "pkill", "killall"}
# A name pattern this broad matches every agent's server, not just yours.
DEV_PROCESS_PATTERN = re.compile(r"node|nuxt|nuxi|vite|next", re.IGNORECASE)
NPM_CI = {"ci", "clean-install", "ic", "install-clean", "isntall-clean"}
NPM_INSTALL = {"install", "i", "in", "ins", "inst", "insta", "instal", "isnt", "isnta",
               "isntal", "isntall", "add"}
NPM_VALUE_OPTIONS = {"--workspace", "-w", "--registry", "--cache", "--userconfig",
                     "--loglevel", "--tag"}
NUXT_BINARIES = {"nuxi", "nuxt"}
DEV_SERVER_PATTERN = "nuxt|nuxi|vite|next dev"
PROBE_TIMEOUT_SECONDS = 1
WORKTREE_MARKER = "/.claude/worktrees/"
KILL_MESSAGE = ("BLOCKED: '{command}' kills processes by name, including other agents' servers; "
                "stop yours by port instead: lsof -ti tcp:<port> | xargs kill")
CI_MESSAGE = ("BLOCKED: npm ci deletes node_modules under any running server in {directory}; "
              "use npm install there, or run npm ci in a worktree.")
PIPE_MESSAGE = ("BLOCKED: killing what a name search for node/nuxt/vite/next finds hits other "
                "agents' servers too; stop yours by port: lsof -ti tcp:<port> | xargs kill")
INSTALL_MESSAGE = ("BLOCKED: '{command}' rewrites node_modules under the dev server running in "
                   "{directory} (pid {pid}); stop it by port first (lsof -ti tcp:<port> | xargs kill) "
                   "or use a worktree.")


def kill_refusal(words):
    """pkill -f (any pattern), or pkill/killall aimed at every node process."""
    head = lib.basename(words[0])
    if head not in ("pkill", "killall"):
        return None
    flags = [word for word in words[1:] if word.startswith("-")]
    targets = [word for word in words[1:] if not word.startswith("-")]
    full_match = head == "pkill" and any(
        flag == "--full" or (not flag.startswith("--") and "f" in flag[1:]) for flag in flags)
    if full_match or KILL_TARGETS.intersection(targets):
        return KILL_MESSAGE.format(command=" ".join(words))
    return None


def searches_dev_processes(words):
    """pgrep, or a grep fed by ps, given a pattern naming node/nuxt/nuxi/vite/next."""
    if lib.basename(words[0]) not in ("pgrep", "grep"):
        return False
    patterns = [word for word in words[1:] if not word.startswith("-")]
    return any(DEV_PROCESS_PATTERN.search(pattern) for pattern in patterns)


def kills_by_search(command_words):
    """`pgrep -f nuxt | xargs kill`, `kill $(pgrep node)`, `ps aux | grep vite | ... kill`."""
    heads = [lib.basename(words[0]) for words in command_words]
    has_ps = "ps" in heads
    searched = any(searches_dev_processes(words) for words in command_words
                   if lib.basename(words[0]) == "pgrep" or has_ps)
    return searched and bool(KILL_COMMANDS.intersection(heads))


def npm_action(words, directory):
    """('ci' | 'install' | 'prepare', target dir) for an npm/npx/nuxi call, else None."""
    head = lib.basename(words[0])
    if head in NUXT_BINARIES:
        rest = [word for word in words[1:] if not word.startswith("-")]
        return ("prepare", directory) if rest[:1] == ["prepare"] else None
    if head in ("npx", "pnpx"):
        rest = [word.split("@")[0] or word for word in words[1:] if not word.startswith("-")]
        is_prepare = rest[:1] and rest[0] in NUXT_BINARIES and rest[1:2] == ["prepare"]
        return ("prepare", directory) if is_prepare else None
    if head != "npm" or "-g" in words or "--global" in words:
        return None
    return npm_subcommand(words, directory)


def npm_subcommand(words, directory):
    """Classify `npm [--prefix X] <sub>`; the prefix moves the target directory."""
    index = 1
    while index < len(words):
        word = words[index]
        if word in ("--prefix", "-C") and index + 1 < len(words):
            directory = lib.resolve_dir(directory, words[index + 1])
            index += 2
            continue
        if word.startswith("--prefix="):
            directory = lib.resolve_dir(directory, word.split("=", 1)[1])
        elif word in NPM_VALUE_OPTIONS:
            index += 1
        elif not word.startswith("-"):
            if word in NPM_CI:
                return ("ci", directory)
            if word in NPM_INSTALL:
                return ("install", directory)
            rest = [item for item in words[index + 1:] if not item.startswith("-")]
            is_prepare = word in ("exec", "x") and rest[:1] and rest[0] in NUXT_BINARIES \
                and rest[1:2] == ["prepare"]
            return ("prepare", directory) if is_prepare else None
        index += 1
    return None


def is_main_checkout(directory):
    """A checkout whose git dir is its own common dir, outside .claude/worktrees.

    The path test matters: a full clone nested inside a worktree passes the
    git test. When git cannot answer, assume main checkout — the safe side.
    """
    if WORKTREE_MARKER in os.path.realpath(directory) + "/":
        return False
    try:
        result = subprocess.run(
            ["git", "-C", directory, "rev-parse", "--path-format=absolute",
             "--git-dir", "--git-common-dir"],
            capture_output=True, text=True, timeout=PROBE_TIMEOUT_SECONDS)
    except Exception:
        return True
    lines = result.stdout.splitlines()
    if result.returncode != 0 or len(lines) < 2:
        return True
    return os.path.realpath(lines[0]) == os.path.realpath(lines[1])


def dev_server_in(directory):
    """Pid of a dev server whose cwd is `directory` or below it; None if none or unknown."""
    try:
        found = subprocess.run(["pgrep", "-f", DEV_SERVER_PATTERN], capture_output=True,
                               text=True, timeout=PROBE_TIMEOUT_SECONDS)
        pids = [pid for pid in found.stdout.split() if pid.isdigit() and int(pid) != os.getpid()]
        if not pids:
            return None
        listed = subprocess.run(["lsof", "-b", "-a", "-d", "cwd", "-p", ",".join(pids), "-Fn"],
                                capture_output=True, text=True, timeout=PROBE_TIMEOUT_SECONDS)
    except Exception:
        return None  # detection failed: allow rather than guess
    target = os.path.realpath(directory)
    pid = None
    for line in listed.stdout.splitlines():
        if line.startswith("p"):
            pid = line[1:]
        elif line.startswith("n"):
            cwd = os.path.realpath(line[1:])
            if cwd == target or cwd.startswith(target + "/"):
                return pid
    return None


def install_refusal(words, directory):
    """Refusal for npm ci / install / nuxi prepare in a live main checkout, else None."""
    action = npm_action(words, directory)
    if not action:
        return None
    kind, target = action
    if not is_main_checkout(target):
        return None
    if kind == "ci":
        return CI_MESSAGE.format(directory=target)
    pid = dev_server_in(target)
    if pid:
        return INSTALL_MESSAGE.format(command=" ".join(words), directory=target, pid=pid)
    return None


def check(payload):
    """Entry point: the first refused simple command wins."""
    command = lib.shell_command(payload)
    if command is None:
        return None
    seen = []
    for words, directory in lib.commands_with_dirs(command, lib.start_directory(payload)):
        refusal = kill_refusal(words) or install_refusal(words, directory)
        if refusal:
            return refusal
        seen.append(words)
    return PIPE_MESSAGE if kills_by_search(seen) else None


if __name__ == "__main__":
    sys.exit(lib.run(HOOK, check))
