"""Refuse agent pushes that could move a protected branch, and `gh pr merge`.

Protected branches are pushed by a person by hand. The list defaults to
main, master, staging and production; set GATEHOUSE_PROTECTED_BRANCHES (space or comma
separated) in the `env` block of .claude/settings.json to change it. There is
deliberately no override file: the agent being refused could create one itself.
The integration branch stays pushable — it is the normal target when an agent
is told to merge.

A push with no refspec is judged from remote.<name>.push, push.default and the
branch's upstream, including `git -c` overrides, --git-dir and GIT_DIR. Git
aliases are read once per repository. Branch names are compared without regard
to case. A branch name built at run time is refused, except the three
current-branch idioms ($(git branch --show-current), $(git rev-parse
--abbrev-ref HEAD), $(git symbolic-ref --short HEAD)), which resolve to the
current branch like HEAD; `git -C <dir>` inside an idiom is resolved against that
directory. A push in a command that also changes branch (checkout, switch, rebase,
worktree add, stash branch, branch -m, symbolic-ref, gh pr checkout) is refused
in any order, because nested shells and substitutions are read out of shell
order. A push that names the current branch (HEAD, @, an idiom, a bare push)
after a cd, pushd or popd is refused too. Another git client, or a merge through the GitHub
API other than `gh pr merge` / `gh api .../merge`, is out of reach.
"""
import sys

# The standard library first, this folder last: a json.py beside the hooks must not replace Python's own.
sys.path.append(sys.path.pop(0))

import fnmatch
import os
import re
import subprocess

import _hooklib as lib

HOOK = "block_protected_push"
DEFAULT_PROTECTED = ("main", "master", "staging", "production")
PROTECTED_ENV = "GATEHOUSE_PROTECTED_BRANCHES"


def protected_branches():
    """Branch names from the environment, else the defaults."""
    configured = [name for name in re.split(r"[\s,]+", os.environ.get(PROTECTED_ENV, "")) if name]
    return tuple(configured) or DEFAULT_PROTECTED


PROTECTED = protected_branches()
EVERY_BRANCH_FLAGS = {"--all", "--mirror", "--branches"}
PUSH_VALUE_OPTIONS = {"-o", "--push-option", "--receive-pack", "--exec"}
GIT_TIMEOUT_SECONDS = 1
# Each repository's aliases cost one git call; past this many the command is refused.
MAX_ALIAS_LOOKUPS = 16
MAX_ALIAS_DEPTH = 2
# `main~0`, `main^{}` and `main@{u}` style suffixes name the same branch.
REF_SUFFIX = re.compile(r"(?:\^\{\}|[~^][0-9]*|@\{[^}]*\})+$")
# A pull request's merge endpoint, and the repository merges endpoint (merges a head into a base).
GH_API_MERGE = re.compile(r"(?:^|/)(?:pulls/[^/\s]+/merge|merges)(?:$|[/?])")
# Subcommands that are never aliases, so no config lookup is spent on them.
GIT_BUILTINS = {"status", "log", "diff", "add", "commit", "checkout", "switch", "branch", "fetch",
                "pull", "merge", "rebase", "reset", "restore", "show", "stash", "tag", "remote",
                "config", "init", "clone", "rev-parse", "worktree", "cherry-pick", "grep",
                "ls-files", "blame", "mv", "rm", "clean", "describe", "submodule", "symbolic-ref"}
# Interpreter code is cut at quotes and separators into runs; each run is
# searched once for `git` and `push`, so the scan stays linear.
SOURCE_RUN = re.compile(r"[^'\"\n;|&)]+")
SOURCE_GIT = re.compile(r"\bgit\s")
SOURCE_PUSH_WORD = re.compile(r"\bpush\b")
MESSAGE = ("BLOCKED: '{command}' could move a protected branch (" + ", ".join(PROTECTED) + "); "
           "those are pushed by a person by hand and there is no override, by design. "
           "Push your task branch and open a pull request instead.")
RUNTIME_MESSAGE = ("BLOCKED: '{command}': branch name built at run time; write the branch name. "
                   "Only $(git branch --show-current), $(git rev-parse --abbrev-ref HEAD) and "
                   "$(git symbolic-ref --short HEAD) are resolved, to the current branch.")
# Stands in for a current-branch idiom; resolved like HEAD, against the push's repository
# and the directory the shell runs the idiom in. `git -C <dir>` idioms carry the
# directory hex-encoded in the marker (`..._AT_<hex>__`), so the text stays one plain word.
MARKER_PREFIX = "__GATEHOUSE_CURRENT_BRANCH"
CURRENT_BRANCH = MARKER_PREFIX + "__"
MARKER = re.compile(MARKER_PREFIX + r"(?:_AT_([0-9a-f]+))?__")
# A `-C` directory the idiom may name: quoted, or a bare word with no expansion or operator.
_IDIOM_DIRECTORY = r"""(?:'[^']*'|"[^"$`\\]*"|[^\s'"$`\\()<>;|&]+)"""
_IDIOM_BODY = (r"\s*git\s+(?:-C\s+(" + _IDIOM_DIRECTORY + r")\s+)?"
               r"(?:branch\s+--show-current|rev-parse\s+--abbrev-ref\s+(?:HEAD|@)"
               r"|symbolic-ref\s+(?:-q\s+)?--short(?:\s+-q)?\s+HEAD)\s*")
# Quoted or bare, $(...) or backticks; an escaped `\$(` belongs to an inner shell.
CURRENT_BRANCH_IDIOM = re.compile(
    r'(?<!\\)(?:"\$\(' + _IDIOM_BODY + r'\)"|\$\(' + _IDIOM_BODY + r'\)'
    r'|"`' + _IDIOM_BODY + r'`"|`' + _IDIOM_BODY + r'`)')
VARIABLE_REFERENCE = re.compile(r"\$(?:([A-Za-z_][A-Za-z0-9_]*)|\{([A-Za-z_][A-Za-z0-9_]*)\})")
RUN_TIME_CHARACTERS = ("$", "`", MARKER_PREFIX)
CURRENT_BRANCH_SHOWN = "$(git branch --show-current)"
BRANCH_CHANGE_MESSAGE = ("BLOCKED: '{command}': branch changes in this command (checkout, switch, rebase, "
                         "worktree add, stash branch, branch -m, symbolic-ref, gh pr checkout); run the "
                         "push in its own command.")
DIRECTORY_CHANGE_MESSAGE = ("BLOCKED: '{command}': directory changes earlier in this command (cd, pushd, "
                            "popd); run the push in its own command.")
# `git <subcommand>` forms that change the checked-out branch, by the action word they need, if any.
BRANCH_SWITCHING = {"switch", "rebase"}
BRANCH_SWITCHING_ACTIONS = {"worktree": "add", "stash": "branch"}
BRANCH_RENAME_FLAGS = {"-m", "-M", "--move"}
FILE_CHECKOUT_SEPARATOR = "--"
# Words that mark an alias expansion, or interpreter code, as changing branch or pushing.
BRANCH_CHANGE_WORD = re.compile(r"\b(?:checkout|switch|rebase|worktree|symbolic-ref)\b|\bbranch\s+-[mM]\b")
PUSH_WORD = re.compile(r"\bpush\b")
PUSH_SUBCOMMANDS = {"push", "send-pack"}
CURRENT_BRANCH_NAMES = {"HEAD", "@"}
GH_MESSAGE = ("BLOCKED: 'gh pr merge' (and gh api .../merge) is refused for agents; merges into protected branches "
              "are done by a person by hand. There is no override, by design.")


class RunTimeName(Exception):
    """A push argument whose value the shell builds at run time."""


class Repo:
    """Where git runs: the working directory and, when given, an explicit git dir."""

    def __init__(self, directory, git_dir=None):
        self.directory = directory
        self.git_dir = git_dir

    def key(self):
        return (self.directory, self.git_dir)


def git_output(repo, *arguments):
    """stdout of a git query against `repo`, or '' when it fails."""
    command = ["git", "-C", repo.directory]
    if repo.git_dir:
        command += ["--git-dir", repo.git_dir]
    try:
        result = subprocess.run([*command, *arguments], capture_output=True,
                                text=True, timeout=GIT_TIMEOUT_SECONDS)
    except Exception:
        return ""
    return result.stdout.strip() if result.returncode == 0 else ""


def is_protected(ref):
    """True when a destination ref, possibly a glob refspec, can name a protected branch.

    Compared casefolded: on a case-insensitive disk `MAIN` and `main` are one ref file.
    """
    ref = REF_SUFFIX.sub("", ref.casefold())
    for prefix in ("refs/", "heads/"):
        if ref.startswith(prefix):
            ref = ref[len(prefix):]
    return any(fnmatch.fnmatchcase(branch.casefold(), ref) for branch in PROTECTED)


def config_values(repo, overrides, key):
    """Every value of a git config key: the repo's own, then `git -c` overrides."""
    stored = git_output(repo, "config", "--get-all", key).splitlines()
    given = [value for name, value in overrides if name.lower() == key.lower()]
    return [value for value in stored + given if value]


def config_value(repo, overrides, key):
    """The effective (last) value of a git config key, or ''."""
    values = config_values(repo, overrides, key)
    return values[-1] if values else ""


def default_remote(repo, overrides, branch):
    """The remote a bare `git push` uses for `branch`."""
    keys = [f"branch.{branch}.pushRemote", "remote.pushDefault", f"branch.{branch}.remote"]
    for key in keys if branch else keys[1:2]:
        value = config_value(repo, overrides, key)
        if value:
            return value
    return "origin"


def local_protected_branch_exists(repo):
    """True when a protected branch exists locally (push.default=matching pushes it)."""
    names = git_output(repo, "for-each-ref", "--format=%(refname:short)", "refs/heads")
    return any(is_protected(name) for name in names.splitlines())


def implicit_push_targets_protected(repo, overrides, remote):
    """No refspec given: follow remote.<remote>.push and push.default as git would."""
    branch = git_output(repo, "symbolic-ref", "--short", "-q", "HEAD")
    if branch and is_protected(branch):
        return True
    remote = remote or default_remote(repo, overrides, branch)
    configured = config_values(repo, overrides, f"remote.{remote}.push")
    if configured:
        return any(is_protected(destination(refspec, repo)) for refspec in configured)
    mode = config_value(repo, overrides, "push.default").lower()
    if mode == "matching":
        return local_protected_branch_exists(repo)
    if mode in ("upstream", "tracking") and branch:
        return is_protected(config_value(repo, overrides, f"branch.{branch}.merge"))
    return False


def destination(refspec, repo):
    """The remote branch a refspec writes: `+src:dst`, `:dst` (delete), or `name`."""
    refspec = refspec.lstrip("+")
    source, _, target = refspec.partition(":")
    target = target or source
    if target in ("HEAD", "@"):
        target = git_output(repo, "symbolic-ref", "--short", "-q", "HEAD") or target
    elif target == CURRENT_BRANCH:
        target = git_output(repo, "symbolic-ref", "--short", "-q", "HEAD")
    return target


def is_marker(text):
    """True when text is wholly one current-branch marker."""
    return MARKER.fullmatch(text) is not None


def is_run_time(text):
    """True when text holds `$`, a backtick, or a current-branch idiom mixed with other text."""
    return any(marker in text for marker in RUN_TIME_CHARACTERS)


def refuse_run_time_names(arguments, refspecs):
    """Raise RunTimeName for any push argument built at run time.

    A refspec side that is wholly a current-branch idiom is allowed; anything
    else with `$` or a backtick may expand to other words, refspecs included.
    """
    for word in arguments:
        if word in refspecs:
            sides = word.lstrip("+").split(":")
            if any(not is_marker(side) and is_run_time(side) for side in sides):
                raise RunTimeName(word)
        elif is_run_time(word):
            raise RunTimeName(word)


def parse_push(arguments):
    """(every-branch flag seen, remote named by --repo or None, positionals) of push arguments."""
    positionals = []
    remote_name = None
    index = 0
    while index < len(arguments):
        word = arguments[index]
        if word in EVERY_BRANCH_FLAGS:
            return True, remote_name, positionals
        if word == "--repo" and index + 1 < len(arguments):
            remote_name = arguments[index + 1]
            index += 1
        elif word in PUSH_VALUE_OPTIONS:
            index += 1
        elif word.startswith("--repo="):
            remote_name = word.split("=", 1)[1]
        elif not word.startswith("-"):
            positionals.append(word)
        index += 1
    return False, remote_name, positionals


def push_refspecs(remote_name, positionals):
    """The refspecs among push positionals: all of them after --repo, else all but the remote."""
    return positionals if remote_name is not None else positionals[1:]


def push_targets_protected(arguments, repo, overrides=()):
    """True when `git push <arguments>` run against `repo` can move a protected branch."""
    every_branch, remote_name, positionals = parse_push(arguments)
    if every_branch:
        return True
    refspecs = push_refspecs(remote_name, positionals)
    refuse_run_time_names(arguments, refspecs)
    if "--tags" in arguments and not refspecs:
        # Only refs/tags/* is pushed; push.default and remote.<name>.push are not used.
        return False
    if refspecs:
        # A repeated refspec names the same branch; resolve each distinct one once.
        return any(is_protected(destination(refspec, repo)) for refspec in set(refspecs))
    remote = remote_name if remote_name is not None else (positionals[0] if positionals else None)
    return implicit_push_targets_protected(repo, list(overrides), remote)


def gh_arguments(words):
    """`gh` positionals after its global flags."""
    rest, skip_value = [], False
    for word in words[1:]:
        if skip_value:
            skip_value = False
        elif word in ("-R", "--repo", "-X", "--method", "-H", "--header", "-f", "-F", "--field",
                      "--raw-field", "--hostname", "-q", "--jq", "-t", "--template"):
            skip_value = True
        elif not word.startswith("-"):
            rest.append(word)
    return rest


def is_gh_merge(words):
    """`gh [flags] pr merge ...`, or `gh api` on a pull request's /merge endpoint."""
    if lib.basename(words[0]) != "gh":
        return False
    rest = gh_arguments(words)
    if rest[:2] == ["pr", "merge"]:
        return True
    return rest[:1] == ["api"] and any(GH_API_MERGE.search(word) for word in rest[1:])


class AliasCache:
    """Each repository's git aliases, read with one `git config --get-regexp` call."""

    def __init__(self):
        self.by_repo = {}

    def lookup(self, repo, name):
        key = repo.key()
        if key not in self.by_repo:
            if len(self.by_repo) >= MAX_ALIAS_LOOKUPS:
                raise lib.TooComplex(f"git aliases in more than {MAX_ALIAS_LOOKUPS} repositories")
            self.by_repo[key] = read_aliases(repo)
        return self.by_repo[key].get(name.lower(), "")


def read_aliases(repo):
    """{alias name: expansion} for a repository; the last definition wins, as in git."""
    aliases = {}
    for line in git_output(repo, "config", "--get-regexp", r"^alias\.").splitlines():
        key, _, value = line.partition(" ")
        aliases[key[len("alias."):].lower()] = value
    return aliases


def alias_expansion(subcommand, repo, overrides, aliases):
    """The expansion of a git alias, `-c alias.x=...` first, else ''."""
    given = [value for name, value in overrides if name.lower() == f"alias.{subcommand}".lower()]
    if given:
        return given[-1]
    return aliases.lookup(repo, subcommand)


def alias_refusal(words, subcommand, arguments, repo, overrides, context):
    """Refusal for a git alias that pushes, directly or through a `!` shell alias."""
    aliases, depth = context
    if not subcommand or subcommand in GIT_BUILTINS or depth >= MAX_ALIAS_DEPTH:
        return None
    expansion = alias_expansion(subcommand, repo, overrides, aliases)
    if expansion.startswith("!"):
        for inner, directory, environment in lib.commands_with_context(expansion[1:], repo.directory):
            if lib.basename(inner[0]) == "git":
                refusal = git_refusal(inner, directory, environment, (aliases, depth + 1))
                if refusal:
                    return MESSAGE.format(command=" ".join(words))
        return None
    expanded = lib.split_words(expansion)
    if expanded and expanded[0] == "git":
        expanded = expanded[1:]
    if not expanded or expanded[0] != "push":
        return None
    if push_targets_protected(expanded[1:] + list(arguments), repo, overrides):
        return MESSAGE.format(command=" ".join(words))
    return None


def git_refusal(words, directory, environment, context):
    """Refusal for one git command, alias expansions included, else None."""
    subcommand, arguments, work_dir, git_dir = lib.split_git(words, directory, environment)
    repo = Repo(work_dir, git_dir)
    overrides = lib.git_config_overrides(words)
    if subcommand == "send-pack":
        refs = [word for word in arguments if not word.startswith("-")][1:]
        refuse_run_time_names(arguments, refs)
        if "--all" in arguments or any(is_protected(destination(ref, repo)) for ref in refs):
            return MESSAGE.format(command=" ".join(words))
        return None
    if subcommand != "push":
        return alias_refusal(words, subcommand, arguments, repo, overrides, context)
    if push_targets_protected(arguments, repo, overrides) or \
            shell_branch_protected(arguments, directory, environment):
        return MESSAGE.format(command=" ".join(words))
    return None


def shell_branch_protected(arguments, directory, environment):
    """A current-branch idiom runs in the shell's directory, which `git -C` may not share.

    An idiom written with `git -C <dir>` is resolved against that directory instead.
    """
    git_dir = environment.get("GIT_DIR")
    # One git query per distinct idiom, however often it is repeated.
    encodings = {found.group(1) for word in arguments for found in MARKER.finditer(word)}
    for encoded in encodings:
        if encoded is None:
            repo = Repo(directory, lib.resolve_dir(directory, git_dir) if git_dir else None)
        elif git_dir:
            # Which repository `git -C` picks under GIT_DIR is not worth guessing.
            return True
        else:
            idiom_directory = decoded_directory(encoded)
            if idiom_directory is None:
                # Marker text the agent typed itself, not one this hook wrote.
                return True
            repo = Repo(lib.resolve_dir(directory, idiom_directory))
        if is_protected(destination(CURRENT_BRANCH, repo)):
            return True
    return False


def decoded_directory(encoded):
    """The directory a `..._AT_<hex>__` marker carries, or None when the hex is not ours."""
    try:
        return bytes.fromhex(encoded).decode("utf-8")
    except ValueError:
        return None


def idiom_marker(match):
    """CURRENT_BRANCH, or for a `git -C <dir>` idiom a marker carrying the directory."""
    directory = next((group for group in match.groups() if group is not None), None)
    if directory is None:
        return CURRENT_BRANCH
    if directory[0] in "'\"":
        directory = directory[1:-1]
    return f"{MARKER_PREFIX}_AT_{directory.encode('utf-8').hex()}__"


def with_current_branch(command):
    """The command with every current-branch idiom replaced by its marker."""
    return CURRENT_BRANCH_IDIOM.sub(idiom_marker, command)


def shown_marker(match):
    """The idiom a marker stands for, as the refusal message shows it."""
    encoded = match.group(1)
    if encoded is None:
        return CURRENT_BRANCH_SHOWN
    return f"$(git -C {decoded_directory(encoded) or '?'} branch --show-current)"


def backticks_as_substitutions(text):
    """`x` rewritten as $(x), so a backtick refspec stays one `$` word for the run-time check."""
    output, opened, index = [], False, 0
    while index < len(text):
        char = text[index]
        if char == "\\":
            output.append(text[index:index + 2])
            index += 2
            continue
        if char == "`":
            output.append(")" if opened else "$(")
            opened = not opened
        else:
            output.append(char)
        index += 1
    return "".join(output)


def resolve_variables(words, variables):
    """`$NAME` / `${NAME}` words whose variable holds a current-branch idiom become its marker."""
    resolved = []
    for word in words:
        match = VARIABLE_REFERENCE.fullmatch(word)
        name = match and (match.group(1) or match.group(2))
        value = variables.get(name, "") if name else ""
        resolved.append(value if is_marker(value) else word)
    return resolved


def command_lines(command):
    """The command itself, plus `git ... push ...` runs written inside python/node code."""
    yield command
    for source in lib.analyse(command).sources:
        for run in SOURCE_RUN.finditer(source):
            text = run.group(0)
            push = SOURCE_PUSH_WORD.search(text)
            if not push:
                continue
            # The `git` nearest before `push`, so `git git push` still starts at a git call.
            starts = [found.start() for found in SOURCE_GIT.finditer(text, 0, push.start())]
            if starts:
                yield text[starts[-1]:]


class CommandScope:
    """What the whole command does that a push inside it depends on; read once, on the first push."""

    def __init__(self, text, start, aliases):
        self.text, self.start, self.aliases = text, start, aliases
        self.changes_branch = None

    def branch_changed(self):
        """True when any part of the command changes the checked-out branch."""
        if self.changes_branch is None:
            self.changes_branch = command_changes_branch(self.text, self.start, self.aliases)
        return self.changes_branch


def changes_branch(subcommand, arguments):
    """True when `git <subcommand> <arguments>` changes the checked-out branch.

    `git checkout [<ref>] -- <paths>` only restores files and is let through.
    """
    positionals = [word for word in arguments if not word.startswith("-")]
    if subcommand == "checkout":
        return FILE_CHECKOUT_SEPARATOR not in arguments
    if subcommand in BRANCH_SWITCHING:
        return True
    if subcommand in BRANCH_SWITCHING_ACTIONS:
        return positionals[:1] == [BRANCH_SWITCHING_ACTIONS[subcommand]]
    if subcommand == "branch":
        return any(word in BRANCH_RENAME_FLAGS for word in arguments)
    if subcommand == "symbolic-ref":
        return len(positionals) >= 2
    return False


def alias_text(subcommand, repo, overrides, aliases):
    """The expansion of a git alias, '' for a builtin or an unknown name."""
    if not subcommand or subcommand in GIT_BUILTINS:
        return ""
    return alias_expansion(subcommand, repo, overrides, aliases)


def is_gh_checkout(words):
    """`gh [flags] pr checkout ...`."""
    return lib.basename(words[0]) == "gh" and gh_arguments(words)[:2] == ["pr", "checkout"]


def git_changes_branch(words, directory, environment, aliases):
    """True when one git command, or the alias it calls, changes the checked-out branch."""
    subcommand, arguments, work_dir, git_dir = lib.split_git(words, directory, environment)
    if changes_branch(subcommand, arguments):
        return True
    expansion = alias_text(subcommand, Repo(work_dir, git_dir), lib.git_config_overrides(words), aliases)
    return BRANCH_CHANGE_WORD.search(expansion) is not None


def source_changes_branch(source):
    """True when interpreter code holds a `git ...` run that names a branch-changing command."""
    for run in SOURCE_RUN.finditer(source):
        text = run.group(0)
        if SOURCE_GIT.search(text) and BRANCH_CHANGE_WORD.search(text):
            return True
    return False


def command_changes_branch(text, start, aliases):
    """True when any simple command, nested shell, substitution or interpreter code changes branch."""
    for words, directory, environment in lib.commands_with_context(text, start):
        if is_gh_checkout(words):
            return True
        if lib.basename(words[0]) == "git" and git_changes_branch(words, directory, environment, aliases):
            return True
    return any(source_changes_branch(source) for source in lib.analyse(text).sources)


def names_current_branch(subcommand, arguments):
    """True when a push's destination depends on the directory it runs in.

    That is a bare push, a HEAD / @ / current-branch refspec, or an alias (whose
    refspecs are not read here).
    """
    if subcommand not in PUSH_SUBCOMMANDS:
        return True
    every_branch, remote_name, positionals = parse_push(arguments)
    refspecs = push_refspecs(remote_name, positionals)
    if subcommand == "send-pack":
        refspecs = positionals[1:]
    if not refspecs:
        return not every_branch and "--tags" not in arguments
    sides = [side for refspec in refspecs for side in refspec.lstrip("+").split(":")]
    return any(REF_SUFFIX.sub("", side) in CURRENT_BRANCH_NAMES or MARKER_PREFIX in side
               for side in sides)


def order_refusal(words, directory, environment, aliases, scope, moves):
    """Refusal for a push that a branch change in the command, or an earlier cd, makes unreadable."""
    subcommand, arguments, work_dir, git_dir = lib.split_git(words, directory, environment)
    expansion = alias_text(subcommand, Repo(work_dir, git_dir), lib.git_config_overrides(words), aliases)
    if subcommand not in PUSH_SUBCOMMANDS and not PUSH_WORD.search(expansion):
        return None
    command = " ".join(words)
    if scope.branch_changed():
        return BRANCH_CHANGE_MESSAGE.format(command=command)
    if moves and names_current_branch(subcommand, arguments):
        return DIRECTORY_CHANGE_MESSAGE.format(command=command)
    return None


def check(payload):
    """Entry point: refuse the first push or merge that reaches a protected branch."""
    command = lib.shell_command(payload)
    if command is None:
        return None
    start = lib.start_directory(payload)
    context = (AliasCache(), 0)
    text = with_current_branch(command)
    texts = [text, backticks_as_substitutions(text)] if "`" in text else [text]
    for variant in texts:
        scope = CommandScope(variant, start, context[0])
        for line in command_lines(variant):
            refusal = line_refusal(line, start, context, scope)
            if refusal:
                return MARKER.sub(shown_marker, refusal)
    return None


def line_refusal(line, start, context, scope):
    """The first refusal among one line's simple commands, else None."""
    variables, moves = {}, []
    for words, directory, environment in lib.commands_with_context(line, start, variables, moves):
        if is_gh_merge(words):
            return GH_MESSAGE
        if lib.basename(words[0]) != "git":
            continue
        words = resolve_variables(words, variables)
        try:
            refusal = order_refusal(words, directory, environment, context[0], scope, moves) or \
                git_refusal(words, directory, environment, context)
        except RunTimeName:
            return RUNTIME_MESSAGE.format(command=" ".join(words))
        if refusal:
            return refusal
    return None


if __name__ == "__main__":
    sys.exit(lib.run(HOOK, check))
