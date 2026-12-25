"""Refuse reads of files that actually hold secrets: .env files, private keys, keystores.

Only names are enforced. Broad words such as token, password or secret stay
rule text: as basenames they would block ordinary source files such as
`token.service.ts` or a folder named after a token standard. Besides the .env
family and keys, a few files that only ever hold credentials are enforced
(.netrc, .pgpass, .git-credentials, ~/.aws/credentials); everything else
(.npmrc, *.tfvars, docker or gh config) is covered by the written rule only.

This is a pattern check on the command text. A name assembled at run time is
out of its reach; see "Honest limits" in the README.
"""
import sys

# The standard library first, this folder last: a json.py beside the hooks must not replace Python's own.
sys.path.append(sys.path.pop(0))

import fnmatch
import os
import re

import _hooklib as lib

HOOK = "block_secret_reads"
TEMPLATE_SUFFIXES = {"example", "sample", "template"}
ENV_SEPARATORS = ".-_~"
KEY_EXTENSIONS = (".pem", ".key", ".p12", ".pfx", ".jks", ".keystore")
SSH_KEYS = {"id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"}
CREDENTIAL_NAMES = {".netrc", ".pgpass", ".git-credentials"}
CREDENTIAL_PATHS = (".aws/credentials",)
# A glob is a secret glob when it would match one of these AND names its
# distinguishing part literally, so `*` alone never counts as targeting a key.
ENV_SAMPLES = (".env", ".env.local", ".env.production")
GLOB_SAMPLES = (
    [(sample, ".env") for sample in ENV_SAMPLES]
    + [("server" + ext, ext) for ext in KEY_EXTENSIONS]
    + [(name, name) for name in SSH_KEYS]
)
GLOB_CHARS = "*?[{"
MAX_BRACE_VARIANTS = 256
MAX_BRACE_GROUPS = 32
# Literal secret names inside python/node/ruby code: `.env` not preceded by a
# word character or a dot, so `process.env` and `os.environ` never match.
SOURCE_ENV = re.compile(r"(?:^|(?<=[^\w.]))\.env[\w.~-]*")
SOURCE_NAMES = re.compile(r"(?:^|(?<=[^\w.]))(?:id_(?:rsa|ed25519|ecdsa|dsa)|\.netrc|\.pgpass|"
                          r"\.git-credentials|\.aws/credentials)(?![\w.])")
# Commands that look at a name without reading the file's content.
# rm, touch and chmod change a file without reading what is in it.
METADATA_COMMANDS = {"ls", "test", "[", "[[", "stat", "echo", "printf", "rm", "unlink", "touch", "chmod"}
METADATA_GIT = {"check-ignore", "ls-files", "status", "rm"}
GREP_COMMANDS = {"grep", "egrep", "fgrep"}
PATTERN_FIRST_COMMANDS = GREP_COMMANDS | {"rg", "ag"}
PATTERN_SOURCE_FLAGS = ("-e", "-f", "--regexp", "--file")
# Only options that take a value in grep, rg and ag alike: treating a plain
# flag as one would shift the "pattern" onto the file name that follows.
GREP_VALUE_OPTIONS = {"-A", "-B", "-C", "-m", "-g", "--context", "--max-count", "--after-context",
                      "--before-context", "--glob", "--iglob", "--type", "--type-not",
                      "--max-columns", "--threads"}
FILE_MESSAGE = ("BLOCKED: '{name}' holds secrets and is never read by an agent; "
                "read .env.example for the variable names instead.")
RG_UNRESTRICTED_LONG = ("--no-ignore", "--hidden", "--unrestricted")
AG_UNRESTRICTED_LONG = ("--hidden", "--unrestricted", "--all-hidden")
GREP_INCLUDE = ("--include",)
# Names a recursive grep must never reach; an --include that matches none of them keeps it safe.
GREP_ENV_SAMPLES = (".env", ".env.local", "prod.env", ".env-local")
RG_MESSAGE = ("BLOCKED: rg with --hidden/--no-ignore/-u reads .env files; drop the flag or "
              "add -g '!.env*'.")
AG_MESSAGE = ("BLOCKED: ag with --hidden/-u reads .env files; drop the flag or add --ignore '.env*'.")
GIT_GREP_MESSAGE = ("BLOCKED: git grep --no-index (or --untracked --no-exclude-standard) reads "
                    "ignored files such as .env; search tracked files only.")
GREP_MESSAGE = ("BLOCKED: recursive grep would read .env files; use rg (it skips hidden "
                "and gitignored files) or add --exclude='.env*'.")


class TooManyVariants(Exception):
    """A brace pattern expands past MAX_BRACE_VARIANTS."""


def secret_basename(path):
    """Last component, split on '/' and on ':' as in `git show HEAD:.env`."""
    return re.split(r"[/:]", path.rstrip("/"))[-1]


def is_env_name(name):
    """.env, .env.local, .env-local, .env_prod, .env~, prod.env — not .env.example or .envrc."""
    if name == ".env":
        return True
    if name.startswith(".env") and len(name) > 4 and name[4] in ENV_SEPARATORS:
        parts = [part for part in re.split(r"[.\-_~]", name[5:]) if part]
        return not parts or parts[-1] not in TEMPLATE_SUFFIXES
    return name.endswith(".env") and not name.startswith(".")


def is_secret_name(path):
    """True when the path names a .env file, a private key, a keystore or a credential file."""
    name = secret_basename(path).strip().lower()
    if not name or any(char.isspace() for char in name):
        return False
    if is_env_name(name) or name in SSH_KEYS or name in CREDENTIAL_NAMES:
        return True
    if path.lower().rstrip("/").endswith(CREDENTIAL_PATHS):
        return True
    return not name.startswith(".") and name.endswith(KEY_EXTENSIONS)


def expand_braces(pattern, budget=None, depth=0):
    """Expand `{a,b}` alternatives the way a shell or ripgrep glob would, capped in count."""
    budget = budget if budget is not None else [MAX_BRACE_VARIANTS]
    if pattern.count("{") > MAX_BRACE_GROUPS:
        raise TooManyVariants()
    match = re.match(r"(.*?)\{([^{}]*)\}(.*)", pattern)
    if not match or depth > 8:
        budget[0] -= 1
        if budget[0] < 0:
            raise TooManyVariants()
        return [pattern]
    head, options, tail = match.groups()
    expanded = []
    for option in options.split(","):
        expanded.extend(expand_braces(head + option + tail, budget, depth + 1))
    return expanded


def glob_targets_secret(variant):
    """A glob matching a secret sample; one starting with '.' needs no literal token."""
    lowered = variant.lower()
    if lowered.startswith(".") and any(fnmatch.fnmatchcase(sample, lowered) for sample in ENV_SAMPLES):
        return True
    return any(token in lowered and fnmatch.fnmatchcase(sample, lowered)
               for sample, token in GLOB_SAMPLES)


def targets_secret(pattern):
    """True when a literal path or a glob points at a secret file."""
    if is_secret_name(pattern):
        return True
    try:
        variants = expand_braces(secret_basename(pattern))
    except TooManyVariants:
        return True  # too many alternatives to check: treat as a match
    for variant in variants:
        if any(char in variant for char in GLOB_CHARS):
            if glob_targets_secret(variant):
                return True
        elif is_secret_name(variant):
            return True
    return False


def is_exclusion(word, previous):
    """An argument that excludes files rather than naming one to read."""
    if word.startswith(("--exclude", "--ignore", "!")):
        return True
    if previous in ("--exclude", "--exclude-dir", "--ignore"):
        return True
    return previous in ("-g", "--glob", "--iglob") and word.startswith("!")


def word_targets_secret(word):
    """A shell word naming a secret, including `--flag=.env`, `@.env` and `-d@.env` forms."""
    candidates = [word]
    if "=" in word:
        candidates.append(word.split("=", 1)[1])
    candidates.extend(candidate.rsplit("@", 1)[1] for candidate in list(candidates) if "@" in candidate)
    return next((candidate for candidate in candidates if targets_secret(candidate)), None)


def excludes_every_env(glob_value):
    """A grep --exclude glob that covers both `.env` and `.env.local`."""
    return all(fnmatch.fnmatchcase(sample, glob_value) for sample in (".env", ".env.local"))


def is_recursive_grep_option(word, following):
    """-r, -R, --recursive, -d recurse, -drecurse, --directories=recurse."""
    if word in ("--recursive", "--dereference-recursive", "--directories=recurse", "-drecurse"):
        return True
    if word in ("-d", "--directories") and following == "recurse":
        return True
    return bool(re.fullmatch(r"-[A-Za-z]+", word)) and ("r" in word or "R" in word) \
        and not word.startswith("-d")


def grep_exclusion_value(word, previous):
    """The glob of `--exclude=X` or `--exclude X`, else None."""
    if word.startswith("--exclude="):
        return word.split("=", 1)[1]
    return word if previous == "--exclude" else None


def grep_filter_rules(words):
    """[(kind, glob)] for --include / --exclude in order; brace forms expanded as the shell would."""
    rules, previous = [], None
    for word in words[1:]:
        for kind in ("include", "exclude"):
            value = None
            if word.startswith(f"--{kind}="):
                value = word.split("=", 1)[1]
            elif previous == f"--{kind}":
                value = word
            if value is not None:
                rules.extend((kind, variant) for variant in expand_braces(value))
        previous = word
    return rules


def includes_skip_every_env(words):
    """True when grep's --include/--exclude order leaves every .env-style name unread.

    The last matching rule decides a name. A name no rule matches is skipped only
    when the first rule is an --include (GNU grep; BSD grep skips it whenever any
    --include is given, so this is the stricter reading).
    """
    rules = grep_filter_rules(words)
    if not rules or rules[0][0] != "include":
        return False
    for sample in GREP_ENV_SAMPLES:
        matching = [kind for kind, glob in rules if fnmatch.fnmatchcase(sample, glob)]
        if matching and matching[-1] == "include":
            return False
    return True


def unsafe_recursive_grep(words):
    """Recursive grep with no exclusion covering every .env file (--exclude-dir never counts).

    A later --include wins over an earlier --exclude in grep, so it cancels the exclusion.
    """
    if lib.basename(words[0]) not in GREP_COMMANDS:
        return False
    recursive = excluded = False
    previous = None
    for index, word in enumerate(words[1:], start=1):
        following = words[index + 1] if index + 1 < len(words) else None
        recursive = recursive or is_recursive_grep_option(word, following)
        value = grep_exclusion_value(word, previous)
        if value is not None and excludes_every_env(value):
            excluded = True
        elif word.startswith(GREP_INCLUDE):
            excluded = False
        previous = word
    if not recursive or excluded:
        return False
    try:
        return not includes_skip_every_env(words)
    except TooManyVariants:
        return True


def unsafe_git_grep(words):
    """`git grep --no-index`, or `--untracked --no-exclude-standard`: both read ignored files."""
    if lib.basename(words[0]) != "git":
        return False
    subcommand, arguments, _, _ = lib.split_git(words, ".")
    if subcommand != "grep":
        return False
    return "--no-index" in arguments or (
        "--untracked" in arguments and "--no-exclude-standard" in arguments)


def unsafe_unrestricted_ag(words):
    """ag told to search hidden files, with no --ignore pattern covering .env files."""
    if lib.basename(words[0]) != "ag":
        return False
    unrestricted = excluded = False
    previous = None
    for word in words[1:]:
        if word.startswith(AG_UNRESTRICTED_LONG):
            unrestricted = True
        elif re.fullmatch(r"-[A-Za-z]+", word) and "u" in word:
            unrestricted = True
        value = word.split("=", 1)[1] if word.startswith("--ignore=") else (
            word if previous == "--ignore" else None)
        if value and lib.basename(value).startswith(".env") and "*" in value:
            excluded = True
        previous = word
    return unrestricted and not excluded


def rg_glob_value(word, previous):
    """The glob an rg argument passes, in `-g X`, `-gX`, `--glob X` or `--glob=X` form."""
    if previous in ("-g", "--glob", "--iglob"):
        return word
    for prefix in ("--glob=", "--iglob="):
        if word.startswith(prefix):
            return word[len(prefix):]
    if word.startswith("-g") and len(word) > 2 and not word.startswith("--"):
        return word[2:]
    return None


def excludes_env(glob_value):
    """`!.env*`, `!**/.env*` and similar negated globs covering every .env file."""
    if not glob_value or not glob_value.startswith("!"):
        return False
    name = lib.basename(glob_value[1:])
    return name.startswith(".env") and "*" in name


def unsafe_unrestricted_rg(words):
    """rg told to search hidden or ignored files, with no glob excluding .env files.

    Plain rg skips both, which is why it is the recommended search; these flags
    undo exactly that.
    """
    if lib.basename(words[0]) != "rg":
        return False
    unrestricted = excluded = False
    previous = None
    for word in words[1:]:
        if word.startswith(RG_UNRESTRICTED_LONG):
            unrestricted = True
        elif re.fullmatch(r"-[A-Za-z.]+", word) and ("u" in word or "." in word):
            unrestricted = True  # -u, -uu, -uuu, and -. (short for --hidden)
        if excludes_env(rg_glob_value(word, previous)):
            excluded = True
        previous = word
    return unrestricted and not excluded


def reads_nothing(words):
    """Commands that only inspect names, so naming a secret is harmless."""
    head = lib.basename(words[0])
    if head in METADATA_COMMANDS:
        return True
    subcommands = [word for word in words[1:] if not word.startswith("-")]
    return head == "git" and bool(subcommands) and subcommands[0] in METADATA_GIT


def search_pattern_index(words):
    """Index of the search pattern in a grep/rg/ag call: it is text, not a file to read."""
    if lib.basename(words[0]) not in PATTERN_FIRST_COMMANDS:
        return None
    if any(word.startswith(PATTERN_SOURCE_FLAGS) or re.fullmatch(r"-[A-Za-z]*[ef]", word)
           for word in words[1:]):
        return None  # the pattern comes from -e/-f, so every positional is a path
    index = 1
    while index < len(words):
        word = words[index]
        if word == "--":
            return index + 1 if index + 1 < len(words) else None
        if word in GREP_VALUE_OPTIONS:
            index += 2
        elif word.startswith("-") and word != "-":
            index += 1
        else:
            return index
    return None


def has_target_directory(words):
    """`cp -t DIR` or `cp --target-directory=DIR`: every positional is a source."""
    return any(word.startswith("--target-directory") or re.fullmatch(r"-[A-Za-z]*t", word)
               for word in words[1:])


def readable_words(words):
    """The words of a command that may name a file it reads."""
    skipped = search_pattern_index(words)
    candidates = [word for index, word in enumerate(words) if index != skipped]
    if lib.basename(words[0]) == "cp" and len(candidates) > 1 and not has_target_directory(words):
        candidates = candidates[:-1]  # the destination is written, not read
    return candidates


def command_refusal(words):
    """Refusal for one simple command, else None."""
    if unsafe_recursive_grep(words):
        return GREP_MESSAGE
    if unsafe_unrestricted_rg(words):
        return RG_MESSAGE
    if unsafe_unrestricted_ag(words):
        return AG_MESSAGE
    if unsafe_git_grep(words):
        return GIT_GREP_MESSAGE
    if reads_nothing(words):
        return None
    previous = None
    for word in readable_words(words):
        if not is_exclusion(word, previous):
            hit = word_targets_secret(word)
            if hit:
                return FILE_MESSAGE.format(name=secret_basename(hit))
        previous = word
    return None


def source_refusal(source):
    """Refusal for interpreter code that names a secret file literally, else None."""
    for match in SOURCE_ENV.finditer(source):
        if is_env_name(match.group(0).lower()):
            return FILE_MESSAGE.format(name=match.group(0))
    match = SOURCE_NAMES.search(source)
    return FILE_MESSAGE.format(name=match.group(0)) if match else None


def check_command(command):
    """Refusal for a shell command that reads a secret, else None."""
    analysis = lib.analyse(command)
    for words in analysis.commands:
        words = lib.strip_prefix(words)
        refusal = command_refusal(words) if words else None
        if refusal:
            return refusal
    for source in analysis.sources:
        refusal = source_refusal(source)
        if refusal:
            return refusal
    return None


def resolved(value, base):
    """The real path a file argument points at, following links."""
    try:
        return os.path.realpath(os.path.join(base, os.path.expanduser(value)))
    except Exception:
        return value


def check_paths(arguments, tool_name, base):
    """Refusal for Read, NotebookEdit, Grep or Glob arguments naming a secret."""
    fields = ["file_path", "notebook_path", "path", "glob"]
    if tool_name == "Glob":
        fields.append("pattern")  # for Grep, `pattern` is a content regex, not a file
    for field in fields:
        value = arguments.get(field)
        if not isinstance(value, str) or not value:
            continue
        if targets_secret(value):
            return FILE_MESSAGE.format(name=secret_basename(value))
        if field in ("file_path", "notebook_path", "path") and is_secret_name(resolved(value, base)):
            return FILE_MESSAGE.format(name=secret_basename(resolved(value, base)))
    return None


def check(payload):
    """Entry point: dispatch on the tool being called."""
    command = lib.shell_command(payload)
    if command is not None:
        return check_command(command)
    base = payload.get("cwd") or os.getcwd()
    return check_paths(lib.tool_input(payload), payload.get("tool_name"), base)


if __name__ == "__main__":
    sys.exit(lib.run(HOOK, check))
