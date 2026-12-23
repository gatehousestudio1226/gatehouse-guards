"""Shared parsing for the workspace safety hooks (PreToolUse).

These hooks are guardrails that catch an agent's ordinary slips, not a security
boundary against a determined agent. Every hook built on this must fail OPEN on
its own bugs: a hook that crashes into a refusal would block every Bash call
and brick the session. Only a positively matched dangerous command, or one too
large or tangled to check in time (TooComplex), may be refused.

Payload fields live under `tool_input` (command, file_path, path, pattern,
glob); `cwd` and `session_id` are top level. Reading a top-level `command`
instead finds nothing, so a hook written that way never fires.

These are pattern checks on the text of a command, not a shell. They see what
is written literally, plus what the shell would run from $(...), backticks,
`bash -c` (anywhere in the command, so `docker exec x sh -c` too), `eval`,
`ssh host '...'`, shell heredocs and here-strings, and `echo ... | sh`.
Comments are removed by bash's rule first. A name built at run time (a
variable, piped output, a script written first) is out of their reach.
"""
import json
import os
import re
import shlex
import sys
import time
import traceback

ERROR_LOG_DIR = os.path.join(os.path.expanduser("~"), ".cache", "gatehouse")
ERROR_LOG = os.path.join(ERROR_LOG_DIR, "hook-errors.log")
PRIVATE_DIR_MODE = 0o700
PRIVATE_FILE_MODE = 0o600
SHELL_TOOLS = {"Bash", "mcp__terminal__run_in_terminal"}
SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "mksh", "yash", "ash", "fish", "csh", "tcsh"}
# A script argument that makes a shell read its commands from stdin.
STDIN_SCRIPTS = {"-", "/dev/stdin", "/dev/fd/0"}
# Shell options whose next word is their value, not a script file.
SHELL_VALUE_OPTIONS = {"-o", "+o", "-O", "+O", "--rcfile", "--init-file"}
# Interpreters whose -c/-e code and heredoc bodies are source text, not shell.
INTERPRETER = re.compile(r"^(python[0-9.]*|pypy[0-9.]*|node|nodejs|deno|bun|ruby|perl|php|osascript)$")
INTERPRETER_CODE_FLAGS = {"-c", "-e", "-E", "-r", "-p", "--eval", "--print"}
# Interpreters where a line starting with '#' is a comment (not node: `#x` is a private field).
HASH_COMMENT_INTERPRETER = re.compile(r"^(python[0-9.]*|pypy[0-9.]*|ruby|perl|php|[gmn]?awk)$")
AWK = {"awk", "gawk", "mawk", "nawk"}
AWK_VALUE_OPTIONS = {"-F", "-v", "-f", "--field-separator", "--assign", "--file"}
# Prefixes that run the real command as their argument, with their options that take a value.
WRAPPER_VALUE_OPTIONS = {
    "sudo": {"-u", "-g", "-C", "-p", "-U", "-r", "-t", "-D", "-R", "-T", "-h", "--user", "--group",
             "--close-from", "--prompt", "--other-user", "--role", "--type", "--chdir", "--chroot",
             "--host", "--command-timeout"},
    "doas": {"-u", "-C"},
    "timeout": {"-s", "-k", "--signal", "--kill-after"},
    "env": {"-u", "-C", "-P", "--unset", "--chdir"},
    "nice": {"-n", "--adjustment"},
    "ionice": {"-c", "-n", "-p", "--class", "--classdata"},
    "xargs": {"-a", "-I", "-n", "-P", "-d", "-E", "-L", "-s", "--arg-file", "--delimiter",
              "--max-args", "--max-procs", "--max-lines", "--max-chars", "--eof", "--process-slot-var"},
    "exec": {"-a"},
    "time": {"-f", "-o", "--format", "--output"},
    "caffeinate": {"-t", "-w"},
    "stdbuf": {"-i", "-o", "-e"},
    "command": set(), "builtin": set(), "nohup": set(), "noglob": set(), "nocorrect": set(),
    "unbuffer": set(),
}
WRAPPERS = set(WRAPPER_VALUE_OPTIONS)
# Words that may start a simple command without being the command itself.
KEYWORD_PREFIXES = {"if", "then", "else", "elif", "do", "while", "until", "!", "{", "time"}
DURATION = re.compile(r"\d+(\.\d+)?[smhd]?")
ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
SSH_VALUE_OPTIONS = set("-b -c -D -E -e -F -I -i -J -L -l -m -O -o -p -Q -R -S -W -w -B".split())
WATCH_VALUE_OPTIONS = {"-n", "--interval", "-q", "--equexit"}
PUNCTUATION = ";&|()<>"
REDIRECTS = {">", ">>", "<", "<<", "<<<", ">&", "<&", "&>", "&>>", ">|", "<>"}
FALLBACK_TOKEN = re.compile(r"[;&|()<>]+|[^\s;&|()<>]+")
# A heredoc operator: <<EOF, <<-EOF, <<'EOF', <<"EOF", <<\EOF (never the <<< here-string).
HEREDOC_OPERATOR = re.compile(r"<<(-?)[ \t]*(?:'([^'\n]*)'|\"([^\"\n]*)\"|(\\?)([^\s'\"`;&|()<>\\]+))")
PLACEHOLDER = "__GATEHOUSE_HEREDOC_{}__"
PLACEHOLDER_WORD = re.compile(r"__GATEHOUSE_HEREDOC_(\d+)__")
PIPE_SEPARATORS = {"|", "|&"}
PIPED_LITERAL_SOURCES = {"echo", "printf"}
MAX_SHELL_DEPTH = 3
# More substitutions than this and the line is analysed flattened instead.
MAX_SUBSTITUTIONS = 64
# Flattening loses which words a substitution produced, so a flattened push is refused.
FLATTENED_PUSH = re.compile(r"\bpush\b")
# Past these the command is refused as too complex: checking it could outlast
# the hook's time limit, and a hook that times out lets the command through.
MAX_COMMAND_LENGTH = 64 * 1024
MAX_HEREDOCS = 64
MAX_SCANNED_CHARACTERS = 512 * 1024
GIT_VALUE_OPTIONS = {"-c", "--git-dir", "--work-tree", "--namespace", "--config-env", "--exec-path"}
# Python itself exits 1 on a crash and 2 when it cannot open the script, so a
# refusal uses its own code; the bash wrapper turns only this into exit 2.
REFUSAL_EXIT = 3
TOO_COMPLEX_MESSAGE = ("BLOCKED: this command is too complex for the safety hooks to check in time "
                       "({reason}); split it into smaller commands.")
ANSI_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "e": "\x1b",
                "E": "\x1b", "f": "\f", "v": "\v", "\\": "\\", "'": "'", '"': '"', "?": "?"}
ANSI_ESCAPE = re.compile(r"\\(x[0-9A-Fa-f]{1,2}|u[0-9A-Fa-f]{1,4}|U[0-9A-Fa-f]{1,8}|[0-7]{1,3}|c.|.)",
                         re.DOTALL)
MAX_CODE_POINT = 0x10FFFF
SURROGATES = range(0xD800, 0xE000)
REPLACEMENT_CHARACTER = "\ufffd"


class TooComplex(Exception):
    """The command is past a size or count limit; refused rather than left unchecked."""


def private_append(path, text):
    """Append to a file only the user can read, refusing to follow a planted link."""
    os.makedirs(os.path.dirname(path), mode=PRIVATE_DIR_MODE, exist_ok=True)
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags, PRIVATE_FILE_MODE)
    with os.fdopen(descriptor, "a") as handle:
        handle.write(text)


def log_error(hook_name, detail):
    """Append one failure to the shared hook error log; never raises."""
    try:
        stamp = time.strftime("%Y-%m-%dT%H:%M:%S")
        private_append(ERROR_LOG, f"{stamp}\t{hook_name}\t{detail}\n")
    except Exception:
        pass


def run(hook_name, check):
    """Read the payload, run `check`; REFUSAL_EXIT with its message, else 0."""
    try:
        raw = sys.stdin.read()
        if not raw.strip():
            return 0
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            return 0
        refusal = check(payload)
    except TooComplex as reason:
        refusal = TOO_COMPLEX_MESSAGE.format(reason=reason)
    except Exception:
        log_error(hook_name, traceback.format_exc().replace("\n", " | "))
        return 0
    if not refusal:
        return 0
    try:
        sys.stderr.write(refusal.encode("utf-8", "replace").decode("utf-8") + "\n")
    except Exception:
        pass
    return REFUSAL_EXIT


def tool_input(payload):
    """The tool's own arguments, or an empty dict when absent or malformed."""
    value = payload.get("tool_input")
    return value if isinstance(value, dict) else {}


def shell_command(payload):
    """The command string of a Bash or terminal call, else None."""
    if payload.get("tool_name") not in SHELL_TOOLS:
        return None
    command = tool_input(payload).get("command")
    return command if isinstance(command, str) else None


def start_directory(payload):
    """Where the command will run: the terminal tab's cwd, else the session cwd."""
    base = payload.get("cwd") or os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd()
    requested = tool_input(payload).get("cwd")
    if isinstance(requested, str) and requested:
        return resolve_dir(base, requested)
    return base


def resolve_dir(base, path):
    """Resolve a possibly relative or ~ path against `base`."""
    return os.path.normpath(os.path.join(base, os.path.expanduser(path)))


def basename(word):
    """Last path component, tolerant of a trailing slash."""
    return word.rstrip("/").split("/")[-1]


# --- quoting ---------------------------------------------------------------

def code_point(value):
    """chr() that never raises: out-of-range values and surrogates become U+FFFD."""
    if value > MAX_CODE_POINT or value in SURROGATES:
        return REPLACEMENT_CHARACTER
    return chr(value)


def decode_ansi(body):
    """Decode the escapes of a bash $'...' string."""
    def replace(match):
        token = match.group(1)
        if token[0] in "xuU" and len(token) > 1:
            return code_point(int(token[1:], 16))
        if token[0] in "xuU":
            return "\\" + token  # `\x` with no hex digits stays as written, as in bash
        if token[0] in "01234567":
            return chr(int(token, 8) & 0xFF)
        if token[0] == "c":
            return chr(ord(token[1]) & 0x1F)
        return ANSI_ESCAPES.get(token, "\\" + token)
    return ANSI_ESCAPE.sub(replace, body)


def ansi_string_end(text, start):
    """Index of the quote closing a $'...' body that starts at `start`."""
    index = start
    while index < len(text):
        if text[index] == "\\":
            index += 2
            continue
        if text[index] == "'":
            return index
        index += 1
    return len(text)


def normalise_quotes(text):
    """Rewrite $'...' and $"..." as plain quoted strings, so the lexer reads them as bash does."""
    output, index, in_double = [], 0, False
    while index < len(text):
        char, following = text[index], text[index + 1:index + 2]
        if char == "\\":
            output.append(text[index:index + 2])
            index += 2
        elif in_double:
            in_double = char != '"'
            output.append(char)
            index += 1
        elif char == "'":
            end = text.find("'", index + 1)
            end = len(text) - 1 if end < 0 else end
            output.append(text[index:end + 1])
            index = end + 1
        elif char == "$" and following == "'":
            end = ansi_string_end(text, index + 2)
            output.append(shlex.quote(decode_ansi(text[index + 2:end])))
            index = end + 1
        elif char == "$" and following == '"':
            output.append('"')
            in_double = True
            index += 2
        else:
            in_double = char == '"'
            output.append(char)
            index += 1
    return "".join(output)


# --- the scanner: comments, heredocs, command substitutions -----------------

SHELL_CONTEXTS = {"top", "command", "group"}
WORD_BREAKS = " \t\n;&|()<>"
COMMAND_STARTS = {"", ";", "&", "|", "(", "\n", "{"}
SPECIAL = {
    "shell": re.compile(r"[\\'\"`$()#\n<]"),
    "double": re.compile(r"[\\\"`$]"),
    "heredoc": re.compile(r"[\\`$]"),
}
CASE_WORD = re.compile(r"(?:^|(?<=[\s;&|(]))(case|esac)(?=$|[\s;&|)])")


class Heredoc:
    """One heredoc: its body, whether its delimiter was quoted, and how it was judged."""

    def __init__(self, delimiter, quoted):
        self.delimiter = delimiter
        self.quoted = quoted
        self.body = ""
        self.judged = set()
        self.expanded = False


class Context:
    """One level of the scanner's stack: the top level, $( ), ( ), or a double-quoted string."""

    def __init__(self, kind, body_start=0, runs_output=False, at_command=False):
        self.kind = kind
        self.body_start = body_start
        self.runs_output = runs_output
        self.at_command = at_command
        self.cases = 0


class Scan:
    """Walk a command once the way bash reads it.

    Produces the text with comments and heredoc bodies removed (each heredoc
    operator becomes `<<PLACEHOLDER`, its body kept in the analysis), plus the
    position of every $(...) and backtick body at every depth.
    """

    def __init__(self, text, analysis, mode="shell"):
        self.text = text
        self.analysis = analysis
        self.output = []
        self.length = 0
        self.last = ""
        self.stack = [Context("heredoc" if mode == "heredoc" else "top")]
        self.pending = []
        self.bodies = []
        self.run()

    # output -----------------------------------------------------------------
    def emit(self, chunk):
        self.output.append(chunk)
        self.length += len(chunk)
        stripped = chunk.rstrip(" \t")
        if stripped:
            self.last = stripped[-1]

    def result(self):
        return "".join(self.output)

    # walking ----------------------------------------------------------------
    def run(self):
        text, index = self.text, 0
        while index < len(text):
            context = self.stack[-1]
            mode = "shell" if context.kind in SHELL_CONTEXTS else context.kind
            match = SPECIAL[mode].search(text, index)
            stop = match.start() if match else len(text)
            if stop > index:
                chunk = text[index:stop]
                if mode == "shell":
                    self.count_cases(context, chunk)
                self.emit(chunk)
                index = stop
            if not match:
                break
            index = self.step(index, mode)
        for context in self.stack:
            if context.kind == "command":
                self.bodies.append((context.body_start, self.length, context.runs_output))

    def count_cases(self, context, chunk):
        for word in CASE_WORD.findall(chunk):
            context.cases = context.cases + 1 if word == "case" else max(0, context.cases - 1)

    def step(self, index, mode):
        """Handle the special character at `index`; returns the next index."""
        text, char = self.text, self.text[index]
        following = text[index + 1:index + 2]
        if char == "\\":
            self.emit(text[index:index + 2])
            return index + 2
        if char == "`":
            end = backtick_end(text, index + 1)
            self.emit("`")
            start = self.length
            self.emit(text[index + 1:end])
            self.bodies.append((start, self.length, False))
            self.emit("`")
            return end + 1
        if char == "$":
            return self.dollar(index, following, mode)
        if mode == "double":
            if char == '"':
                self.stack.pop()
            self.emit(char)
            return index + 1
        if mode == "heredoc":
            self.emit(char)
            return index + 1
        return self.shell_step(index, char)

    def dollar(self, index, following, mode):
        context = self.stack[-1]
        if following == "(":
            if mode == "double":
                runs = context.at_command and self.last == '"'
            else:
                runs = self.last in COMMAND_STARTS
            self.emit("$(")
            self.stack.append(Context("command", self.length, runs_output=runs))
            self.last = "("
            return index + 2
        if mode == "shell" and following == "'":
            end = ansi_string_end(self.text, index + 2)
            self.emit(self.text[index:end + 1])
            return end + 1
        if mode == "shell" and following == '"':
            self.stack.append(Context("double", at_command=self.last in COMMAND_STARTS))
            self.emit('$"')
            return index + 2
        self.emit("$")
        return index + 1

    def shell_step(self, index, char):
        text, context = self.text, self.stack[-1]
        if char == "'":
            end = text.find("'", index + 1)
            end = len(text) - 1 if end < 0 else end
            self.emit(text[index:end + 1])
            return end + 1
        if char == '"':
            self.stack.append(Context("double", at_command=self.last in COMMAND_STARTS))
            self.emit('"')
            return index + 1
        if char == "(":
            self.emit("(")
            self.stack.append(Context("group"))
            return index + 1
        if char == ")":
            return self.close_paren(index, context)
        if char == "#":
            return self.comment(index)
        if char == "\n":
            self.emit("\n")
            return self.read_heredoc_bodies(index + 1)
        return self.heredoc_operator(index)

    def close_paren(self, index, context):
        if context.kind in ("command", "group") and context.cases:
            self.emit(")")  # a `case` pattern's `)`, not the end of the substitution
            return index + 1
        if context.kind in ("command", "group") and len(self.stack) > 1:
            self.stack.pop()
            if context.kind == "command":
                self.bodies.append((context.body_start, self.length, context.runs_output))
        self.emit(")")
        return index + 1

    def comment(self, index):
        """A `#` that starts a word comments out the rest of the line, as in bash."""
        text = self.text
        escaped = index >= 2 and text[index - 2] == "\\"
        if index == 0 or (text[index - 1] in WORD_BREAKS and not escaped):
            end = text.find("\n", index)
            return len(text) if end < 0 else end
        self.emit("#")
        return index + 1

    def heredoc_operator(self, index):
        text = self.text
        if text.startswith("<<<", index):
            self.emit("<<<")
            return index + 3
        match = HEREDOC_OPERATOR.match(text, index)
        if not match:
            self.emit("<")
            return index + 1
        quoted_single, quoted_double, backslash, plain = match.group(2, 3, 4, 5)
        delimiter = next(value for value in (quoted_single, quoted_double, plain) if value is not None)
        placeholder = PLACEHOLDER_WORD.fullmatch(delimiter)
        if placeholder and int(placeholder.group(1)) in self.analysis.heredocs:
            self.emit("<<" + delimiter)  # already pulled out by an outer scan
            return match.end()
        if len(self.analysis.heredocs) >= MAX_HEREDOCS:
            raise TooComplex(f"more than {MAX_HEREDOCS} heredocs")
        identifier = len(self.analysis.heredocs)
        quoted = quoted_single is not None or quoted_double is not None or bool(backslash)
        heredoc = Heredoc(delimiter, quoted)
        self.analysis.heredocs[identifier] = heredoc
        self.pending.append(heredoc)
        self.emit("<<" + PLACEHOLDER.format(identifier))
        return match.end()

    def read_heredoc_bodies(self, index):
        """At the end of a line, take the bodies of the heredocs opened on it."""
        text = self.text
        for heredoc in self.pending:
            lines = []
            while index < len(text):
                end = text.find("\n", index)
                end = len(text) if end < 0 else end
                line = text[index:end]
                index = end + 1
                if line.strip() == heredoc.delimiter:
                    break
                lines.append(line)
            heredoc.body = "\n".join(lines)
        self.pending = []
        return min(index, len(text))


def backtick_end(text, start):
    """Index of the backtick closing a body that starts at `start`."""
    index = start
    while index < len(text):
        if text[index] == "\\":
            index += 2
            continue
        if text[index] == "`":
            return index
        index += 1
    return len(text)


def as_command(body):
    """`$(<file)` reads the file, so analyse it as `cat file`."""
    stripped = body.lstrip()
    if stripped.startswith("<") and not stripped.startswith("<<"):
        return "cat " + stripped[1:]
    return body


def flatten(text):
    """Last resort for an over-complex line: every substitution boundary becomes `;`."""
    return re.sub(r"\$\(|[()`\"]", " ; ", text)


# --- words and simple commands --------------------------------------------

def split_words(text):
    """Shell-like words with quotes removed; operators come out as their own tokens."""
    lexer = shlex.shlex(text, posix=True, punctuation_chars=PUNCTUATION)
    lexer.whitespace_split = True
    lexer.commenters = ""
    try:
        return list(lexer)
    except ValueError:
        # Unbalanced quotes: split on blanks and operators, and drop every quote.
        return [re.sub(r"[\\'\"]", "", token) for token in FALLBACK_TOKEN.findall(text)]


def is_separator(token):
    """True for ; && || | & ( ) and their runs, False for redirections."""
    if token in REDIRECTS:
        return False
    return bool(token) and all(char in PUNCTUATION for char in token)


def env_split_string(words):
    """`env -S 'cmd args'` runs the split string: the words it stands for, else None."""
    word = words[0]
    if word in ("-S", "--split-string") and len(words) > 1:
        return split_words(words[1]) + words[2:]
    if word.startswith("--split-string="):
        return split_words(word.split("=", 1)[1]) + words[1:]
    if word.startswith("-S") and len(word) > 2:
        return split_words(word[2:]) + words[1:]
    return None


def drop_wrapper_options(name, words):
    """Drop a wrapper's own options (and the values they take) from the front of `words`."""
    values = WRAPPER_VALUE_OPTIONS.get(name, set())
    durations = 1 if name == "timeout" else 0
    while words:
        word = words[0]
        if word == "--":
            return words[1:]
        split = env_split_string(words) if name == "env" else None
        if split is not None:
            return split
        if word in values:
            words = words[2:]
        elif word.startswith("-") and word != "-":
            words = words[1:]
        elif durations and DURATION.fullmatch(word):
            words, durations = words[1:], durations - 1
        else:
            break
    return words


def strip_prefix(words, assignments=None):
    """Drop VAR=value assignments, keywords such as `if`, and wrappers such as sudo or timeout.

    Assignments are recorded into `assignments` when a dict is given.
    """
    words = list(words)
    while words:
        head = words[0]
        if ASSIGNMENT.match(head):
            if assignments is not None:
                name, _, value = head.partition("=")
                assignments[name] = value
            words.pop(0)
        elif head in KEYWORD_PREFIXES:
            words.pop(0)
        elif basename(head) in WRAPPERS:
            words = drop_wrapper_options(basename(head), words[1:])
        else:
            break
    return words


def drop_redirections(words):
    """The words without redirection operators, their targets, and the fd number before them."""
    kept, skip = [], False
    for word in words:
        if skip:
            skip = False
        elif word in REDIRECTS:
            if kept and kept[-1].isdigit():
                kept.pop()
            skip = True
        else:
            kept.append(word)
    return kept


def split_here_strings(words):
    """(here-string texts, the other words) for `cmd <<< 'text'`."""
    strings, rest, index = [], [], 0
    while index < len(words):
        if words[index] == "<<<" and index + 1 < len(words):
            strings.append(words[index + 1])
            index += 2
            continue
        rest.append(words[index])
        index += 1
    return strings, rest


def is_bare_shell(words):
    """`bash`, `sh -s arg`, `zsh -`, `bash /dev/stdin`, `source /dev/stdin`: commands come from stdin."""
    if not words:
        return False
    head = basename(words[0])
    if head in ("source", "."):
        return len(words) > 1 and words[1] in STDIN_SCRIPTS
    if head not in SHELLS:
        return False
    reads_stdin, index = False, 1
    while index < len(words):
        word = words[index]
        if word in STDIN_SCRIPTS:
            return True
        if word in SHELL_VALUE_OPTIONS:
            index += 2
            continue
        if word.startswith("--"):
            index += 1
            continue
        if word[:1] in "-+" and len(word) > 1:
            if word[0] == "-" and "c" in word[1:]:
                return False
            reads_stdin = reads_stdin or "s" in word[1:]
        elif not reads_stdin:
            return False  # a script file runs instead of stdin
        index += 1
    return True


def reads_shell_from_stdin(core):
    """A shell reading stdin anywhere in the command: `bash`, `ssh host bash -s`, `docker exec -i x sh`."""
    return any(is_bare_shell(core[index:]) for index, word in enumerate(core)
               if basename(word) in SHELLS or (index == 0 and word in ("source", ".")))


def shell_c_script(words, index):
    """The script after `-c` for the shell named at words[index], else None."""
    position = index + 1
    while position < len(words):
        word = words[position]
        if word in SHELL_VALUE_OPTIONS:
            position += 2
            continue
        if word.startswith("--"):
            position += 1
            continue
        if word[:1] in "-+" and len(word) > 1:
            if word[0] == "-" and "c" in word[1:]:
                return words[position + 1] if position + 1 < len(words) else None
            position += 1
            continue
        return None
    return None


def ssh_remote_command(words):
    """The remote command of `ssh [options] host command...`, else None."""
    position = 1
    while position < len(words):
        word = words[position]
        if word in SSH_VALUE_OPTIONS:
            position += 2
        elif word.startswith("-"):
            position += 1
        else:
            rest = words[position + 1:]
            return " ".join(rest) if rest else None
    return None


def watch_command(words):
    """The command `watch` runs through `sh -c`, else None."""
    position = 1
    while position < len(words) and words[position].startswith("-"):
        position += 2 if words[position] in WATCH_VALUE_OPTIONS else 1
    rest = words[position:]
    return " ".join(rest) if rest else None


def inner_scripts(words):
    """Shell text a command hands to a shell: `sh -c` anywhere, `eval`, `ssh host cmd`, `watch cmd`."""
    words = strip_prefix(words)
    if not words:
        return []
    head = basename(words[0])
    if head == "eval":
        return [" ".join(words[1:])]
    scripts = [script for index, word in enumerate(words) if basename(word) in SHELLS
               for script in [shell_c_script(words, index)] if script is not None]
    if head == "ssh":
        scripts.append(ssh_remote_command(words))
    elif head == "watch":
        scripts.append(watch_command(words))
    elif head == "git":
        scripts.extend(value.lstrip("!") for _, value in git_config_overrides(words) if value)
    return [script for script in scripts if script]


def source_text(code, interpreter):
    """Interpreter code with whole-line `#` comments removed where `#` is a comment."""
    if not HASH_COMMENT_INTERPRETER.match(basename(interpreter)):
        return code
    return "\n".join(line for line in code.split("\n") if not line.lstrip().startswith("#"))


def awk_program(words):
    """The inline program of an awk call (none when it comes from -f)."""
    position = 1
    while position < len(words):
        word = words[position]
        if word in ("-f", "--file") or word.startswith("-f"):
            return []
        if word in AWK_VALUE_OPTIONS:
            position += 2
        elif word.startswith("-") and word != "-":
            position += 1
        else:
            return [word]
    return []


def interpreter_code(words):
    """The code strings of `python3 -c '...'`, `node -e '...'`, `awk '...'` and similar."""
    words = strip_prefix(words)
    if not words:
        return []
    head = basename(words[0])
    if head in AWK:
        return [source_text(code, head) for code in awk_program(words)]
    if not INTERPRETER.match(head):
        return []
    code = [words[index + 1] for index, word in enumerate(words[:-1])
            if word in INTERPRETER_CODE_FLAGS]
    code.extend(word.split("=", 1)[1] for word in words if word.startswith(("--eval=", "--print=")))
    return [source_text(item, head) for item in code]


def piped_literal(previous, words):
    """The text of `echo '...' | sh` or `printf '...' | bash`, else None."""
    previous = strip_prefix(previous or [])
    if not previous or basename(previous[0]) not in PIPED_LITERAL_SOURCES:
        return None
    if not reads_shell_from_stdin(drop_redirections(strip_prefix(words))):
        return None
    arguments = [word for word in previous[1:] if not re.fullmatch(r"-[neE]+", word)]
    return decode_ansi(" ".join(arguments))


def simple_commands(text):
    """[(words, separator before them)] for one already-normalised command line."""
    current, found, separator = [], [], None
    for word in split_words(text):
        if is_separator(word):
            if current:
                found.append((current, separator))
            current, separator = [], word
        else:
            current.append(word)
    if current:
        found.append((current, separator))
    return found


def heredoc_owner(core):
    """('shell' | 'interpreter' | 'data', interpreter name) for the command reading a heredoc."""
    if reads_shell_from_stdin(core):
        return "shell", ""
    if not core:
        return "data", ""
    head = basename(core[0])
    if head == "make" and any(core[index] in ("-f", "--file") and core[index + 1] in STDIN_SCRIPTS
                              for index in range(1, len(core) - 1)):
        return "shell", ""
    if INTERPRETER.match(head) or head in AWK:
        return "interpreter", head
    return "data", ""


def piped_to_shell(commands):
    """[bool] per command: a later command of the same pipeline is a shell reading stdin."""
    flags = [False] * len(commands)
    later_shell = False
    for index in range(len(commands) - 1, -1, -1):
        following = commands[index + 1][1] if index + 1 < len(commands) else None
        if following not in PIPE_SEPARATORS:
            later_shell = False
        flags[index] = later_shell
        if reads_shell_from_stdin(drop_redirections(strip_prefix(commands[index][0]))):
            later_shell = True
    return flags


class Analysis:
    """Simple commands, literal interpreter code and heredocs found in one command line."""

    def __init__(self):
        self.commands = []
        self.sources = []
        self.heredocs = {}
        self.scanned = 0

    def charge(self, amount):
        """Count characters scanned; past the budget the command is too complex."""
        self.scanned += amount
        if self.scanned > MAX_SCANNED_CHARACTERS:
            raise TooComplex("too much nested text")


def judge_heredoc(heredoc, owner, interpreter, analysis, nested, bodies):
    """File a heredoc body under what its reader does with it; once per kind."""
    if owner in heredoc.judged:
        return
    heredoc.judged.add(owner)
    if owner == "shell":
        nested.append(heredoc.body)
    elif owner == "interpreter":
        analysis.sources.append(source_text(heredoc.body, interpreter))
    if not heredoc.quoted and not heredoc.expanded:
        heredoc.expanded = True  # an unquoted delimiter still runs $(...) in the body
        analysis.charge(len(heredoc.body))
        scan = Scan(heredoc.body, analysis, mode="heredoc")
        text = scan.result()
        bodies.extend((text[start:end], runs) for start, end, runs in scan.bodies)


def heredocs_in(words, runs_output, piped):
    """[(heredoc id, owner, interpreter)] for the heredoc operators of one simple command."""
    found = [int(match.group(1)) for index, word in enumerate(words[1:], start=1)
             if words[index - 1] == "<<" for match in [PLACEHOLDER_WORD.fullmatch(word)] if match]
    if not found:
        return []
    owner, interpreter = heredoc_owner(drop_redirections(split_here_strings(strip_prefix(words))[1]))
    if owner == "data" and (runs_output or piped):
        owner = "shell"
    return [(identifier, owner, interpreter) for identifier in found]


def here_string_scripts(words, analysis, nested):
    """`bash <<< 'cmd'` is shell text; `python3 <<< 'code'` is source."""
    strings, rest = split_here_strings(strip_prefix(words))
    if not strings:
        return
    core = drop_redirections(rest)
    if reads_shell_from_stdin(core):
        nested.extend(strings)
    elif core and (INTERPRETER.match(basename(core[0])) or basename(core[0]) in AWK):
        analysis.sources.extend(source_text(text, core[0]) for text in strings)


def analyse(command, depth=0, result=None, expand=True, runs_output=False):
    """Split a command line into simple commands, unwrapping what the shell would run."""
    if result is None:
        if len(command) > MAX_COMMAND_LENGTH:
            raise TooComplex(f"longer than {MAX_COMMAND_LENGTH // 1024} KB")
        result = Analysis()
    result.charge(len(command))
    scan = Scan(command, result)
    text = scan.result()
    bodies = []
    if expand and len(scan.bodies) <= MAX_SUBSTITUTIONS:
        bodies = [(text[start:end], runs) for start, end, runs in scan.bodies]
    text = normalise_quotes(text.replace("\\\n", " "))
    if expand and len(scan.bodies) > MAX_SUBSTITUTIONS:
        text = flatten(text)
        if FLATTENED_PUSH.search(text):
            raise TooComplex(f"a push among more than {MAX_SUBSTITUTIONS} substitutions")
    # A backtick or newline ends a command just as `;` does.
    commands = simple_commands(text.replace("`", " ; ").replace("\n", " ; "))
    nested, previous = [], None
    for (words, separator), piped in zip(commands, piped_to_shell(commands)):
        result.commands.append(words)
        result.sources.extend(interpreter_code(words))
        nested.extend(inner_scripts(words))
        here_string_scripts(words, result, nested)
        for identifier, owner, interpreter in heredocs_in(words, runs_output, piped):
            judge_heredoc(result.heredocs[identifier], owner, interpreter, result, nested, bodies)
        if separator in PIPE_SEPARATORS:
            literal = piped_literal(previous, words)
            if literal:
                nested.append(literal)
        previous = words
    if nested and depth >= MAX_SHELL_DEPTH:
        # Waving the innermost shell through unread would let `bash -c` x4 hide anything.
        raise TooComplex("shells nested too deep")
    for script in nested:
        analyse(script, depth + 1, result)
    for body, runs in bodies[:MAX_SUBSTITUTIONS * 2]:
        # Every nested body is already in `bodies`, so do not extract again.
        analyse(as_command(body), depth, result, expand=False, runs_output=runs)
    return result


def segments(command, depth=0):
    """Split a command line into simple commands, unwrapping nested shells."""
    return analyse(command, depth).commands


def commands_with_context(command, start_dir, variables=None, moves=None):
    """Yield (words, directory, environment) per simple command, following `cd` and `export`.

    When `variables` is a dict, plain `NAME=value` commands and exports are
    recorded into it, in command order, as the shell would set them. When
    `moves` is a list, each `cd`, `pushd` and `popd` is appended to it as it
    is passed, so a caller sees the directory changes made before each command.
    """
    directory, exported = start_dir, {}
    for raw in segments(command):
        environment = dict(exported)
        words = strip_prefix(raw, environment)
        if not words:
            if variables is not None:
                variables.update(environment)
            continue
        head = basename(words[0])
        if head in ("cd", "pushd"):
            targets = [word for word in words[1:] if not word.startswith("-")]
            directory = resolve_dir(directory, targets[0] if targets else "~")
            if moves is not None:
                moves.append(head)
            continue
        if head == "popd" and moves is not None:
            moves.append(head)
            continue
        if head == "export":
            assigned = [word.split("=", 1) for word in words[1:] if ASSIGNMENT.match(word)]
            exported.update(assigned)
            if variables is not None:
                variables.update(assigned)
            continue
        yield words, directory, environment


def commands_with_dirs(command, start_dir):
    """Yield (words, directory) per simple command, following `cd X` along the way."""
    for words, directory, _ in commands_with_context(command, start_dir):
        yield words, directory


def split_git(words, directory, environment=None):
    """(subcommand, its arguments, repo directory, git dir or None) after git's global options.

    The git dir comes from --git-dir, else a GIT_DIR assignment before git.
    """
    git_dir = (environment or {}).get("GIT_DIR") or None
    if git_dir:
        git_dir = resolve_dir(directory, git_dir)
    index = 1
    while index < len(words):
        word = words[index]
        if word == "-C" and index + 1 < len(words):
            directory = resolve_dir(directory, words[index + 1])
            index += 2
        elif word == "--git-dir" and index + 1 < len(words):
            git_dir = resolve_dir(directory, words[index + 1])
            index += 2
        elif word.startswith("--git-dir="):
            git_dir = resolve_dir(directory, word.split("=", 1)[1])
            index += 1
        elif word in GIT_VALUE_OPTIONS:
            index += 2
        elif word.startswith("-"):
            index += 1
        else:
            return word, words[index + 1:], directory, git_dir
    return None, [], directory, git_dir


def git_config_overrides(words):
    """[(key, value)] from `git -c key=value` options before the subcommand."""
    overrides, index = [], 1
    while index < len(words):
        word = words[index]
        if word == "-c" and index + 1 < len(words):
            key, _, value = words[index + 1].partition("=")
            overrides.append((key, value or "true"))
            index += 2
        elif word in GIT_VALUE_OPTIONS or word == "-C":
            index += 2
        elif word.startswith("-"):
            index += 1
        else:
            break
    return overrides
