#!/usr/bin/env bash
# Install the Gatehouse guards (three Claude Code hooks) into a repository.
#
# usage: ./install.sh [--force] [--merge-settings] [--dry-run] [target-dir]
#
#   target-dir        repository to install into (default: current directory)
#   --dry-run         list what would be copied, change nothing
#   --force           overwrite files that already exist; every one is backed up first
#   --merge-settings  if .claude/settings.json exists, add the guards' hooks to it
#                     instead of treating it as a conflict (a backup is made first)
#
# Without --force the installer stops before changing anything when a target
# file already exists (a symbolic link counts), so a first run does not
# overwrite your work. It also refuses to write through a linked folder that
# leads outside the target.
set -euo pipefail

# CDPATH is cleared for every cd: with it set, cd prints the folder and the path gets two lines.
readonly SCRIPT_DIR="$(CDPATH= cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly HOOKS_RELATIVE=".claude/hooks"
readonly SETTINGS_RELATIVE=".claude/settings.json"
# The settings template installed as .claude/settings.json in the target.
readonly SETTINGS_SOURCE="$SCRIPT_DIR/settings.example.json"
readonly BACKUP_ROOT_NAME=".gatehouse-backup"
readonly EXIT_CONFLICT=1
readonly EXIT_USAGE=64
# How deep to look for .env files that git does not ignore, and how many to name.
readonly ENV_SEARCH_DEPTH=4
readonly ENV_WARNING_LIMIT=10

FORCE=false
MERGE_SETTINGS=false
DRY_RUN=false
TARGET=""

usage() {
  sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'
  exit "$EXIT_USAGE"
}

parse_arguments() {
  while [ $# -gt 0 ]; do
    case "$1" in
      --force) FORCE=true ;;
      --merge-settings) MERGE_SETTINGS=true ;;
      --dry-run) DRY_RUN=true ;;
      -h|--help) usage ;;
      -*) echo "Unknown option: $1" >&2; usage ;;
      *) [ -z "$TARGET" ] || usage; TARGET="$1" ;;
    esac
    shift
  done
  TARGET="${TARGET:-$PWD}"
}

require_tools() {
  local tool
  for tool in bash python3; do
    command -v "$tool" >/dev/null 2>&1 || { echo "Missing required tool: $tool" >&2; exit "$EXIT_USAGE"; }
  done
}

# Every file to install, as its path relative to the target root.
install_files() {
  (cd "$SCRIPT_DIR" && find "$HOOKS_RELATIVE" -type f ! -name '.DS_Store' ! -name '*.pyc' | sort)
  printf '%s\n' "$SETTINGS_RELATIVE"
}

# Where an installed file comes from in this repository.
source_of() {
  if [ "$1" = "$SETTINGS_RELATIVE" ]; then
    printf '%s\n' "$SETTINGS_SOURCE"
  else
    printf '%s\n' "$SCRIPT_DIR/$1"
  fi
}

is_merged_settings() {
  [ "$1" = "$SETTINGS_RELATIVE" ] && $MERGE_SETTINGS
}

find_conflicts() {
  local relative
  while IFS= read -r relative; do
    is_merged_settings "$relative" && continue
    if [ -e "$TARGET/$relative" ] || [ -L "$TARGET/$relative" ]; then
      printf '%s\n' "$relative"
    fi
  done < <(install_files)
  return 0
}

# Refuse when any destination's nearest existing folder resolves outside the
# target: a linked .claude/ or .claude/hooks/ would make every copy land elsewhere.
check_destinations_inside_target() {
  python3 -I -S -c '
import os, sys
target = os.path.realpath(sys.argv[1])
outside = []
for relative in [sys.argv[2] + "/x"] + sys.stdin.read().splitlines():
    parent = os.path.dirname(os.path.join(sys.argv[1], relative))
    while not os.path.lexists(parent):
        parent = os.path.dirname(parent)
    real = os.path.realpath(parent)
    if real != target and not real.startswith(target + os.sep):
        outside.append(relative + " -> " + real)
if outside:
    print("These paths lead outside " + target + " through a linked folder:", file=sys.stderr)
    for line in outside:
        print("  " + line, file=sys.stderr)
    print("Nothing was changed.", file=sys.stderr)
    sys.exit(1)
' "$TARGET" "$BACKUP_ROOT_NAME"
}

# Refuse a settings.json that --merge-settings could not merge, before any copy.
check_mergeable_settings() {
  python3 -I -S - "$TARGET/$SETTINGS_RELATIVE" <<'PY'
import json, sys
path = sys.argv[1]


def is_hook_group(group):
    """A hook group is an object whose "hooks" is a list of objects."""
    if not isinstance(group, dict) or not isinstance(group.get("hooks", []), list):
        return False
    return all(isinstance(hook, dict) for hook in group.get("hooks", []))


try:
    with open(path, encoding="utf-8") as handle:
        settings = json.load(handle)
except (OSError, ValueError) as error:
    sys.exit(f"Cannot merge into {path}: it is not valid JSON ({error}). Nothing was changed.")
problem = None
if not isinstance(settings, dict):
    problem = "the top level is not an object"
elif not isinstance(settings.get("hooks", {}), dict):
    problem = '"hooks" is not an object'
else:
    for event, groups in settings.get("hooks", {}).items():
        if not (isinstance(groups, list) and all(is_hook_group(group) for group in groups)):
            problem = f'"hooks.{event}" is not a list of hook groups'
            break
if problem:
    sys.exit(f"Cannot merge into {path}: {problem}. Nothing was changed.")
PY
}

# Warn (never stop) when a settings file in the target turns every hook off:
# the guards would be installed but never run.
warn_if_hooks_disabled() {
  python3 -I -S - "$TARGET/.claude/settings.json" "$TARGET/.claude/settings.local.json" <<'PY'
import json, sys
for path in sys.argv[1:]:
    try:
        with open(path, encoding="utf-8") as handle:
            settings = json.load(handle)
    except (OSError, ValueError):
        continue
    if isinstance(settings, dict) and settings.get("disableAllHooks"):
        print(f"WARNING: {path} sets disableAllHooks; the guards will not run "
              "until you remove that setting.", file=sys.stderr)
PY
}

# Refuse to merge into a linked settings.json (dangling or not): merging would
# replace the link with a plain file and silently de-link the user's setup.
check_settings_not_linked() {
  local settings="$TARGET/$SETTINGS_RELATIVE"
  [ -L "$settings" ] || return 0
  echo "Cannot merge into $settings: it is a symbolic link (to $(readlink "$settings"))." >&2
  echo "Merge the hooks into the file it points to by hand, or replace the link with a" >&2
  echo "plain file and re-run. Nothing was changed." >&2
  return 1
}

# .env files in the target (not .example, .sample or .template), relative, sorted.
find_env_files() {
  (CDPATH= cd -- "$TARGET" && find . -maxdepth "$ENV_SEARCH_DEPTH" \
      \( -name .git -o -name node_modules -o -name "$BACKUP_ROOT_NAME" \) -prune -o \
      \( -type f -o -type l \) \( -name '.env' -o -name '.env.*' -o -name '.env-*' -o -name '*.env' \) \
      ! -name '*.example' ! -name '*.sample' ! -name '*.template' -print 2>/dev/null \
    | sed 's|^\./||' | sort) || true
}

# Warn (never stop) when a .env file is not ignored by git: Claude Code's Grep
# tool searching a folder reads every file there that git does not ignore, and
# the guard refuses a Grep only when its path or glob names the file.
warn_if_env_not_ignored() {
  local relative unignored="" count=0
  while IFS= read -r relative; do
    if [ -z "$relative" ] || git -C "$TARGET" check-ignore -q -- "$relative" 2>/dev/null; then continue; fi
    count=$((count + 1))
    if [ "$count" -le "$ENV_WARNING_LIMIT" ]; then unignored="$unignored  $relative"$'\n'; fi
  done < <(find_env_files)
  [ "$count" -gt 0 ] || return 0
  echo "WARNING: git does not ignore these files, so Claude Code's Grep tool reads them" >&2
  echo "when it searches their folder (the guard refuses Grep only when its path or glob" >&2
  echo "names a secret). Add .env* to .gitignore:" >&2
  printf '%s' "$unignored" >&2
  if [ "$count" -gt "$ENV_WARNING_LIMIT" ]; then echo "  … and $((count - ENV_WARNING_LIMIT)) more" >&2; fi
  return 0
}

# What to tell the user when files already exist and --force was not given.
print_conflict_advice() {
  if $MERGE_SETTINGS; then
    echo "Nothing was changed. The hooks are already installed: re-run with" >&2
    echo "--force --merge-settings to back them up and overwrite them; hook entries" >&2
    echo "already in .claude/settings.json are not added a second time." >&2
  else
    echo "Nothing was changed. Re-run with --force to back them up and overwrite," >&2
    echo "or with --merge-settings if the only conflict is .claude/settings.json." >&2
  fi
}

make_backup_dir() {
  mkdir -p "$TARGET/$BACKUP_ROOT_NAME"
  mktemp -d "$TARGET/$BACKUP_ROOT_NAME/$(date +%Y%m%d-%H%M%S).XXXX"
}

# Copy one file (or the link itself, never its target) into the backup folder.
backup_file() {
  local relative="$1" backup_dir="$2"
  local destination="$backup_dir/$relative"
  if [ -e "$destination" ] || [ -L "$destination" ]; then
    echo "Backup already holds $relative; refusing to overwrite it." >&2
    exit "$EXIT_CONFLICT"
  fi
  mkdir -p "$(dirname "$destination")"
  cp -pP "$TARGET/$relative" "$destination"
}

copy_file() {
  local relative="$1"
  mkdir -p "$TARGET/$(dirname "$relative")"
  # Removed first so a link or a hard link is replaced, never written through.
  rm -f "$TARGET/$relative"
  cp "$(source_of "$relative")" "$TARGET/$relative"
  case "$relative" in
    .claude/hooks/*) chmod 755 "$TARGET/$relative" ;;
  esac
}

# Add every guard's hook entry to an existing settings.json, skipping any
# command already registered, so running the merge twice changes nothing.
merge_settings() {
  python3 -I -S - "$SETTINGS_SOURCE" "$TARGET/$SETTINGS_RELATIVE" <<'PY'
import json, os, stat, sys, tempfile
template_path, target_path = sys.argv[1], sys.argv[2]
with open(template_path) as handle:
    template = json.load(handle)
with open(target_path, encoding="utf-8") as handle:
    target = json.load(handle)
existing = target.setdefault("hooks", {})
added = 0
for event, groups in template["hooks"].items():
    target_groups = existing.setdefault(event, [])
    registered = {hook.get("command") for group in target_groups for hook in group.get("hooks", [])}
    for group in groups:
        fresh = [hook for hook in group["hooks"] if hook["command"] not in registered]
        if fresh:
            target_groups.append({**group, "hooks": fresh})
            added += len(fresh)
directory = os.path.dirname(target_path)
descriptor, temporary = tempfile.mkstemp(prefix=".settings.", suffix=".json", dir=directory)
with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
    json.dump(target, handle, indent=2, ensure_ascii=False)
    handle.write("\n")
# mkstemp creates the file 0600; keep the mode the user's settings.json had.
os.chmod(temporary, stat.S_IMODE(os.stat(target_path).st_mode))
os.replace(temporary, target_path)
print(f"merged {added} hook(s) into {target_path}")
PY
}

main() {
  parse_arguments "$@"
  require_tools
  [ -d "$SCRIPT_DIR/$HOOKS_RELATIVE" ] && [ -f "$SETTINGS_SOURCE" ] || {
    echo "Hooks or settings.example.json not found next to this script: $SCRIPT_DIR" >&2; exit "$EXIT_USAGE"; }
  [ -d "$TARGET" ] || { echo "Target is not a directory: $TARGET" >&2; exit "$EXIT_USAGE"; }
  TARGET="$(CDPATH= cd -- "$TARGET" && pwd)"
  [ -d "$TARGET/.git" ] || echo "Note: $TARGET is not a git repository root. Installing anyway."

  install_files | check_destinations_inside_target || exit "$EXIT_CONFLICT"
  warn_if_hooks_disabled
  warn_if_env_not_ignored
  if $MERGE_SETTINGS; then
    check_settings_not_linked || exit "$EXIT_CONFLICT"
    if [ -e "$TARGET/$SETTINGS_RELATIVE" ]; then check_mergeable_settings || exit "$EXIT_CONFLICT"; fi
  fi

  local conflicts
  conflicts="$(find_conflicts)"
  if [ -n "$conflicts" ] && ! $FORCE; then
    echo "These files already exist in $TARGET:" >&2
    printf '  %s\n' $conflicts >&2
    print_conflict_advice
    exit "$EXIT_CONFLICT"
  fi

  if $DRY_RUN; then
    echo "Dry run — would install into $TARGET:"
    install_files | sed 's/^/  /'
    [ -n "$conflicts" ] && { echo "Would back up and overwrite:"; printf '  %s\n' $conflicts; }
    exit 0
  fi

  local settings_exists=false
  [ -e "$TARGET/$SETTINGS_RELATIVE" ] && settings_exists=true
  local backup_dir=""
  if [ -n "$conflicts" ] || { $MERGE_SETTINGS && $settings_exists; }; then
    backup_dir="$(make_backup_dir)"
  fi
  local relative
  if [ -n "$conflicts" ]; then
    for relative in $conflicts; do backup_file "$relative" "$backup_dir"; done
    echo "Backed up $(printf '%s\n' $conflicts | wc -l | tr -d ' ') file(s) to $backup_dir"
  fi

  local copied=0
  while IFS= read -r relative; do
    if is_merged_settings "$relative" && $settings_exists; then
      backup_file "$relative" "$backup_dir"
      merge_settings
      continue
    fi
    copy_file "$relative"
    copied=$((copied + 1))
  done < <(install_files)

  echo "Installed $copied file(s) into $TARGET"
  echo "Next: start Claude Code in $TARGET; the guards run before every matching tool call."
}

main "$@"
