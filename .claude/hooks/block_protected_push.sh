#!/bin/bash
# PreToolUse (Bash|terminal) hook. Refuses pushes that could move a protected branch, and gh pr merge.
# The logic lives in block_protected_push.py beside this file. This wrapper fails OPEN:
# only the script's deliberate refusal code (3) becomes exit 2. Python uses 1
# for a crash and 2 for a missing script, so neither can block a tool call.
# -E -s -S: Python starts without PYTHONPATH, PYTHONHOME, a sitecustomize.py or a .pth,
# so nothing that lies in the repository can take the place of its own modules. -X utf8: a
# command may hold letters that the language setting of the shell does not have.
HOOK_DIR="${BASH_SOURCE[0]%/*}"
python3 -E -s -S -B -X utf8 "$HOOK_DIR/block_protected_push.py" && exit 0
[ $? -eq 3 ] && exit 2
# python3 did not start here (asdf, an old pyenv, a Python older than 3.8): try the system's own.
/usr/bin/python3 -E -s -S -B -X utf8 "$HOOK_DIR/block_protected_push.py" && exit 0
[ $? -eq 3 ] && exit 2
echo "block_protected_push did not run: no working python3 here, so this call was NOT checked." >&2
exit 1
