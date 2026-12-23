#!/bin/bash
# PreToolUse (Bash|terminal) hook. Refuses pkill -f / killall node, npm ci in a main checkout, and installs under a running dev server.
# The logic lives in block_process_and_install.py beside this file. This wrapper fails OPEN:
# only the script's deliberate refusal code (3) becomes exit 2. Python uses 1
# for a crash and 2 for a missing script, so neither can block a tool call.
HOOK_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PYTHONDONTWRITEBYTECODE=1 python3 "$HOOK_DIR/block_process_and_install.py"
STATUS=$?
[ "$STATUS" -eq 3 ] && exit 2
exit 0
