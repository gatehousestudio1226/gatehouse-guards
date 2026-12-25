#!/bin/bash
# PreToolUse (Bash|terminal) hook. Refuses pkill -f / killall node, npm ci in a main checkout, and npm install / nuxi prepare while a Nuxt, Vite or Next.js dev server runs from it. Adding a package is not blocked unless that server is running.
# The logic lives in block_process_and_install.py beside this file. This wrapper fails OPEN:
# only the script's deliberate refusal code (3) becomes exit 2. Python uses 1
# for a crash and 2 for a missing script, so neither can block a tool call.
# -E -s -S: Python starts without PYTHONPATH, PYTHONHOME, a sitecustomize.py or a .pth,
# so nothing that lies in the repository can take the place of its own modules. -X utf8: a
# command may hold letters that the language setting of the shell does not have.
HOOK_DIR="${BASH_SOURCE[0]%/*}"
python3 -E -s -S -B -X utf8 "$HOOK_DIR/block_process_and_install.py" && exit 0
[ $? -eq 3 ] && exit 2
# python3 did not start here (asdf, an old pyenv, a Python older than 3.8): try the system's own.
/usr/bin/python3 -E -s -S -B -X utf8 "$HOOK_DIR/block_process_and_install.py" && exit 0
[ $? -eq 3 ] && exit 2
echo "block_process_and_install did not run: no working python3 here, so this call was NOT checked." >&2
exit 1
