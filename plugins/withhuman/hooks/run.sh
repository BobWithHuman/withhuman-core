#!/bin/sh
# Runs hook.py with the Python 3 of this computer: run.sh claude|codex <event>
here=$(dirname "$0")
for python in python3 python; do
  command -v "$python" >/dev/null 2>&1 || continue
  # Windows has a `python3` that only points to the Store.
  case "$(uname -s)" in
    MINGW* | MSYS* | CYGWIN*) "$python" -c "" >/dev/null 2>&1 || continue ;;
  esac
  exec "$python" "$here/hook.py" "$@"
done
case "$2" in
  SessionStart)
    echo '{"systemMessage": "WithHuman needs Python 3.8 or later on PATH: tool calls are not being checked."}'
    ;;
  PreToolUse)
    # An engine that enforces was set up here: no judgment, no call.
    if grep -q '"enforce"' "$HOME/.config/withhuman/engine-mode.json" 2>/dev/null; then
      echo "WithHuman could not check this call, so it was blocked" >&2
      exit 2
    fi
    ;;
esac
exit 0
