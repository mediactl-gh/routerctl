#!/bin/sh
CDPATH= cd "$(dirname "$0")" || exit 1
export PYTHONDONTWRITEBYTECODE=1
if command -v python >/dev/null 2>&1; then
    exec python -X utf8 -u src/routerctl.py "$@"
fi
exec python3 -X utf8 -u src/routerctl.py "$@"
