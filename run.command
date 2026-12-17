#!/bin/bash
DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$DIR" || exit 1
exec /usr/bin/python3 "$DIR/app.py"
