#!/bin/sh
# One command: builds the C backend if needed, then opens the GUI.
cd "$(dirname "$0")" || exit 1
[ -x build/audit ] || make || exit 1
exec python3 09-10_gui/app.py
