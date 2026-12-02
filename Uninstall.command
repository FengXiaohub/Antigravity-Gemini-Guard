#!/bin/sh
# Finder double-click uninstaller for Proxy Guard LaunchAgent and helper apps.
HERE=$(CDPATH= cd -- "$(/usr/bin/dirname -- "$0")" && /bin/pwd)
OUTPUT=$(/bin/sh "$HERE/uninstall.sh" 2>&1)
RESULT=$?
/usr/bin/printf '%s\n' "$OUTPUT"
if [ "$RESULT" -eq 0 ]; then TITLE="Antigravity 助手已卸载"; else TITLE="Antigravity 助手卸载未完成"; fi
/usr/bin/osascript -e 'on run args
    tell current application to activate
    display alert (item 1 of args) message (item 2 of args)
end run' "$TITLE" "$OUTPUT" >/dev/null 2>&1 || true
exit "$RESULT"
