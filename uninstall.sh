#!/bin/sh
# Unloads Proxy Guard LaunchAgent and removes helper bundles while keeping official apps untouched.
set -eu
die() { /usr/bin/printf '错误：%s\n' "$1" >&2; exit 1; }
case "${HOME-}" in
    ""|/|[!/]*) die "用户目录异常，卸载已停止。" ;;
esac
HERE=$(CDPATH= cd -- "$(/usr/bin/dirname -- "$0")" && /bin/pwd)
[ -x /usr/bin/python3 ] || die "Python 暂不可用，请先完成 Apple 命令行工具安装后重试。"
exec /usr/bin/python3 -B "$HERE/guard/proxy_guard.py" uninstall --remove-helpers "$@"
