"""Prepare and validate an optional macOS LaunchDaemon. No changes by default."""

import argparse
import os
from pathlib import Path
import plistlib
import shlex
import subprocess
import sys


ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / "virtual-guard.sh"
LABEL = "local.appsconnect.virtualguard"
DESTINATION = "/Library/Application Support/" + LABEL
PROGRAM = DESTINATION + "/virtual-guard.sh"
PLIST = "/Library/LaunchDaemons/" + LABEL + ".plist"
ENV = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"}

# These actions are run only after the user has selected an explicit action,
# confirmed it interactively and obtained administrative authorization.
PREAMBLE = """\
set -eu
export PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C
umask 077
test "$(/usr/bin/id -u)" = 0 || exit 77
cd /
""" + "".join(f"{name}={shlex.quote(value)}\n" for name, value in {
    "label": LABEL, "folder": DESTINATION, "guard": PROGRAM, "plist": PLIST,
}.items())

INSTALL = r"""
for path in "$folder" "$plist" "/var/run/$label"; do
    if test -e "$path" || test -L "$path"; then
        echo "Existing installation or conflicting file. No overwrite." >&2
        exit 7
    fi
done
if /bin/launchctl print "system/$label" >/dev/null 2>&1; then
    echo "LaunchDaemon already loaded. No overwrite." >&2
    exit 7
fi
/bin/mkdir -m 0755 "$folder"
armed=0
loaded=0
created_plist=0
cleanup() {
    rc=$?
    trap - EXIT INT HUP TERM
    set +e
    echo "Installation failed. Rolling back this installation." >&2
    if test "$loaded" = 1; then
        /bin/launchctl bootout "system/$label" || exit 91
    fi
    if test "$armed" = 1; then
        /bin/sh "$guard" --remove || {
            echo "Retained files for manual review. Cleanup failed." >&2
            exit 92
        }
    fi
    if test "$created_plist" = 1; then /bin/unlink "$plist"; fi
    test ! -f "$guard" || /bin/unlink "$guard"
    /bin/rmdir "$folder"
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT HUP TERM
set -C
/usr/bin/printf '%s' "$body" > "$guard"
/usr/sbin/chown root:wheel "$folder" "$guard"
/bin/chmod 0755 "$guard"
/bin/sh -n "$guard"
/bin/sh "$guard" --preflight
/usr/bin/printf '%s' "$config" > "$plist"
created_plist=1
/usr/sbin/chown root:wheel "$plist"
/bin/chmod 0644 "$plist"
/usr/bin/plutil -lint "$plist"
/bin/sh "$guard" --first
armed=1
/bin/sh "$guard" --start
/bin/launchctl bootstrap system "$plist"
loaded=1
/bin/launchctl print "system/$label" >/dev/null
trap - EXIT INT HUP TERM
echo "Virtual address guard installed."
"""

UNINSTALL = r"""
# Reject pre-existing deployments from other sources, even with the same label.
test ! -L "$folder" && test -d "$folder" &&
    test "$(/usr/bin/stat -f '%u:%Lp' "$folder")" = 0:755 || exit 42
test ! -L "$guard" && test -f "$guard" &&
    test "$(/usr/bin/stat -f '%u:%Lp' "$guard")" = 0:755 &&
    /usr/bin/grep -Fqx '# NetKit-Mac virtualguard v1' "$guard" || exit 42
test ! -L "$plist" && test -f "$plist" &&
    test "$(/usr/bin/stat -f '%u:%Lp' "$plist")" = 0:644 &&
    test "$(/usr/bin/plutil -extract Label raw "$plist")" = "$label" &&
    test "$(/usr/bin/plutil -extract ProgramArguments.1 raw "$plist")" = "$guard" || exit 42
if /bin/launchctl print "system/$label" >/dev/null 2>&1; then
    /bin/launchctl bootout "system/$label"
fi
/bin/sh "$guard" --remove
/bin/unlink "$plist"
/bin/unlink "$guard"
/bin/rmdir "$folder"
echo "Virtual address guard removed."
"""


def check_shell(script):
    subprocess.run(["/bin/sh", "-n"], input=script, text=True, env=ENV, check=True)


def checked_commands():
    if SOURCE.is_symlink() or not SOURCE.is_file():
        raise SystemExit("缺少虚拟网段保护脚本，或该文件为符号链接。")
    body = SOURCE.read_text(encoding="utf-8")
    check_shell(body)
    config = plistlib.dumps({
        "Label": LABEL,
        "ProgramArguments": ["/bin/sh", PROGRAM, "--monitor"],
        "RunAtLoad": True,
        "KeepAlive": True,
        "ThrottleInterval": 10,
        "ProcessType": "Background",
    }).decode("utf-8")
    if plistlib.loads(config.encode())["Label"] != LABEL:
        raise SystemExit("LaunchDaemon 配置无效。")
    # Embed one immutable snapshot. No root process executes a user-writable path.
    install = (PREAMBLE + "body=" + shlex.quote(body) + "\nconfig=" +
               shlex.quote(config) + "\n" + INSTALL)
    uninstall = PREAMBLE + UNINSTALL
    check_shell(install)
    check_shell(uninstall)
    return install, uninstall


def main():
    parser = argparse.ArgumentParser(description="默认仅作离线语法和配置检查。", allow_abbrev=False)
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--install", action="store_true", help="确认后安装系统守护任务")
    actions.add_argument("--uninstall", action="store_true", help="确认后卸载本版本的守护任务")
    options = parser.parse_args()
    install, uninstall = checked_commands()
    if not (options.install or options.uninstall):
        print("脚本和 LaunchDaemon 配置通过静态预检。未检查当前网络，未改动系统。")
        return
    if sys.platform != "darwin" or os.geteuid() == 0 or not sys.stdin.isatty():
        raise SystemExit("请从 macOS 普通用户的交互式终端运行。")
    if options.install:
        subprocess.run(
            ["/bin/sh", str(SOURCE), "--preflight"], env=ENV, check=True,
        )
        print("将安装系统级常驻任务，启用 PF 并为全机的 198.18.0.0/16 增加过滤和路由。")
        action, command = "INSTALL", install
    else:
        print("将停止本项目的常驻任务，撤销该虚拟网段的保护规则和路由。")
        action, command = "UNINSTALL", uninstall
    if input(f"请输入 {action} 继续，直接回车取消。\n> ").strip() != action:
        raise SystemExit("已取消。")
    subprocess.run(["/usr/bin/sudo", "--", "/bin/sh", "-c", command], check=True)


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as error:
        # Do not include subprocess arguments or generated scripts in logs.
        raise SystemExit(f"检查或操作失败，退出码 {error.returncode}。")
