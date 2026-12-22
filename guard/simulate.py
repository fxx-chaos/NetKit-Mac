"""Offline tests for the shell guard. No VPN, PF, privileges, or network needed."""

from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent
MARKER = "# Command dispatch. The offline harness stops before this line."
MOCKS = r"""
fail() { echo "FAIL: $1" >&2; exit 1; }
fake_scutil() {
    test "$1" = --nc && test "$3" = 'Apps Connect' || return 1
    case "$2" in
        status)
            if test -z "$vpn"; then echo Disconnected; return; fi
            echo Connected
            echo "InterfaceName : $vpn"
            echo "IsPrimaryInterface : 1";;
        show) echo "NEProviderBundleIdentifier : $provider";;
        *) return 1;;
    esac
}
fake_ifconfig() { test "$1" = "$vpn" && echo "inet 198.18.0.1 netmask"; }
fake_table() {
    echo "Destination Gateway Flags Netif"
    for i in base low high extra; do test ! -f "$i" || cat "$i"; done
}
fake_filter() {
    case "$*" in
        -sr) test "$attached" = yes && echo 'anchor "com.apple/*" all';;
        -si) test -f pf-enabled && echo 'Status: Enabled';;
        -E) : >pf-enabled; echo 'Token : 42';;
        "-a $anchor -sr") cat pf;;
        "-q -a $anchor -f -") cat >pf;;
        "-q -a $anchor -F rules") : >pf;;
        '-X 42') /bin/unlink pf-enabled;;
        *) return 55;;
    esac
}
fake_route() {
    if test "$2" = get; then
        case "$3" in
            default) echo "interface: $vpn"; return;;
            198.18.93.*) spec=low;;
            198.18.236.*) spec=high;;
            *) return 3;;
        esac
        if test -e "$spec"; then echo "interface: $(awk '{print $4}' "$spec")"
        elif test -e base; then echo "interface: lo0"; echo "flags: <UP,REJECT>"
        else echo 'interface: en0'; fi
        return 0
    fi
    case "$4" in
        "$BASE") name=base; dst=198.18/16;;
        "$LOW") name=low; dst=198.18.0/17;;
        "$HIGH") name=high; dst=198.18.128/17;;
        *) return 8;;
    esac
    case "$2" in
        add)
            test ! -e "$name" || return 9
            test "$5 $6 $7" = "-static -proto1 -proto2" || return 10
            if test "$name" = base; then
                test "$8 $9" = "-reject 127.0.0.1" || return 11
                row="127.0.0.1 UGRS12 lo0"
            else
                test "$8" = "-interface" || return 12
                row="link#1 UCS12 $9"
            fi
            echo "$dst $row" > "$name";;
        delete) /bin/unlink "$name";;
        *) return 6;;
    esac
}
set -e
: >pf
attached=yes
vpn=utun2
provider=uk.skynet.ios.pt
preflight
test ! -s pf && test ! -f low && test ! -f base || fail 'preflight changed state'
reconcile
audit
grep -qx 'block drop out quick on ! utun2 inet from any to 198.18.0.0/16' pf
if preflight 2>/dev/null; then fail 'existing guard accepted'; fi
# The tunnel disappears before the next reconciliation pass.
/bin/unlink high
/bin/unlink low
verify_target 198.18.236.191 lo0
verify_target 198.18.93.197 lo0
vpn=""
reconcile
audit
grep -qx 'block drop out quick inet from any to 198.18.0.0/16' pf
# A different interface, or the wrong provider, must not inherit access.
vpn=utun9
provider=example.invalid
reconcile
audit
test ! -f low && test ! -f high || fail 'wrong provider allowed'
provider=uk.skynet.ios.pt
reconcile
audit
grep -qx 'block drop out quick on ! utun9 inet from any to 198.18.0.0/16' pf
vpn=utun8
reconcile
audit
attached=no
if reconcile; then fail 'missing parent anchor ignored'; fi
attached=yes
vpn=""
reconcile
audit
echo '198.18.128/17 link#2 UCS en0' >high
del_own "$HIGH"
test -f high || fail 'foreign route deleted'
load_table
test "$(lookup "$HIGH")" = foreign || fail 'unmarked route accepted'
echo '198.18.0/17 link#3 UCS12I utun1' >extra
load_table
test "$(lookup "$LOW")" = - || fail 'scoped route treated as owned'
echo 'foreign rule' >>pf
if pf_sync ""; then fail 'unexpected anchor content overwritten'; fi
if pf_release; then fail 'unexpected anchor content deleted'; fi
grep -q 'foreign rule' pf
echo 'block drop out quick inet from any to 198.18.0.0/16' >pf
pf_release
test ! -s pf && test ! -f pf-enabled && test ! -f "$tokenfile" || fail 'PF reference not released'
echo 'PASS: offline transitions, PF scope and route ownership'
"""


def main():
    source = (ROOT / "virtual-guard.sh").read_text(encoding="utf-8")
    if source.count(MARKER) != 1:
        raise SystemExit("Unexpected script layout; refusing to run")
    functions = source.split(MARKER, 1)[0]
    for tool, fake in {
        "/usr/sbin/scutil": "fake_scutil",
        "/sbin/ifconfig": "fake_ifconfig",
        "/sbin/route": "fake_route",
        "/sbin/pfctl": "fake_filter",
        "/usr/sbin/netstat": "fake_table",
        "/var/run/local.appsconnect.virtualguard": '"$PWD"',
    }.items():
        if tool not in functions:
            raise SystemExit("Expected tool not found; refusing to run")
        functions = functions.replace(tool, fake)
    if re.search(r"/sbin/|/var/run/|/Library/", functions):
        raise SystemExit("Unmocked system access; refusing to run")
    with tempfile.TemporaryDirectory(prefix=".simulation-", dir=ROOT) as work:
        subprocess.run(
            ["/bin/sh"], input=functions + MOCKS, text=True, cwd=work, check=True,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
        )


if __name__ == "__main__":
    main()
