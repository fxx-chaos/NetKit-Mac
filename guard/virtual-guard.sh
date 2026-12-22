#!/bin/sh
# NetKit-Mac virtualguard v1
# Maintain three marked IPv4 routes and one PF child anchor only.
# Default action is read-only. Never write the default route or root PF rules.
set -u
PATH=/usr/bin:/bin:/usr/sbin:/sbin
LC_ALL=C
export PATH LC_ALL
umask 077
BASE=198.18.0.0/16
LOW=198.18.0.0/17
HIGH=198.18.128.0/17
tunnel() {
    state=$(/usr/sbin/scutil --nc status 'Apps Connect') || return 1
    dev=$(printf '%s\n' "$state" | /usr/bin/awk '
     NR==1 && $0=="Connected" {up=1}
     /IsPrimaryInterface : 1/ {primary=1}
     /InterfaceName : utun[0-9]+$/ {iface=$NF}
     END {if(up && primary && iface ~ /^utun[0-9]+$/) print iface}')
    test -n "$dev" || return 1
    /usr/sbin/scutil --nc show 'Apps Connect' | /usr/bin/grep -Eq 'NEProviderBundleIdentifier : uk\.skynet\.ios\.pt$' || return 1
    /sbin/ifconfig "$dev" | /usr/bin/grep -Eq 'inet 198\.18\.0\.1 ' || return 1
    /sbin/route -n get default 2>/dev/null | /usr/bin/awk -v vpn="$dev" '$1=="interface:" && $2==vpn {ok=1} END {exit !ok}' || return 1
    printf '%s\n' "$dev"
}
# Distinguish the exact /16 and /17s from host routes, clones, and other owners.
load_table() {
    table=$(/usr/sbin/netstat -rn -f inet) || return 1
    printf '%s\n' "$table" | /usr/bin/grep -q '^Destination' || return 1
}
lookup() {
    printf '%s\n' "$table" | /usr/bin/awk -v key="$1" '
        $1~/^198[.]18([.]0([.]0)?)?\/16$/ {slot="198.18.0.0/16"}
        $1~/^198[.]18([.]0([.]0)?)?\/17$/ {slot="198.18.0.0/17"}
        $1~/^198[.]18[.]128([.]0)?\/17$/ {slot="198.18.128.0/17"}
        slot==key && $3 !~ /I/ {
            seen++
            if ($3 !~ /1/ || $3 !~ /2/ || $3 !~ /S/) other=1
            if (key=="198.18.0.0/16" && ($3!~/R/ || $4!="lo0")) other=1
            if (key!="198.18.0.0/16" && $4!~/^utun[0-9]+$/) other=1
            device=$4
        }
        {slot=""}
        END {if(other || seen>1) print "foreign";else if(seen) print device;else print "-"}'
}
del_own() {
    load_table || return 1
    owner=$(lookup "$1")
    case "$owner" in -|foreign) return 0;; esac
    /sbin/route -nq delete -net "$1" -proto1 -proto2 >/dev/null 2>&1
}
ensure_deny() {
    load_table || return 1
    case "$(lookup "$BASE")" in
      lo0) return 0;;
      -) /sbin/route -nq add -net "$BASE" -static -proto1 -proto2 -reject 127.0.0.1 || return 1;;
      *) return 1;;
    esac
    load_table && test "$(lookup "$BASE")" = lo0
}
ensure_tunnel() {
    load_table || return 1
    owner=$(lookup "$1")
    case "$owner" in
      "$2") return 0;;
      foreign) return 1;;
      -) ;;
      *) del_own "$1" || return 1;;
    esac
    /sbin/route -nq add -net "$1" -static -proto1 -proto2 -interface "$2" || return 1
    load_table && test "$(lookup "$1")" = "$2"
}
verify_target() {
    /sbin/route -n get "$1" 2>/dev/null | /usr/bin/awk -v d="$2" '
      $1=="interface:" && $2==d {ok=1}
      /flags:.*REJECT/ {reject=1}
      END {exit !(ok && (d=="lo0" ? reject : !reject))}'
}
audit() {
    load_table || return 1
    wanted=$(tunnel) || wanted=""
    low=$(lookup "$LOW"); high=$(lookup "$HIGH"); deny=$(lookup "$BASE")
    printf 'VPN=%s low=%s high=%s reject=%s\n' "${wanted:-offline}" "$low" "$high" "$deny"
    test "$deny" = lo0 && test "$low" = "${wanted:--}" && test "$high" = "${wanted:--}" || return 1
    verify_target 198.18.93.197 "${wanted:-lo0}" && verify_target 198.18.236.191 "${wanted:-lo0}"
}
# Dedicated child of the stock wildcard anchor. Never reload the main ruleset.
anchor=com.apple/local.appsconnect.virtualguard
state_dir=/var/run/local.appsconnect.virtualguard
tokenfile="$state_dir/pf-token"
prepare_state() {
    if test ! -e "$state_dir"; then /bin/mkdir -m 0755 "$state_dir" || return 1; fi
    test ! -L "$state_dir" && test -d "$state_dir" && test "$(stat -f '%u:%Lp' "$state_dir")" = 0:755
}
pf_attached() {
    /sbin/pfctl -sr 2>/dev/null | grep -Fq 'anchor "com.apple/*"'
}
pf_active() {
    /sbin/pfctl -si 2>/dev/null | grep -Eq '^Status: Enabled'
}
pf_rules() {
    /sbin/pfctl -a "$anchor" -sr 2>/dev/null
}
pf_initial() {
    pf_attached || { echo 'PF wildcard not available'; return 1; }
    initial=$(pf_rules) || return 1
    test -z "$initial" && test ! -e "$state_dir" && test ! -L "$state_dir" || return 1
    prepare_state
}
pf_release() {
    current=$(pf_rules) || return 1
    own_filter "$current" || return 1
    /sbin/pfctl -q -a "$anchor" -F rules 2>/dev/null || return 1
    if test -s "$tokenfile"; then
        tok=$(cat "$tokenfile")
        case "$tok" in ''|*[!0-9]*) return 1;; esac
        /sbin/pfctl -X "$tok" >/dev/null 2>&1 && /bin/unlink "$tokenfile" || return 1
    fi
}
pf_ref() {
    if test -s "$tokenfile" && pf_active; then return 0; fi
    receipt=$(/sbin/pfctl -E 2>&1) || return 1
    tok=$(printf '%s\n' "$receipt" | awk '/^Token[ :]+[0-9]+/{print $NF;exit}')
    case "$tok" in ''|*[!0-9]*) echo "PF enable token unavailable"; return 1;; esac
    printf '%s\n' "$tok" > "$tokenfile" || { /sbin/pfctl -X "$tok"; return 1; }
    pf_active
}
# Do not overwrite unrelated PF rules if names collide.
own_filter() {
    test -z "$1" && return 0
    printf '%s\n' "$1" | awk '
      /^block drop out quick( on ! *utun[0-9]+)? inet from any to 198[.]18[.]0[.]0\/16$/ {ok++}
      END {exit !(NR==1 && ok==1)}'
}
pf_sync() {
    pf_attached || return 1
    case "$1" in
        "") devspec="";;
        utun[0-9]*) devspec=" on ! $1";;
        *) return 1;;
    esac
    rule="block drop out quick${devspec} inet from any to $BASE"
    current=$(pf_rules) || return 1
    own_filter "$current" || return 1
    normalized=$(printf '%s' "$current" | sed -e 's/on !/on ! /' -e 's/  */ /g')
    if test "$normalized" != "$rule"; then
        printf '%s\n' "$rule" | /sbin/pfctl -q -a "$anchor" -f - || return 1
        pf_rules | grep -q '198\.18\.0\.0/16' || return 1
    fi
    applied=$(pf_rules | sed -e 's/on !/on ! /' -e 's/  */ /g') || return 1
    test "$applied" = "$rule" && pf_ref
}
reconcile() {
    wanted=$(tunnel) || wanted=""
    pf_ok=yes
    pf_sync "$wanted" || pf_ok=no
    if test -n "$wanted"; then
        if ! ensure_tunnel "$LOW" "$wanted" || ! ensure_tunnel "$HIGH" "$wanted"; then
            ensure_deny
            return 1
        fi
        ensure_deny || return 1
    else
        ensure_deny || return 1
        del_own "$LOW" && del_own "$HIGH" || return 1
    fi
    test "$pf_ok" = yes
}
preflight() {
    load_table || return 1
    for network in "$BASE" "$LOW" "$HIGH"; do
        test "$(lookup "$network")" = - || {
            echo "Existing route for $network; do not overwrite it." >&2
            return 1
        }
    done
    tunnel || { echo "Cannot verify the active Apps Connect tunnel." >&2; return 1; }
}

# Command dispatch. The offline harness stops before this line.
case "${1:---preflight}" in
    --status) audit; exit $?;;
    --preflight) preflight; exit $?;;
esac
test "$(/usr/bin/id -u)" = 0 || exit 77
case "${1:-}" in
    --first) pf_initial;;
    --start) prepare_state && reconcile && audit && pf_active; exit $?;;
    --remove)
        failed=0
        prepare_state || exit 1
        del_own "$BASE" || failed=1
        del_own "$LOW" || failed=1
        del_own "$HIGH" || failed=1
        pf_release || failed=1
        test ! -f "$state_dir/status" || /bin/unlink "$state_dir/status"
        /bin/rmdir "$state_dir" 2>/dev/null || :
        exit "$failed";;
    --monitor)
        prepare_state || exit 1
        while :; do
            # Kernel rules survive between checks. Do not publish stale success.
            if reconcile >/dev/null 2>&1 && audit >/dev/null 2>&1; then
                result=ok
            else
                result=degraded
            fi
            flag="$state_dir/status"
            printf '%s %s\n' "$result" "${wanted:-offline}" > "$flag.tmp" &&
                /bin/chmod 0644 "$flag.tmp" && /bin/mv -f "$flag.tmp" "$flag" || exit 1
            /bin/sleep 5
        done;;
    *) exit 64;;
esac
