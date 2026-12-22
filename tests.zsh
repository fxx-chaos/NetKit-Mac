#!/bin/zsh -f
# No VPN changes, app launches, network I/O or elevated privileges.
set -euo pipefail
cd "${0:A:h}"
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
umask 077
tmp=$(/usr/bin/mktemp -d /tmp/netkit-suite.XXXXXXXX)
trap '/bin/rm -rf -- "$tmp"' EXIT
for testfile in test_*.py tools/test_*.py(N); do
    /usr/bin/python3 -IB "$testfile"
done
/usr/bin/python3 -IB guard/simulate.py
/usr/bin/python3 -IB guard/install.py
/bin/zsh -f monitor-test.zsh
/usr/bin/env -i HOME="$HOME" PATH="$PATH" TMPDIR="$tmp" /usr/bin/swiftc -parse-as-library -module-cache-path "$tmp/cache" \
    -swift-version 5 -target arm64-apple-macosx14.0 \
    -o "$tmp/region-tests" IPRegion.swift region_tests.swift
"$tmp/region-tests"
