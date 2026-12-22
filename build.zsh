#!/bin/zsh -f
set -euo pipefail
cd "${0:A:h}"
umask 077
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
[[ ! -L build ]] || { print -u2 "build 不能是符号链接"; exit 1; }
mkdir -p build
staging="$(mktemp -d "$PWD/build/netkit.XXXXXXXX")"
trap '/bin/rm -rf -- "$staging"' EXIT
app="$staging/NetKit.app"
resources="$app/Contents/Resources"
mkdir -p "$app/Contents/MacOS" "$resources"
# No globs. A local backup, rule set, or credential must never enter the app.
cp entry.py snapshot.py safari.py safari-test.applescript bundle/{check.zsh,exitpin.py,firewall.py,observe.py,guide.txt} "$resources/"
if [[ -n "${NETKIT_MMDB:-}" ]]; then
  /usr/bin/python3 -IB tools/geo_build.py --source "$NETKIT_MMDB" "$resources/Countries.bin"
fi
/usr/bin/python3 -IB - "$app" "$staging" <<'PY'
import os
import plistlib
import sys
from pathlib import Path
contents=Path(sys.argv[1])/'Contents'
name=os.getenv('NETKIT_NODE','示例节点')
if not name.strip() or len(name)>128 or not name.isprintable():
    raise SystemExit('NETKIT_NODE must be a nonempty printable string of at most 128 characters.')
(contents/'Resources'/'expected-node.txt').write_text(name,encoding='utf-8')
info = {
    'CFBundleName':'NetKit', 'CFBundleDisplayName':'NetKit',
    'CFBundleDevelopmentRegion':'zh_CN','CFBundleLocalizations':['zh_CN'],
    'CFBundleExecutable':'NetKit','CFBundleIdentifier':'org.netkitmac.monitor',
    'CFBundlePackageType':'APPL','CFBundleVersion':'8','CFBundleShortVersionString':'1.4.2',
    'CFBundleURLTypes':[{'CFBundleURLName':'org.netkitmac.monitor','CFBundleURLSchemes':['netkit-mac']}],
    'CFBundleSupportedPlatforms':['MacOSX'],'CFBundleInfoDictionaryVersion':'6.0',
    'LSUIElement':True, 'NSHighResolutionCapable':True, 'LSMinimumSystemVersion':'14.0',
    'NSAppleEventsUsageDescription':'仅在你发起 Safari 实测时，打开并读取本次新建的两个 BrowserLeaks 页面，核对 DNS 和 WebRTC。'
}
(contents/'Info.plist').write_bytes(plistlib.dumps(info))
(Path(sys.argv[2])/'entitlements.plist').write_bytes(plistlib.dumps({'com.apple.security.automation.apple-events':True}))
PY
/usr/bin/env -i HOME="$HOME" PATH="$PATH" /usr/bin/swiftc -swift-version 5 \
  -module-cache-path "$staging/cache" -target arm64-apple-macosx14.0 \
  -o "$app/Contents/MacOS/NetKit" Core.swift IPRegion.swift Session.swift Dashboard.swift Monitor.swift Shared.swift Relay.swift Desk.swift main.swift
/bin/zsh -f build-widget.zsh "$app"
codesign --force --sign - --options runtime --entitlements "$staging/entitlements.plist" "$app"
codesign --verify --deep --strict "$app"
if [[ -e build/NetKit.app ]]; then
  [[ -d build/NetKit.app && ! -L build/NetKit.app && "$(plutil -extract CFBundleIdentifier raw build/NetKit.app/Contents/Info.plist)" == org.netkitmac.monitor ]] || { print -u2 "未知的现有构建，请先移走 build/NetKit.app"; exit 1; }
  mv build/NetKit.app "$staging/old.app"
fi
if ! mv "$app" build/NetKit.app; then
  if [[ -d "$staging/old.app" ]]; then mv "$staging/old.app" build/NetKit.app; fi
  exit 1
fi
print "已构建 build/NetKit.app"
