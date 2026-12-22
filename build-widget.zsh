#!/bin/zsh -f
set -euo pipefail
cd "${0:A:h}"
if (( $# != 1 )) || [[ "${1%/}" != /*.app || ! -d "$1/Contents" ]]; then
    print -u2 "用法：build-widget.zsh /绝对路径/NetKit.app"
    exit 2
fi

app="${1%/}"
host_id=$(/usr/bin/plutil -extract CFBundleIdentifier raw "$app/Contents/Info.plist")
if [[ "$host_id" != org.netkitmac.monitor ]]; then
    print -u2 "宿主应用标识不匹配。"
    exit 2
fi

widget="$app/Contents/PlugIns/NetworkWidget.appex"
contents="$widget/Contents"
for directory in "$app/Contents/PlugIns" "$widget" "$contents" "$contents/MacOS" "$contents/Resources"; do
    if [[ -L "$directory" ]]; then
        print -u2 "组件目录不能是符号链接。"
        exit 2
    fi
    /bin/mkdir -p "$directory"
done

# Keep the Swift @main symbol alongside the macOS app-extension entry point.
/usr/bin/env -i HOME="$HOME" PATH=/usr/bin:/bin:/usr/sbin:/sbin /usr/bin/swiftc \
    -swift-version 5 -parse-as-library -application-extension -D NATIVE_WIDGET \
    -module-cache-path "${app:h}/cache" -target arm64-apple-macosx14.0 \
    -module-name NetworkWidget -framework Foundation -framework SwiftUI -framework WidgetKit \
    -Xlinker -e -Xlinker _NSExtensionMain -Xlinker -u -Xlinker _main \
    -o "$contents/MacOS/NetworkWidget" Shared.swift Widget.swift Relay.swift

entitlements=$(/usr/bin/mktemp -t NetworkWidget-entitlements)
trap '/bin/rm -f "$entitlements"' EXIT
/usr/bin/python3 -I -B - "$contents" "$entitlements" <<'PY'
import os
from pathlib import Path
import plistlib
import secrets
import sys

contents, entitlements = map(Path, sys.argv[1:])
info = {
    "CFBundleName": "NetworkWidget",
    "CFBundleDisplayName": "NetKit",
    "CFBundleDevelopmentRegion": "zh_CN",
    "CFBundleLocalizations": ["zh_CN"],
    "CFBundleExecutable": "NetworkWidget",
    "CFBundleIdentifier": "org.netkitmac.monitor.widget",
    "CFBundleInfoDictionaryVersion": "6.0",
    "CFBundlePackageType": "XPC!",
    "CFBundleShortVersionString": "1.4.3",
    "CFBundleVersion": "9",
    "CFBundleSupportedPlatforms": ["MacOSX"],
    "LSMinimumSystemVersion": "14.0",
    "NSExtension": {"NSExtensionPointIdentifier": "com.apple.widgetkit-extension"},
}
(contents / "Info.plist").write_bytes(plistlib.dumps(info))
entitlements.write_bytes(plistlib.dumps({
    "com.apple.security.app-sandbox": True,
    "com.apple.security.network.client": True,
}))

# Generate the raw key only in the extension, before sealing its resources.
key = contents / "Resources" / "channel.key"
key.unlink(missing_ok=True)
fd = os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
with os.fdopen(fd, "wb") as stream:
    os.fchmod(stream.fileno(), 0o600)
    stream.write(secrets.token_bytes(32))
PY

/usr/bin/codesign --force --sign - --options runtime --entitlements "$entitlements" "$widget"
/usr/bin/codesign --verify --strict --verbose "$widget"
