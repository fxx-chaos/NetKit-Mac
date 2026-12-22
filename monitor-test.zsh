#!/bin/zsh -f
# Uses only synthetic records, no live controller or external requests.
emulate -L zsh
set -eu
setopt pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
umask 077
src="${0:A:h}/Monitor.swift"
tmp=$(/usr/bin/mktemp -d /tmp/netkit-meter.XXXXXXXX)
trap '/bin/rm -rf -- "$tmp"' EXIT
trap 'exit 130' HUP INT TERM
/usr/bin/awk '
    /^(final[[:space:]]+)?class[[:space:]]+LiveMonitor[[:space:]:{]/ { found = 1; exit }
    { print }
    END { if (!found) exit 2 }
' "$src" > "$tmp/MeterTest.swift"
/bin/cat >> "$tmp/MeterTest.swift" <<'SWIFT'
@main
private enum MeterTests {
    private typealias Fields = LocalSampler.Dict
    private static let tun: Fields = ["enable": true, "dns-hijack": ["any:53"]]
    private static let config: Fields = [
        "tun": tun, "mixed-port": 9890, "ipv6": false, "mode": "rule"
    ]
    private static func selectors(_ first: String = monitorTarget,
                                  _ second: String = monitorTarget) -> Fields {
        func selector(_ name: String) -> Fields {
            ["type": "Selector", "all": [monitorTarget, "other"], "now": name]
        }
        return ["proxies": ["GLOBAL": selector(first), "app": selector(second)]]
    }
    private static func flow(_ host: String, _ chain: [String] = [monitorTarget],
                             port: Any = "443", dst: String = "") -> Fields {
        let meta: Fields = ["host": host, "destinationPort": port, "destinationIP": dst]
        return ["metadata": meta, "chains": chain]
    }
    static func main() async {
        var count = 0, failures = 0
        func verify(_ label: String, _ flows: [Fields] = [], cfg: Fields = config,
                    groups: Fields = selectors(), traffic: Fields? = nil,
                    expected: [Int] = [0,0], issue: String? = nil) {
            count += 1
            let ok: Bool
            do {
                let result = try LocalSampler.classify(cfg, groups,
                    traffic ?? ["connections": flows])
                ok = issue == nil && result == expected
            } catch let e as ReadingError {
                ok = e.reason == issue
            } catch {
                ok = false
            }
            if !ok { failures += 1; print("FAIL: " + label) }
        }
        verify("no flows")
        verify("case, suffix and private domains", [
            flow("CLAUDE.AI."), flow("api.anthropic.com"), flow("claudeusercontent.ai"),
            flow("chatgpt.com"), flow("a.openai.com"), flow("a.oaistatic.com"),
            flow("oaiusercontent.com"), flow("notclaude.ai", ["DIRECT"]),
            flow("chatgpt.com.example", ["DIRECT"]), flow("example.org", ["DIRECT"])
        ], expected: [3,4])
        verify("Claude direct", [flow("claude.com", ["DIRECT"])], issue: "Claude 直连")
        verify("ChatGPT direct", [flow("chatgpt.com", ["DIRECT"])], issue: "ChatGPT 直连")
        verify("Claude other route", [flow("claude.ai", ["other"])], issue: "Claude 路径有变")
        verify("ChatGPT missing route", [flow("api.openai.com", [])], issue: "ChatGPT 路径有变")
        verify("app selector", groups: selectors(monitorTarget, "other"), issue: "节点有变")
        verify("global selector", groups: selectors("other"), issue: "节点有变")
        verify("missing selectors", groups: [:], issue: "节点待确认")
        verify("missing traffic", traffic: [:], issue: "连接状态待查")
        verify("missing metadata", [[:]], issue: "连接状态待查")
        for (key, value, reason): (String, Any, String) in [
            ("mode", "global", "分流模式有变"), ("mode", "direct", "分流模式有变"),
            ("mixed-port", 8080, "VPN 配置有变"), ("ipv6", true, "VPN 配置有变"),
            ("tun", ["enable": false], "VPN 配置有变"),
            ("tun", ["enable": true], "DNS 接管有变")
        ] {
            var altered = config
            altered[key] = value
            verify("configuration " + key, cfg: altered, issue: reason)
        }
        verify("encrypted DNS", [flow("", port: 853, dst: "1.1.1.1"),
                                 flow("", port: "853", dst: "8.8.8.8")])
        verify("plaintext DNS", [flow("", port: "53", dst: "1.1.1.1")], issue: "DNS 路径有变")
        verify("unexpected DNS", [flow("", port: 853, dst: "192.0.2.1")], issue: "DNS 路径有变")
        verify("direct DNS", [flow("", ["DIRECT"], port: 853, dst: "8.8.8.8")],
               issue: "DNS 路径有变")
        for port in [3478, 5349, 19302, 19305] {
            verify("WebRTC expected route", [flow("stun.example", port: String(port))])
            verify("WebRTC direct", [flow("stun.example", ["DIRECT"], port: port)],
                   issue: "WebRTC 路径待查")
        }
        print("Synthetic checks passed: \(count - failures)/\(count)")
        exit(failures == 0 ? 0 : 1)

    }
}
SWIFT
/usr/bin/env -i HOME="$HOME" PATH="$PATH" TMPDIR="$tmp" /usr/bin/swiftc \
    -swift-version 5 -parse-as-library -module-cache-path "$tmp/cache" \
    "$tmp/MeterTest.swift" -o "$tmp/meter-test"
"$tmp/meter-test"
