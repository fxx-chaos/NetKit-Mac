import Foundation
import Darwin

/// The host maps public network prefixes locally. The WidgetKit extension only
/// receives the names needed for the addresses on the face of the card.
enum IPRegion {
    private static let zh = Locale(identifier: "zh_Hans_CN")
    private static let anycast: Set<String> = [
        "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4",
        "2606:4700:4700::1111", "2606:4700:4700::1001",
        "2001:4860:4860::8888", "2001:4860:4860::8844"
    ]
    private static let regions: [String:String] = {
        let english = Locale(identifier: "en_US_POSIX")
        var names: [String:String] = [:]
        for item in Locale.Region.isoRegions {
            let code = item.identifier
            guard code.utf8.count == 2, code != "ZZ",
                  let name = english.localizedString(forRegionCode: code) else { continue }
            names[name.lowercased()] = code
            names[code.lowercased()] = code
        }
        names.merge(["south korea":"KR", "korea, republic of":"KR",
                     "macau":"MO","taiwan":"TW","hong kong":"HK",
                     "united states of america":"US","russian federation":"RU",
                     "czech republic":"CZ","turkey":"TR","viet nam":"VN",
                     "mainland china":"CN","china":"CN"]) { _, new in new }
        return names
    }()
    private static let tree: Data? = {
        guard let url = Bundle.main.url(forResource:"Countries", withExtension:"bin"),
              let data = try? Data(contentsOf:url,options:.mappedIfSafe),
              !data.isEmpty, data.count % 6 == 0, data.count / 6 < 0x800000 else { return nil }
        return data
    }()
    private static func translated(_ text: String?) -> String? {
        guard let text = text, text.utf8.count <= 96,
              let code = regions[text.lowercased().trimmingCharacters(in:.whitespacesAndNewlines)] else { return nil }
        switch code {
        case "CN": return "中国大陆"
        case "TW": return "台湾"
        case "HK": return "香港"
        case "MO": return "澳门"
        default: return zh.localizedString(forRegionCode:code)
        }
    }
    static func label(_ ip: String?, observed: String? = nil) -> String? {
        guard let ip = ip, !ip.isEmpty else { return nil }
        guard ip.utf8.count <= 45, !ip.utf8.contains(0) else { return "未知" }
        var v4 = in_addr(), v6 = in6_addr()
        var bytes: [UInt8]
        if inet_pton(AF_INET, ip, &v4) == 1 {
            bytes = Array(repeating:0,count:12) + withUnsafeBytes(of:&v4) { Array($0) }
        } else if inet_pton(AF_INET6, ip, &v6) == 1 {
            bytes = withUnsafeBytes(of:&v6) { Array($0) }
            if bytes.prefix(10).allSatisfy({$0 == 0}) && bytes[10] == 255 && bytes[11] == 255 {
                bytes[10] = 0; bytes[11] = 0
            } else if bytes.dropLast().allSatisfy({$0 == 0}) && bytes.last == 1 { return "本机" }
            else if bytes[0] & 0xfe == 0xfc || (bytes[0] == 0xfe && bytes[1] & 0xc0 == 0x80) { return "内网" }
        } else { return "未知" }
        if bytes.prefix(12).allSatisfy({$0 == 0}) {
            let (a,b) = (bytes[12],bytes[13])
            if a == 127 { return "本机" }
            if a == 198 && b == 18 { return "虚拟地址" }
            if a == 10 || (a == 172 && (16...31).contains(b)) || (a == 192 && b == 168)
                || (a == 169 && b == 254) || (a == 100 && (64...127).contains(b)) { return "内网" }
        }
        if anycast.contains(ip.lowercased()) { return "全球任播" }
        if let name = translated(observed) { return name }
        guard let tree = tree else { return "未知" }
        return lookup(bytes, in:tree)
    }
    static func lookup(_ bytes:[UInt8], in tree:Data) -> String {
        // Six bytes per node. A leaf carries the two ASCII country letters,
        // or a special provider/category which is not a geographic location.
        guard bytes.count == 16 else { return "未知" }
        var node = 0
        for byte in bytes {
            for bit in (0..<8).reversed() {
                guard node < tree.count / 6 else { return "未知" }
                let i = node * 6 + Int((byte >> bit) & 1) * 3
                node = (Int(tree[i]) << 16) | (Int(tree[i+1]) << 8) | Int(tree[i+2])
                if node & 0x800000 != 0 {
                    if node == 0x800001 { return "保留地址" }
                    let a = UInt8(truncatingIfNeeded:node >> 8), b = UInt8(truncatingIfNeeded:node)
                    guard node <= 0x80ffff, (65...90).contains(a), (65...90).contains(b) else { return "未知" }
                    return translated(String(decoding:[a,b],as:UTF8.self)) ?? "未知"
                }
            }
        }
        return "未知"
    }
}
