import Foundation
@main struct RegionTests {
    static func main() {
        func check(_ a:String?, _ s:String?,_ obs:String?=nil) {
            let actual = IPRegion.label(a,observed:obs)
            precondition(actual == s, "classification mismatch: " + (actual ?? "nil"))
        }
        check(nil, nil); check("",nil)
        check("localhost","未知");check("127.0.0.1","本机")
        check("192.168.1.1","内网");check("100.66.1.3","内网")
        check("::1","本机");check("::ffff:172.17.1.1","内网")
        check("fe80::8","内网");check("198.18.1.1","虚拟地址")
        check("1.1.1.1","全球任播");check("8.8.8.8","全球任播")
        check("198.51.100.1","台湾","TW");check("203.0.113.1","日本","japan")
        check("203.0.113.1","香港","hong kong")
        check("203.0.113.1","中国大陆","CN")
        check("203.0.113.1","美国","United States")
        check("203.0.113.1","未知","invalid metadata")
        check("2001:db8::1","未知")
        precondition(IPRegion.lookup(Array(repeating:0,count:16),in:Data()) == "未知")
        print("20 region checks passed")
    }
}
