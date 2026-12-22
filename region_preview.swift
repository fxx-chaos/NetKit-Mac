import SwiftUI
import AppKit
@main
struct Images {
    static func main(){
        _ = NSApplication.shared
        var x=CardData()
        x.title="示例节点"; x.healthy=true
        x.entry="192.0.2.12";x.exit="198.51.100.22";x.webRTC="198.51.100.22"
        x.systemDNS=["1.1.1.1","8.8.8.8"];x.safariDNS=(1...83).map{"203.0.113.\($0)"}
        x.browserAt=Date();x.checkedAt=Date();x.code=true;x.blocks=5
        x.entryOK=true;x.exitOK=true;x.rtcOK=true;x.resolverOK=true;x.dnsOK=true
        x.entryRegion="日本"; x.exitRegion="台湾"; x.rtcRegion="台湾"
        x.systemRegions=["全球任播","全球任播"]; x.safariRegion="台湾"
        let copy=try! JSONDecoder().decode(CardData.self,from:JSONEncoder().encode(x))
        precondition(copy.safariRegion=="台湾" && copy.systemRegions==x.systemRegions)
        var waiting=x
        waiting.webRTC=nil;waiting.browserAt=nil;waiting.safariDNS=[];waiting.rtcOK=nil;waiting.resolverOK=nil
        render(waiting,"waiting",false)
        var concealed=x
        concealed.hidden=true
        let privateCard=concealed.sanitized()
        precondition(privateCard.entry==nil && privateCard.exit==nil && privateCard.webRTC==nil && privateCard.systemDNS.isEmpty && privateCard.safariDNS.isEmpty)
        precondition(privateCard.displayed(.result(privateCard.rtcOK)) == .checked && privateCard.telemetryMark == .limited)
        precondition(privateCard.entryRegion == nil && privateCard.exitRegion == nil && privateCard.rtcRegion == nil && privateCard.systemRegions == nil && privateCard.safariRegion == nil)
        let json=String(decoding:try! JSONEncoder().encode(privateCard),as:UTF8.self)
        precondition(!json.contains("任播") && !json.contains("日本") && !json.contains("203.0.113"))
        render(privateCard,"icons-private",false)
        var stale=privateCard
        stale.stale=true
        precondition(stale.displayed(.checked) == .waiting && stale.displayed(stale.telemetryMark) == .waiting)
        precondition(RowMark.result(nil) == .waiting && RowMark.result(nil,busy:true) == .pending && RowMark.result(false) == .caution)
        render(x,"light",false);render(x,"dark",true)
        var long=x
        long.entry="192.0.2.188";long.entryRegion="波斯尼亚和黑塞哥维那"
        long.exit="198.51.100.122";long.exitRegion="中国大陆"
        long.webRTC="2001:db8:8888:8888::1"; long.rtcRegion="新加坡"
        long.safariDNS=(1...128).map{"203.0.113.\($0+100)"}
        long.safariRegion="马来西亚"
        render(long,"long",false,320,155)
        render(x,"compact",false,320,155)
        x.title="出口检查未通过";x.healthy=false;x.exitOK=false;x.rtcOK=false;x.code=false;x.blocks=nil
        render(x,"warning",false)
    }
    @MainActor static func render(_ x:CardData,_ name:String,_ dark:Bool,_ w:CGFloat=344,_ h:CGFloat=164) {
        let view=StatusFace(card:x).padding(.horizontal,16).padding(.vertical,11).frame(width:w,height:h)
            .background(dark ? Color(red:0.13,green:0.13,blue:0.14):.white)
            .clipShape(RoundedRectangle(cornerRadius:22,style:.continuous))
            .environment(\.colorScheme,dark ? .dark:.light)
        let image=ImageRenderer(content:view);image.scale=2
        if let cg=image.cgImage {
            let bitmap=NSBitmapImageRep(cgImage:cg)
            try? bitmap.representation(using:.png,properties:[:])?.write(to:URL(fileURLWithPath:"build/"+name+".png"))
        }
    }
}
