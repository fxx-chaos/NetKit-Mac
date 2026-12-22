import Foundation
import SwiftUI
import WidgetKit

struct CardData:Codable,Equatable {
    static let kind="NetKitMacStatus"
    var stamp=Date()
    var title="等待NetKit"
    var healthy=false
    var entry:String?
    var exit:String?
    var webRTC:String?
    var systemDNS:[String]=[]
    var safariDNS:[String]=[]
    // Optional fields keep older WidgetKit snapshots decodable during updates.
    var entryRegion:String?
    var exitRegion:String?
    var rtcRegion:String?
    var systemRegions:[String]?
    var safariRegion:String?
    var browserAt:Date?
    var browserExpired:Bool?
    var automatic:Bool?
    var nextBrowserAt:Date?
    mutating func expireBrowser(at date:Date) {
        guard let at=browserAt, date < at || date.timeIntervalSince(at) >= 1900 else {return}
        browserAt=nil; browserExpired=true
        webRTC=nil; rtcOK=nil; rtcRegion=nil
        safariDNS=[]; resolverOK=nil; safariRegion=nil
    }
    var browserPlaceholder:String {
        if testing {return "检测中…"}
        if webFailed {return "读取失败"}
        if browserExpired == true {return "已过期"}
        if browserAt != nil {return "未取到地址"}
        return automatic == true ? "待复测" : "待实测"
    }
    var checkedAt:Date?
    // Keep each assessment separate, including when addresses are masked.
    var entryOK:Bool?
    var dnsOK:Bool?
    var rtcOK:Bool?
    var resolverOK:Bool?
    var galleryPreview:Bool?
    var widgetAdded:Bool?
    var code:Bool?
    var blocks:Int?
    var hidden=false
    var testing=false
    var webFailed=false
    var exitOK:Bool?
    var stale=false
    var shouldOpen=false
    var time:String {
        let f=DateFormatter();f.dateFormat="HH:mm";return f.string(from:stamp)
    }
    func value(_ v:String?,_ empty:String="待核对")->String {
        guard let v=v,!v.isEmpty else{return empty}
        return hidden ? "••••••••":v
    }
    var telemetry:String {
        let desk=(blocks==5 ? "桌面已设限":"桌面待查")
        let cli=code.map{$0 ? "Code 已关":"Code 待查"} ?? "Code 待查"
        return desk+" · "+cli
    }
    func sanitized() -> Self {
        var x=self
        if x.hidden {
            if x.healthy { x.title = "NetKit" }
            x.entry=nil;x.exit=nil;x.webRTC=nil;x.systemDNS=[];x.safariDNS=[]
            x.entryRegion=nil;x.exitRegion=nil;x.rtcRegion=nil
            x.systemRegions=nil;x.safariRegion=nil
        }
        return x
    }
    static func privateExample() -> CardData {
        var d = CardData()
        d.title = "NetKit"
        d.hidden = true
        d.healthy = true
        d.stamp = Calendar.current.date(from: DateComponents(year: 2001, month: 1, day: 1, hour: 9, minute: 41))!
        d.checkedAt = d.stamp
        d.browserAt = d.stamp
        d.entryOK = true
        d.exitOK = true
        d.rtcOK = true
        d.dnsOK = true
        d.resolverOK = true
        d.code = true
        d.blocks = 5
        return d
    }
    static func gallery() -> CardData {
        var d=CardData()
        d.title="NetKit";d.hidden=true;d.galleryPreview=true
        return d
    }
    static func absent()->CardData {
        var d=CardData()
        d.title="点按打开NetKit";d.shouldOpen=true
        return d
    }
}

enum RowMark:Equatable {
    case checked, waiting, caution, limited, pending
    static func result(_ value:Bool?,busy:Bool=false)->Self {
        switch value {
        case true?:return .checked
        case false?:return .caution
        case nil:return busy ? .pending:.waiting
        }
    }
    var symbol:String {
        switch self{
        case .checked:return "checkmark.circle.fill"
        case .waiting:return "clock"
        case .caution:return "exclamationmark.triangle.fill"
        case .limited:return "shield.lefthalf.filled"
        case .pending:return "hourglass"
        }
    }
    var label:String {
        switch self {
        case .checked:return "已核对"
        case .waiting:return "等待核对"
        case .caution:return "需要检查"
        case .limited:return "部分遥测已设限"
        case .pending:return "检测中"
        }
    }
    var color:Color {
        switch self{
        case .checked:return .green
        case .waiting:return .secondary
        case .caution:return .orange
        case .limited:return .teal
        case .pending:return .blue
        }
    }
}
extension CardData {
    var telemetryMark:RowMark {
        if code==false || (blocks != nil && blocks != 5) {return .caution}
        if code==true && blocks==5 {return .limited}
        return .waiting
    }
    func displayed(_ mark:RowMark)->RowMark {
        stale || galleryPreview==true ? .waiting:mark
    }
}
struct StatusFace:View {
    let card:CardData
    var desktopControls:Bool=false
    @Environment(\.colorSchemeContrast) var contrast
    @Environment(\.colorScheme) var scheme
    private func symbolInk(_ color:Color)->Color {
        if contrast == .increased {return .primary}
        if #available(macOS 15.0, *),scheme == .light {
            return color.mix(with:.black,by:0.23)
        }
        return color
    }
    var quietInk:Color {contrast == .increased ? .primary:.primary.opacity(0.76)}
    var title:String {
        let label = card.hidden && card.healthy ? "NetKit" : card.title
        return card.stale ? "上次采样 · " + label : label
    }
    var gallery:Bool {card.galleryPreview==true}
    var icon:String {card.shouldOpen || gallery ? "network":card.stale ? "clock":card.healthy ? "checkmark.shield.fill":"exclamationmark.shield.fill"}
    var accent:Color {gallery ? .blue:card.stale || card.shouldOpen ? .secondary:card.healthy ? .green:.orange}
    // Use short region codes only for unusually long country names. VoiceOver
    // and the expanded address list retain the full localized name.
    private static let compactNames:[String:String] = {
        let locale=Locale(identifier:"zh_Hans_CN")
        var result=[String:String]()
        for region in Locale.Region.isoRegions where region.identifier.utf8.count == 2 {
            if let name=locale.localizedString(forRegionCode:region.identifier),name.count > 5 {
                result[name]=region.identifier
            }
        }
        return result
    }()
    func line(_ symbol:String,_ tint:Color,_ label:String,_ content:String,_ mark:RowMark,_ hint:String="",extra:Int=0,number:Bool=true)->some View {
        let visible=card.displayed(mark)
        return HStack(spacing:5){
            Image(systemName:symbol)
                .font(.system(size:12,weight:.semibold))
                .foregroundStyle(symbolInk(tint))
                .frame(width:17).accessibilityHidden(true)
            Text(label).font(.system(size:12,weight:.medium)).foregroundStyle(quietInk).frame(width:68,alignment:.leading)
            let text=Text(content).font(.system(size:13,weight:.medium,design:number ? .rounded:.default))
                .monospacedDigit().minimumScaleFactor(0.8).lineLimit(1).allowsTightening(true)
                .truncationMode(.middle)
            if extra > 0 && !card.hidden {
                ViewThatFits(in:.horizontal) {
                    HStack(spacing:5) {
                        text.fixedSize()
                        Text("+\(extra)").font(.system(size:11,weight:.medium)).monospacedDigit()
                            .foregroundStyle(quietInk).fixedSize()
                    }
                    text
                }.accessibilityElement(children:.ignore).accessibilityLabel(content+"，另有 \(extra) 个地址")
            } else { text }
            Spacer(minLength:0)
            if !card.hidden && !hint.isEmpty {
                Text(Self.compactNames[hint] ?? hint).font(.system(size:11.5,weight:.medium)).foregroundStyle(quietInk)
                    .accessibilityLabel(hint)
                    .lineLimit(1).minimumScaleFactor(0.82).allowsTightening(true)
                    .fixedSize(horizontal:true,vertical:false)
            }
            Image(systemName:visible.symbol)
                .font(.system(size:12,weight:.semibold))
                .symbolRenderingMode(.hierarchical)
                .foregroundStyle(symbolInk(visible.color))
                .frame(width:15).accessibilityLabel(card.stale ? "结果已过期":visible.label)
        }.frame(maxWidth:.infinity,maxHeight:.infinity,alignment:.leading)
            .accessibilityElement(children:.combine)
    }
    func location(_ ip:String?, _ region:String?) -> String {
        guard !card.hidden, let ip=ip, !ip.isEmpty else {return ""}
        return region ?? "未知"
    }
    var dnsLocation:String {
        guard !card.hidden, !card.systemDNS.isEmpty else {return ""}
        let places = card.systemDNS.prefix(2).enumerated().map { idx,ip in
            location(ip,(card.systemRegions?.indices.contains(idx) == true) ? card.systemRegions?[idx]:nil)
        }
        return Set(places).count == 1 ? places[0]:places.joined(separator:" / ")
    }
    func masked(_ content:String)->String {card.hidden ? "••••••••":content}
    var dnsLabel:String {
        let result=card.systemDNS.prefix(2).joined(separator:"  ·  ")
        return result.isEmpty ? "待核对":result
    }
    var webPlaceholder:String {card.browserPlaceholder}
    var body:some View{
        VStack(alignment:.leading,spacing:0) {
            HStack(spacing:5){
                Image(systemName:icon).symbolRenderingMode(.hierarchical).foregroundStyle(symbolInk(accent))
                    .font(.system(size:16,weight:.semibold)).frame(width:17).widgetAccentable()
                    .accessibilityHidden(true)
                Text(title).font(.system(size:15,weight:.semibold)).lineLimit(1).minimumScaleFactor(0.76)
                Spacer(minLength:1)
                if !desktopControls && !card.shouldOpen && !gallery {
                    Text(card.time).font(.system(size:11,weight:.medium)).monospacedDigit().foregroundStyle(quietInk)
                        .accessibilityLabel("本机采样 "+card.time)
                }
            }.frame(height:22).padding(.bottom,3)
            if card.shouldOpen {
                Spacer()
                Text("打开助手后可查看节点、出口、WebRTC、DNS 和 Claude 遥测设置。")
                    .font(.body).foregroundStyle(.secondary).lineLimit(3).fixedSize(horizontal:false,vertical:true)
                Spacer()
            }else{
                line("arrow.down.left",.blue,"节点入口",masked(card.value(card.entry)),.result(card.entryOK),location(card.entry,card.entryRegion))
                line("arrow.up.right",.blue,"公网出口",masked(card.value(card.exit,card.testing ? "检测中…":"待检测")),.result(card.exitOK,busy:card.testing),location(card.exit,card.exitRegion))
                line("video",.indigo,"WebRTC",masked(card.value(card.webRTC,webPlaceholder)),.result(card.rtcOK,busy:card.testing),location(card.webRTC,card.rtcRegion))
                line("server.rack",.teal,"系统 DNS",masked(dnsLabel),.result(card.dnsOK),dnsLocation,extra:max(0,card.systemDNS.count-2))
                line("safari",.blue,"Safari DNS",masked(card.value(card.safariDNS.first,webPlaceholder)),.result(card.resolverOK,busy:card.testing),location(card.safariDNS.first,card.safariRegion),extra:max(0,card.safariDNS.count-1))
                line("hand.raised",.orange,"Claude 遥测",gallery ? "桌面与 Code":card.telemetry,card.telemetryMark,number:false)
            }
        }.lineLimit(1).frame(maxWidth:.infinity,maxHeight:.infinity,alignment:.topLeading)
        .foregroundStyle(.primary).privacySensitive()
    }
}
