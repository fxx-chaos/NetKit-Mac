import SwiftUI
import AppKit

private final class HeaderHandle:NSView {
    override func acceptsFirstMouse(for event:NSEvent?) -> Bool {true}
    override func mouseDown(with event:NSEvent) {
        window?.performDrag(with:event)
    }
    override func resetCursorRects() {addCursorRect(bounds,cursor:.openHand)}
}
private struct Grip:NSViewRepresentable {
    func makeNSView(context:Context)->NSView {HeaderHandle()}
    func updateNSView(_ nsView:NSView,context:Context){}
}
extension Dashboard {
    func region(_ ip:String?,resolver:Bool=false)->String? {
        guard !masked, let ip=ip else {return nil}
        let measured=resolver ? browser?.facts.resolverCountries?[ip] : (ip==externalIP ? externalRegion:nil)
        return IPRegion.label(ip,observed:measured)
    }
    func card(_ live:LiveMonitor)->CardData {
        let current = !live.changing && updated != nil && Date().timeIntervalSince(live.sample.date)<8
        let readyVPN = current && reading("vpn").ok && reading("node").ok && live.sample.issue==nil
        let issue=live.issue(self)
        var d=CardData()
        d.stamp=live.sample.date
        d.title=issue ?? reading("node").value
        d.healthy=issue == nil
        d.hidden=masked
        d.entry=readyVPN ? facts.entry:nil
        d.entryOK=d.entry == nil ? nil:true
        if current && (reading("vpn").state=="bad" || reading("node").state=="bad") {d.entryOK=false}
        d.systemDNS=current ? facts.dns:[]
        if current {
            let dns=reading("dns")
            if live.sample.issue?.contains("DNS")==true || dns.state=="bad" {d.dnsOK=false}
            else if readyVPN && dns.ok && Set(facts.dns)==["1.1.1.1","8.8.8.8"] {d.dnsOK=true}
        }
        d.blocks=current ? facts.blocks:nil
        d.code=current ? facts.code:nil
        let last=live.lastExit(self)
        if readyVPN,let r=exitResult,Date().timeIntervalSince(r.date)<1900 {
            d.exit=(last?.1==false && r.data.good) ? nil:externalIP
            d.checkedAt=r.date
            if !r.data.good || last?.1==false {d.exitOK=false}
            else if d.exit != nil {d.exitOK=true}
        }
        if current && last?.1==false {d.exitOK=false}
        if readyVPN, ready, let b=browser, MeasurementPolicy.freshBrowserSample(b.timestamp), last?.1 != false {
            d.webRTC=b.facts.webRTC;d.browserAt=b.timestamp;d.rtcOK=b.facts.rtcOK;d.resolverOK=b.facts.resolverOK
            d.safariDNS=b.facts.resolvers ?? []
        }
        if !masked {
            d.entryRegion=IPRegion.label(d.entry)
            d.exitRegion=region(d.exit)
            d.rtcRegion=region(d.webRTC)
            d.systemRegions=d.systemDNS.prefix(2).map { IPRegion.label($0) ?? "未知" }
            d.safariRegion=region(d.safariDNS.first,resolver:true)
        }
        d.testing=job == .safari
        d.webFailed=browserFailure != nil
        #if PREVIEW || SMOKE
        d.title="示例节点";d.healthy=true;d.hidden=false
        d.entry="192.0.2.12";d.exit="198.51.100.22";d.webRTC="198.51.100.22"
        d.systemDNS=["1.1.1.1","8.8.8.8"];d.safariDNS=(1...83).map{"203.0.113.\($0)"}
        d.browserAt=Date();d.checkedAt=Date();d.code=true;d.blocks=5
        d.entryRegion="日本";d.exitRegion="台湾";d.rtcRegion="台湾"
        d.systemRegions=["全球任播","全球任播"];d.safariRegion="台湾"
        d.entryOK=true;d.exitOK=true;d.dnsOK=true;d.rtcOK=true;d.resolverOK=true
        #endif
        return d
    }
}
struct AddressList:View {
    @ObservedObject var m:Dashboard
    @Environment(\.dismiss) var dismiss
    var sample:BrowserMeasurement? {
        guard m.ready, let b=m.browser, MeasurementPolicy.freshBrowserSample(b.timestamp) else {return nil}
        return b
    }
    func place(_ label:String?)->some View {Text(label ?? "").foregroundStyle(.secondary)}
    func val(_ v:String?)->String {m.masked ? "已隐藏":v ?? "待检测"}
    var body:some View {
        VStack(alignment:.leading,spacing:15) {
            HStack{
                Text("网络地址").font(.title2.bold())
                Spacer()
                Button(m.masked ? "显示地址":"隐藏地址"){m.masked.toggle();m.iconUpdate?()}
            }
            Grid(alignment:.leading,horizontalSpacing:18,verticalSpacing:9){
                GridRow{Text("VPN 节点入口").help("本机首先连接的服务器，地区来自本机离线地址库。");Text(val(m.facts.entry)).monospacedDigit();place(m.masked ? nil:IPRegion.label(m.facts.entry))}
                GridRow{Text("代理出口").help("检测网站看到的公网地址，地区来自最近一次出口检测。");Text(val(m.externalIP)).monospacedDigit();place(m.region(m.externalIP));Text(m.exitResult.map{shortTime($0.date)} ?? "").foregroundStyle(.secondary)}
                GridRow{Text("Safari 网页");Text(val(sample?.facts.browserIP)).monospacedDigit();place(m.region(sample?.facts.browserIP))}
                GridRow{Text("WebRTC");Text(val(sample?.facts.webRTC)).monospacedDigit();place(m.region(sample?.facts.webRTC));Text(sample.map{shortTime($0.timestamp)} ?? "").foregroundStyle(.secondary)}
                if m.masked || m.facts.dns.isEmpty {
                    GridRow{Text("系统 DNS");Text(val(nil))}
                } else {
                    ForEach(Array(m.facts.dns.enumerated()),id:\.offset) { idx, ip in
                        GridRow{Text(idx == 0 ? "系统 DNS":"").help("全球任播地址由多个地区共用。实际解析器请查看 Safari DNS。");Text(ip).monospacedDigit();place(IPRegion.label(ip))}
                    }
                }
            }.textSelection(.enabled)
            Divider()
            Text("Claude 遥测").font(.headline)
            Text((m.facts.blocks==5 ? "桌面版已核对 5 条 Sentry 和 Datadog 拦截规则。":"桌面版规则待核对。")+(m.facts.code==true ? "Claude Code 的遥测和错误报告已配置为关闭。":"Claude Code 的遥测开关待核对。")+"仍可能有与聊天共用的请求。").fixedSize(horizontal:false,vertical:true)
            Divider()
            let dns=sample?.facts.resolvers ?? []
            Text("Safari DNS · \(dns.count) 个地址").font(.headline)
            ScrollView{
                if dns.isEmpty {Text(m.reviewingFirewall ? "正在核对防火墙，请稍候。":(m.browserFailure ?? "点按 Safari 实测以获取解析器地址。")).foregroundStyle(.secondary)}
                else if m.masked {Text("地址已隐藏")}
                else {
                    LazyVGrid(columns:[GridItem(.adaptive(minimum:211),alignment:.leading)],spacing:7) {
                        ForEach(dns,id:\.self){ ip in
                            HStack(spacing:6) {
                                Text(ip).font(.body.monospacedDigit()).textSelection(.enabled)
                                place(m.region(ip,resolver:true))
                            }.accessibilityElement(children:.combine)
                        }
                    }
                }
            }.frame(maxWidth:.infinity,minHeight:96,maxHeight:170,alignment:.leading)
            HStack{
                Button("检查出口"){dismiss();m.start(.verify)}.disabled(m.refreshing)
                Button("Safari 实测"){dismiss();m.start(.safari)}.disabled(m.refreshing)
                Spacer()
                Button("完成"){dismiss()}.keyboardShortcut(.defaultAction)
            }
        }.padding(24).frame(width:560).fixedSize(horizontal:false,vertical:true)
    }
}
private struct DesktopCard:View {
    @ObservedObject var m:Dashboard
    @ObservedObject var live:LiveMonitor
    @Environment(\.accessibilityReduceTransparency) var solid
    var hover:Bool {live.hover}
    func action(_ label:String,_ icon:String,_ task:@escaping()->Void)->some View{
        Button(action:task){
            Image(systemName:icon).font(.system(size:12,weight:.medium)).frame(width:24,height:24).contentShape(Rectangle())
        }.buttonStyle(.plain).help(label).accessibilityLabel(label)
    }
    var body:some View{
        let value=m.card(live)
        ZStack(alignment:.topTrailing){
            Button{
                live.openMain?()
                if m.selected==nil && !m.showAll {m.showDNS=true}
            }label:{
                StatusFace(card:value,desktopControls:hover).padding(.horizontal,16).padding(.vertical,11).contentShape(Rectangle())
            }.buttonStyle(.plain)
            HStack(spacing:1) {
                Grip().frame(maxWidth:.infinity).help("拖动浮窗")
                if hover {
                    action(m.masked ? "显示地址":"隐藏地址",m.masked ? "eye.slash":"eye"){m.masked.toggle();m.iconUpdate?()}
                    action("用 Safari 复测","arrow.clockwise"){m.start(.safari)}
                    action(live.pinned ? "取消置顶":"置顶",live.pinned ? "pin.fill":"pin"){live.pinPanel?()}
                    action("隐藏浮窗","xmark"){live.hidePanel?()}
                }
            }.frame(height:24).padding(.horizontal,11).padding(.top,10)
        }.frame(width:344,height:164)
        .background {
            if solid {Color(nsColor:.windowBackgroundColor)}
            else {Rectangle().fill(.regularMaterial)}
        }
        .clipShape(RoundedRectangle(cornerRadius:22,style:.continuous))
        .onHover{live.hover=$0}
    }
}

private final class FirstClick<Content:View>:NSHostingView<Content>{
    override func acceptsFirstMouse(for event:NSEvent?) -> Bool {true}
}
final class DesktopPanel:NSPanel {
    override var canBecomeKey:Bool {false}
    override var canBecomeMain:Bool {false}
    let live:LiveMonitor
    init(_ model:Dashboard,_ monitor:LiveMonitor){
        live=monitor
        let area=NSScreen.main?.visibleFrame ?? NSRect(x:0,y:0,width:1440,height:900)
        let frame=NSRect(x:area.minX+376,y:area.maxY-540,width:344,height:164)
        super.init(contentRect:frame,styleMask:[.borderless,.nonactivatingPanel],backing:.buffered,defer:false)
        title="网络实时监控"
        isOpaque=false;backgroundColor = .clear;hasShadow=true
        isReleasedWhenClosed=false;hidesOnDeactivate=false;isFloatingPanel=false
        isRestorable=false
        let v=FirstClick(rootView:DesktopCard(m:model,live:monitor))
        v.sizingOptions=[];v.frame=NSRect(origin:.zero,size:frame.size);contentView=v
        setFrame(frame,display:false)
        #if !PREVIEW
        setFrameAutosaveName("NetKitWidget.v2")
        #endif
        resolveLevel()
        fitScreen()
    }
    func fitScreen() {
        if !NSScreen.screens.contains(where:{$0.visibleFrame.contains(frame)}), let area=(screen ?? NSScreen.main)?.visibleFrame {
            setFrameOrigin(NSPoint(x:max(area.minX,min(frame.minX,area.maxX-frame.width)),y:max(area.minY,min(frame.minY,area.maxY-frame.height))))
        }
    }
    func resolveLevel(){
        level=live.pinned ? .floating:NSWindow.Level(rawValue:NSWindow.Level.normal.rawValue-1)
        collectionBehavior=live.pinned ? [.canJoinAllSpaces,.ignoresCycle,.fullScreenAuxiliary]:[.canJoinAllSpaces,.stationary,.ignoresCycle,.fullScreenNone]
        if isVisible {orderFrontRegardless()}
    }
}
