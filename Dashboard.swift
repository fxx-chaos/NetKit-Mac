import SwiftUI
import AppKit

let sea=Color(red:0.025,green:0.50,blue:0.47)
let mint=Color(red:0.44,green:0.94,blue:0.80)
let slate=Color(red:0.045,green:0.165,blue:0.224)
func tone(_ state:String)->Color {
    switch state {case "ok":return sea;case "warn":return .orange;case "bad","error":return .red;default:return .secondary}
}
struct Box<Content:View>:View {
    @Environment(\.colorScheme) private var scheme
    @ViewBuilder let content:()->Content
    var body:some View {
        content().background(RoundedRectangle(cornerRadius:14,style:.continuous).fill(scheme == .dark ? Color.white.opacity(0.055):Color.white))
            .overlay(RoundedRectangle(cornerRadius:14,style:.continuous).stroke(Color.primary.opacity(0.08),lineWidth:1))
    }
}
struct ClickStyle:ButtonStyle {
    var filled=false
    @Environment(\.isEnabled) var enabled
    func makeBody(configuration:Configuration)->some View {
        configuration.label.font(.system(size:13,weight:.medium))
            .padding(.horizontal,13).frame(height:32)
            .foregroundStyle(filled ? Color.white:Color.primary)
            .background(RoundedRectangle(cornerRadius:9,style:.continuous).fill(filled ? sea:Color.primary.opacity(0.058)))
            .opacity(!enabled ? 0.48:configuration.isPressed ? 0.63:1).contentShape(Rectangle())
    }
}
struct StatusDot:View{
    let state:String
    var body:some View{Circle().fill(tone(state)).frame(width:7,height:7).accessibilityLabel(state=="ok" ? "正常":state=="unknown" ? "待确认":"注意")}
}
struct Side:View {
    @ObservedObject var m: Dashboard
    func link(_ title:String,_ icon:String,_ tap:@escaping()->Void)->some View {
        Button(action:tap){
            HStack(spacing:9){Image(systemName:icon).frame(width:20);Text(title);Spacer()}.frame(height:31).contentShape(Rectangle())
        }.buttonStyle(.plain).foregroundStyle(.white.opacity(0.83))
    }
    var body:some View{
        VStack(alignment:.leading,spacing:4){
            HStack(spacing:7){
                Image(nsImage:NSApp.applicationIconImage).resizable().frame(width:41,height:41)
                Text("NetKit").font(.system(size:16,weight:.semibold)).foregroundStyle(.white)
            }.padding(.leading,2).padding(.top,36).padding(.bottom,24)
            ForEach(Screen.allCases,id:\.self){ item in
                let active=m.page==item
                Button{m.page=item} label:{
                    HStack(spacing:10){
                        Image(systemName:item.icon).font(.system(size:15,weight:.medium)).frame(width:20)
                        Text(item.rawValue).font(.system(size:14,weight:active ? .semibold:.regular))
                        Spacer()
                    }.padding(.horizontal,13).frame(height:40).contentShape(Rectangle())
                }.buttonStyle(.plain)
                    .foregroundStyle(active ? mint:Color.white.opacity(0.82))
                    .background(RoundedRectangle(cornerRadius:10,style:.continuous).fill(active ? Color.white.opacity(0.12):Color.clear))
            }
            Spacer()
            VStack(spacing:4){
                link(m.desktopOn ? "隐藏实时浮窗":"显示实时浮窗","rectangle.on.rectangle"){m.togglePanel?()}
                link("Apps Connect","arrow.up.forward.app"){m.external("Apps Connect")}
                link("LuLu","arrow.up.forward.app"){m.external("LuLu")}
                Divider().overlay(.white.opacity(0.13)).padding(.vertical,9)
                link("退出助手","power"){NSApp.terminate(nil)}
            }.padding(.horizontal,11).padding(.bottom,21)
        }.padding(.horizontal,13).frame(width:188)
        .background(LinearGradient(colors:[slate,Color(red:0.035,green:0.115,blue:0.17)],startPoint:.topLeading,endPoint:.bottomTrailing))
    }
}
struct SummaryCard:View {
    @ObservedObject var m:Dashboard
    var caution:Bool { m.updated != nil && (!m.ready || (m.fresh && m.exitResult?.data.good==false)) }
    var caption:String {
        if !m.ready && m.updated != nil {
            let key=(mandatoryKeys+["traffic"]).first{m.reading($0).state != "ok"} ?? "vpn"
            return (titles[key] ?? "")+" · "+m.reading(key).value
        }
        if let r=m.exitResult {return "上次检测 "+shortTime(r.date)+" · "+r.data.headline}
        return "尚未核对本次公网出口"
    }
    var body:some View{
        HStack(spacing:15){
            ZStack {
                Circle().stroke(.white.opacity(0.13)).frame(width:66,height:66)
                Circle().fill(.white.opacity(0.10)).frame(width:54,height:54)
                Image(systemName:m.statusSymbol).font(.system(size:26,weight:.medium)).foregroundStyle(caution ? Color.yellow:mint)
            }
            VStack(alignment:.leading,spacing:6){
                Text(m.headline).font(.system(size:21,weight:.semibold))
                HStack(spacing:7) {
                    Text(m.reading("node").value)
                    Text("·")
                    Text(m.reading("mode").value)
                    Text("·")
                    Text(m.reading("vpn").value.replacingOccurrences(of:"已连接 · ",with:""))
                }.font(.system(size:13,weight:.medium)).foregroundStyle(.white.opacity(0.94)).lineLimit(1).minimumScaleFactor(0.77)
                Text(caption).font(.system(size:12)).foregroundStyle(.white.opacity(0.8)).lineLimit(1).help(caption)
            }
            Spacer(minLength:3)
            Button{m.start(.verify)} label:{
                HStack(spacing:6){Image(systemName:"arrow.up.arrow.down"); Text("检查出口")}
                    .font(.system(size:13,weight:.semibold)).foregroundStyle(slate)
                    .padding(.horizontal,14).frame(height:34).background(.white,in:RoundedRectangle(cornerRadius:10))
            }.buttonStyle(.plain).disabled(m.refreshing).keyboardShortcut("k",modifiers:.command)
        }.padding(.horizontal,21).frame(height:115).foregroundStyle(.white)
        .background {
            ZStack(alignment:.trailing) {
                LinearGradient(colors:caution ? [Color(red:0.41,green:0.19,blue:0.13),Color(red:0.55,green:0.30,blue:0.12)]:[Color(red:0.034,green:0.28,blue:0.32),sea],startPoint:.leading,endPoint:.trailing)
                Canvas { ctx,size in
                    let center=CGPoint(x:size.width-60,y:size.height+25)
                    for r in stride(from:CGFloat(78),through:244,by:28){
                        let rect=CGRect(x:center.x-r,y:center.y-r,width:r*2,height:r*2)
                        ctx.stroke(Path(ellipseIn:rect),with:.color(.white.opacity(0.105)),lineWidth:1)
                    }
                }.allowsHitTesting(false)
            }.clipShape(RoundedRectangle(cornerRadius:17,style:.continuous))
        }
    }
}
struct Line:View {
    let key:String, icon:String, status:Reading
    var body:some View{
        HStack(spacing:10){
            Image(systemName:icon).font(.system(size:14)).foregroundStyle(.secondary).frame(width:22)
            Text(titles[key] ?? key).font(.system(size:13,weight:.medium)).frame(width:101,alignment:.leading)
            StatusDot(state:status.state)
            Text(status.value).font(.system(size:13)).lineLimit(1).minimumScaleFactor(0.82).frame(width:143,alignment:.leading)
            Text(key=="traffic" && status.ok ? (status.detail.components(separatedBy:"。").first ?? status.detail)+"。" : status.detail).font(.system(size:12)).foregroundStyle(.secondary).lineLimit(1).truncationMode(.tail)
            Spacer(minLength:0)
        }.padding(.horizontal,13).frame(height:39).help(status.detail)
    }
}
struct Home:View {
    @ObservedObject var m:Dashboard
    let keys=["auto","dns","firewall","traffic","maintenance"]
    let icons=["wifi","globe","shield","point.3.connected.trianglepath.dotted","gearshape.2"]
    var body:some View{
        VStack(alignment:.leading,spacing:12) {
            SummaryCard(m:m)
            HStack{
                Text("本机状态").font(.system(size:15,weight:.semibold))
                Spacer()
                Button("网络地址"){m.showDNS=true}.buttonStyle(.plain).foregroundStyle(sea)
                Divider().frame(height:12)
                Button("查看详情"){m.showAll=true}.buttonStyle(.plain).foregroundStyle(sea)
            }.padding(.top,5)
            Box {
                VStack(spacing:0) {
                    ForEach(keys.indices,id:\.self){i in
                        if i>0 {Divider().padding(.leading,44)}
                        Line(key:keys[i],icon:icons[i],status:m.reading(keys[i]))
                    }
                }
            }
            HStack{
                Text("快速打开").font(.system(size:15,weight:.semibold))
                Spacer()
                Text("每次打开前重新检查出口").font(.system(size:12)).foregroundStyle(.secondary)
            }.padding(.top,4)
            HStack(spacing:13) {
                ForEach(clients.indices,id:\.self){i in
                    let c=clients[i]
                    let v=m.reading(i==0 ? "claude":"chatgpt")
                    Button{m.start(.launch(i))} label:{
                        Box {
                            HStack(spacing:10){
                                Image(nsImage:NSWorkspace.shared.icon(forFile:c.path.resolvingSymlinksInPath().path)).resizable().frame(width:44,height:44)
                                VStack(alignment:.leading,spacing:5) {
                                    Text(c.name).font(.system(size:15,weight:.semibold))
                                    Text(v.value).font(.system(size:12)).foregroundStyle(.secondary).lineLimit(1).minimumScaleFactor(0.75)
                                }
                                Spacer(minLength:3)
                                Image(systemName:"arrow.up.right").font(.system(size:14,weight:.semibold)).foregroundStyle(sea)
                            }.padding(.horizontal,15).frame(height:78).contentShape(Rectangle())
                        }
                    }.buttonStyle(.plain).disabled(m.refreshing).help(v.detail)
                }
            }
        }
    }
}
struct OptionRow:View {
    var title:String,icon:String,caption:String,button:String
    var destructive:Bool=false
    var onClick:()->Void
    var body:some View {
        HStack(spacing:14) {
            Image(systemName:icon).font(.system(size:18,weight:.medium)).foregroundStyle(destructive ? .orange:sea).frame(width:38,height:38)
                .background((destructive ? Color.orange:sea).opacity(0.10),in:RoundedRectangle(cornerRadius:11))
            VStack(alignment:.leading,spacing:5){
                Text(title).font(.system(size:14,weight:.semibold))
                Text(caption).font(.system(size:12)).foregroundStyle(.secondary).fixedSize(horizontal:false,vertical:true)
            }
            Spacer(minLength:4)
            Button(button,action:onClick).buttonStyle(ClickStyle())
        }.padding(.horizontal,16).padding(.vertical,15)
    }
}
struct ToolsPage:View {
    @ObservedObject var m:Dashboard
    var lab:Bool {m.page == .labs}
    var body:some View {
        VStack(alignment:.leading,spacing:15) {
            if lab {
                Box {
                    VStack(spacing:0){
                        OptionRow(title:"出口一致性",icon:"arrow.up.arrow.down",caption:"对比两次 Cloudflare 测试与已保存的台湾出口。",button:"检查出口"){m.start(.verify)}
                        Divider().padding(.leading,66)
                        OptionRow(title:"Safari 实测",icon:"safari",caption:"打开 BrowserLeaks 核对 DNS 和 WebRTC，约需 20 秒。",button:"开始实测"){m.start(.safari)}
                        Divider().padding(.leading,66)
                        Toggle(isOn:$m.autoBrowser) {
                            VStack(alignment:.leading,spacing:4){
                                Text("每 25 分钟自动复测").font(.system(size:14,weight:.semibold))
                                Text("访问 BrowserLeaks，网站会看到当前出口。检测后只关闭助手新建且未改动的测试页。")
                                    .font(.system(size:12)).foregroundStyle(.secondary).fixedSize(horizontal:false,vertical:true)
                                Text(m.browserRefreshText).font(.caption).foregroundStyle(.secondary)
                            }
                        }.toggleStyle(.switch).padding(.leading,66).padding(.trailing,16).padding(.vertical,12)
                        Divider().padding(.leading,66)
                        OptionRow(title:"观察连接",icon:"waveform",caption:"采样 Apps Connect 的 DNS 和 WebRTC 路径，持续 30 秒。",button:"开始观察"){m.start(.observe)}
                    }.disabled(m.refreshing)
                }
                HStack{
                    Text("本次运行记录").font(.system(size:15,weight:.semibold))
                    Spacer()
                    Text("仅保留最近 12 次 · 退出即清空").font(.caption).foregroundStyle(.secondary)
                }.padding(.top,5)
                if m.recent.isEmpty {
                    VStack(spacing:9) {
                        Image(systemName:"clock.arrow.circlepath").font(.title2).foregroundStyle(.secondary)
                        Text("还没有检测记录").foregroundStyle(.secondary)
                    }.frame(maxWidth:.infinity).frame(height:115)
                } else {
                    Box{
                        VStack(spacing:0) {
                            ForEach(m.recent){ record in
                                Button{m.selected=record} label:{
                                    HStack(spacing:10) {
                                        StatusDot(state:record.data.state)
                                        Text(record.job).fontWeight(.medium).frame(minWidth:95,alignment:.leading)
                                        Text(record.data.headline).lineLimit(1).foregroundStyle(.secondary)
                                        Spacer()
                                        Text(shortTime(record.date)).monospacedDigit().font(.caption).foregroundStyle(.secondary)
                                        Image(systemName:"chevron.right").font(.caption).foregroundStyle(.secondary)
                                    }.frame(height:40).padding(.horizontal,15).contentShape(Rectangle())
                                }.buttonStyle(.plain)
                                if record.id != m.recent.last?.id {Divider().padding(.leading,34)}
                            }
                        }
                    }
                }
            } else {
                Box {
                    VStack(spacing:0) {
                        OptionRow(title:"出口校验值",icon:"checkmark.seal",caption:"首次建立基准或确认更换公网地址后使用。会核对四个测试地址。",button:"重新确认"){m.start(.rebase)}
                    }.disabled(m.refreshing)
                }
                Text("隐私设置").font(.system(size:15,weight:.semibold)).padding(.top,5)
                Box {
                    VStack(spacing:0) {
                        ForEach(["claude","chatgpt"],id:\.self){ key in
                            let reading=m.reading(key)
                            HStack(spacing:10){
                                StatusDot(state:reading.state)
                                VStack(alignment:.leading,spacing:5){
                                    Text(titles[key] ?? "").fontWeight(.medium)
                                    Text(reading.detail).font(.system(size:12)).foregroundStyle(.secondary).fixedSize(horizontal:false,vertical:true)
                                }
                                Spacer()
                            }.padding(15)
                            if key=="claude" {Divider().padding(.leading,32)}
                        }
                    }
                }
                Text("关闭助手窗口仍可从菜单栏唤回。退出助手会停止本地监测。").font(.system(size:12)).foregroundStyle(.secondary)
            }
        }
    }
}
struct Details:View {
    @ObservedObject var m:Dashboard
    var body:some View {
        VStack(alignment:.leading,spacing:15){
            HStack {
                Text("本机环境详情").font(.title2.bold())
                Spacer()
                Button("完成"){m.showAll=false}.keyboardShortcut(.defaultAction)
            }
            ScrollView {
                VStack(spacing:0){
                    ForEach(itemOrder,id:\.self){ k in
                        let x=m.reading(k)
                        HStack(alignment:.top,spacing:11){
                            StatusDot(state:x.state).padding(.top,5)
                            Text(titles[k] ?? "").fontWeight(.medium).frame(width:130,alignment:.leading)
                            VStack(alignment:.leading,spacing:3){
                                Text(x.value)
                                Text(x.detail).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal:false,vertical:true)
                            }
                            Spacer()
                        }.padding(.vertical,9)
                        Divider()
                    }
                }
            }
            HStack{Button("复制摘要"){m.copyStatus();m.showAll=false};Spacer();Text("仅显示本机快照").foregroundStyle(.secondary)}
        }.padding(24).frame(width:610,height:580)
    }
}
struct Report:View {
    let record:Record
    @Environment(\.dismiss) var dismiss
    var body:some View {
        VStack(alignment:.leading,spacing:16){
            Label(record.data.headline, systemImage:record.data.good ? "checkmark.circle.fill":"exclamationmark.triangle.fill")
                .font(.title2.bold()).foregroundStyle(tone(record.data.state))
            Text(record.job+"  ·  "+shortTime(record.date)).font(.caption).foregroundStyle(.secondary)
            ScrollView {
                Text(record.data.detail).font(.system(size:14)).lineSpacing(6).textSelection(.enabled).frame(maxWidth:.infinity,alignment:.leading)
            }.frame(maxHeight:204)
            HStack{
                Button("复制结果"){NSPasteboard.general.clearContents();NSPasteboard.general.setString(record.data.headline+"\n"+record.data.detail,forType:.string)}
                Spacer()
                Button("完成"){dismiss()}.keyboardShortcut(.defaultAction)
            }
        }.padding(25).frame(width:510,height:335)
    }
}
struct Guide:View {
    static let doc=(try? String(contentsOf:root.appendingPathComponent("guide.txt"),encoding:.utf8)) ?? ""
    var body:some View{
        VStack(alignment:.leading,spacing:16){
            Text("左键点菜单栏的盾牌图标展开窗口，右键可直接选择检测或打开应用。窗口可见时约每 10 秒刷新本机状态。").fixedSize(horizontal:false,vertical:true).lineSpacing(4)
            Box {
                VStack(alignment:.leading,spacing:8){
                    HStack{
                        Text("命令行调用").fontWeight(.semibold)
                        Spacer()
                        Button("复制命令路径"){
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString("\""+(Bundle.main.executablePath ?? "")+"\"",forType:.string)
                        }.buttonStyle(.link)
                    }
                    Text("--status --json     --check     --open claude     --open chatgpt\n--safari            --observe   --help")
                        .font(.system(size:12,design:.monospaced)).textSelection(.enabled).lineSpacing(4)
                    Text("只读查询不触发公网测试。命令行不会撤销设置或更改出口基准。").font(.caption).foregroundStyle(.secondary)
                }.padding(16)
            }
            Text(Self.doc).lineSpacing(4).textSelection(.enabled).fixedSize(horizontal:false,vertical:true)
        }
    }
}
struct MainPanel:View {
    @ObservedObject var m:Dashboard
    @Environment(\.colorScheme) var scheme
    var body:some View{
        HStack(spacing:0){
            Side(m:m)
            VStack(alignment:.leading,spacing:0){
                HStack(spacing:13){
                    Text(m.page.rawValue).font(.system(size:23,weight:.bold))
                    Spacer()
                    if !m.toast.isEmpty {Text(m.toast).font(.system(size:12)).foregroundStyle(sea)}
                    else if let d=m.updated {Text("本机状态  "+shortTime(d)).monospacedDigit().font(.system(size:12)).foregroundStyle(.secondary)}
                    Button{m.copyStatus()} label:{Image(systemName:"doc.on.doc").frame(width:21,height:25)}.buttonStyle(.plain).help("复制本机状态摘要")
                    Button{m.update()} label:{
                        HStack(spacing:5){if m.loading {ProgressView().controlSize(.small)} else {Image(systemName:"arrow.clockwise")};Text("刷新")}
                    }.buttonStyle(ClickStyle()).disabled(m.loading).keyboardShortcut("r",modifiers:.command).help("仅刷新本地状态")
                }.padding(.horizontal,25).padding(.top,28).padding(.bottom,19)
                ScrollView{
                    Group {
                        switch m.page {
                        case .home: Home(m:m)
                        case .labs: ToolsPage(m:m)
                        case .care: ToolsPage(m:m)
                        case .guide: Guide()
                        }
                    }.frame(maxWidth:.infinity,alignment:.topLeading).padding(.horizontal,25).padding(.bottom,12)
                }.id(m.page)
                Divider()
                HStack(spacing:9){
                    if m.job != nil {
                        ProgressView().controlSize(.small)
                        Text(m.phase).lineLimit(1)
                        Spacer()
                        TimelineView(.periodic(from:m.began,by:1)){ t in
                            Text("\(max(0,Int(t.date.timeIntervalSince(m.began)))) 秒").monospacedDigit()
                        }
                    }else{
                        Button{m.page = .labs;m.start(.safari)} label:{Label("Safari 实测",systemImage:"safari")}.buttonStyle(.plain)
                        Text("·").foregroundStyle(.tertiary)
                        Button{m.page = .labs;m.start(.observe)} label:{Label("观察 30 秒",systemImage:"waveform")}.buttonStyle(.plain)
                        Spacer()
                        if let r=m.recent.first{
                            Button{m.selected=r} label:{HStack(spacing:6){StatusDot(state:r.data.state);Text(r.data.headline).lineLimit(1);Image(systemName:"chevron.right")}}.buttonStyle(.plain)
                        }else{Text(m.desktopOn ? "实时浮窗已开启":"本机监测已开启").foregroundStyle(Color.secondary)}
                    }
                }.font(.system(size:12,weight:.medium)).foregroundStyle(sea).frame(height:47).padding(.horizontal,24)
            }.background(scheme == .dark ? Color(nsColor:.windowBackgroundColor):Color(red:0.964,green:0.971,blue:0.978))
        }.ignoresSafeArea().tint(sea)
        .sheet(item:$m.selected){Report(record:$0)}
        .sheet(isPresented:$m.showAll){Details(m:m)}
        .sheet(isPresented:$m.showDNS){AddressList(m:m)}
    }
}
