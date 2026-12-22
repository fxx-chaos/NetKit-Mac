import SwiftUI
import AppKit
enum Screen: String, CaseIterable {
    case home="网络概览", labs="专项检测", care="工具与维护", guide="使用指南"
    var icon:String {switch self{case .home:return "square.grid.2x2";case .labs:return "waveform.path.ecg";case .care:return "slider.horizontal.3";case .guide:return "book"}}
}
struct Record:Identifiable {
    let id=UUID()
    let date=Date()
    let job:String
    let data:Outcome
}
enum Job:Equatable {
    case verify, launch(Int), safari, observe, rebase
    var label:String {
        switch self {
        case .verify: return "检查出口"
        case .launch(let i):return "打开 "+clients[i].name
        case .safari:return "Safari 实测"
        case .observe:return "观察连接"
        case .rebase:return "重新确认台湾出口"
        }
    }
    var confirmation:String? {
        switch self {
        case .safari:return "检查通过后，将在 Safari 新建两个 BrowserLeaks 测试页。网站会看到本次网络出口。助手只读取本次测试页的结果，不保存完整 IP。请在检测期间保留两个窗口。"
        case .observe:return "检查通过后，将通过 Apps Connect 查询三个随机 example.org 子域名，并观察 30 秒内的 DNS 和 WebRTC 连接。你可以同时刷新自己的测试页。"
        case .rebase:return "仅限首次建立基准，或已确认服务商更换了公网 IP 时使用。工具会向 Cloudflare、ChatGPT 和 Claude 发送不带登录信息的测试请求。检查一致后，会替换本机出口校验值。"
        default:return nil
        }
    }
}
enum MeasurementPolicy {
    static func invalidate(old:Snapshot, new:Snapshot, previous:DesktopFacts,
                           current:DesktopFacts, reviewingFirewall:Bool)->Bool {
        guard !old.isEmpty else {return false}
        if mandatoryKeys.contains(where:{old[$0]?.state != new[$0]?.state ||
                                         old[$0]?.value != new[$0]?.value}) {return true}
        if let a=previous.entry, let b=current.entry, a != b {return true}
        if !previous.dns.isEmpty && Set(previous.dns) != Set(current.dns) {return true}
        // Never carry a sample across a failed rule audit or an unverified route.
        return reviewingFirewall && (!isReady(new) || previous.entry == nil ||
                                      current.entry == nil || current.dns.isEmpty)
    }
    // Keep retry state separate from the exit probe. A failed poll gets one
    // early retry, then returns to the normal interval even if Safari is blocked.
    static func nextBrowserCheck(enabled:Bool, last:Date?, hasSample:Bool,
                                 failures:Int, now:Date=Date()) -> Date? {
        guard enabled else {return nil}
        guard let last=last, last <= now else {return .distantPast}
        let retry = failures == 1 || (failures == 0 && !hasSample)
        return last.addingTimeInterval(retry ? 180 : 1500)
    }
    static func freshBrowserSample(_ timestamp:Date, now:Date=Date())->Bool {
        let age=now.timeIntervalSince(timestamp)
        return age >= 0 && age < 1900
    }
}

final class Dashboard: ObservableObject {
    @Published var page:Screen = .home
    @Published var info:Snapshot=[:]
    @Published var updated:Date?
    @Published var loading=false
    @Published var job:Job?
    @Published var phase=""
    @Published var began=Date()
    @Published var recent:[Record]=[]
    @Published var exitResult:Record?
    @Published var toast=""
    @Published var selected:Record?
    @Published var showAll=false
    @Published var desktopOn=false
    @Published var facts=DesktopFacts.empty
    @Published var externalIP:String?
    var externalRegion:String?
    @Published var browser:BrowserMeasurement?
    @Published var browserFailure:String?
    @Published var showDNS=false
    @Published var masked=UserDefaults.standard.bool(forKey:"PrivateWidgetIPs") {
        didSet {UserDefaults.standard.set(masked,forKey:"PrivateWidgetIPs")}
    }
    @Published var autoBrowser = UserDefaults.standard.bool(forKey:"AutoSafariEvery25Minutes") {
        didSet {
            UserDefaults.standard.set(autoBrowser,forKey:"AutoSafariEvery25Minutes")
            if autoBrowser && freshBrowser == nil {lastBrowserAttempt=nil; browserFailures=0}
            iconUpdate?()
        }
    }
    var requestBrowserAtStart=false
    private var lastBrowserAttempt:Date?
    private var browserFailures=0
    var freshBrowser:BrowserMeasurement? {
        guard let b=browser, MeasurementPolicy.freshBrowserSample(b.timestamp) else {return nil}
        return b
    }
    var nextBrowserCheck:Date? {
        MeasurementPolicy.nextBrowserCheck(enabled:autoBrowser,last:lastBrowserAttempt,
            hasSample:freshBrowser != nil,failures:browserFailures)
    }
    var browserRefreshText:String {
        if job == .safari {return "正在检测 Safari 的 WebRTC 和 DNS"}
        guard let when=nextBrowserCheck else {return "自动复测已关闭"}
        if when <= Date() {return "等待网络核验通过后自动复测"}
        return "下次自动复测 " + shortTime(when)
    }
    var browserStatus:String {
        if job == .safari {return "Safari 检测中…"}
        if let failure=browserFailure {return failure}
        guard let b=freshBrowser else {return browser == nil ? "Safari 待实测" : "Safari 样本已过期"}
        if b.facts.rtcOK == false {return "WebRTC 结果异常，请检查实测详情"}
        if b.facts.webRTC == nil {return "未取得 WebRTC 公网候选地址"}
        if b.facts.rtcOK == nil {return "WebRTC 结果不完整"}
        return "WebRTC 已核对 · DNS " + String(b.facts.resolvers?.count ?? 0) + " 个" + (b.facts.resolverOK == true ? "" : " · 待查")
    }
    private var autoAttempt=Date.distantPast
    private var quiet=false
    func updateAddressIfNeeded(){
        #if PREVIEW || SMOKE
        return
        #else
        guard ready, reading("maintenance").ok, !refreshing, !loading, updated != nil else{return}
        if requestBrowserAtStart || (nextBrowserCheck.map { $0 <= Date() } ?? false) {
            requestBrowserAtStart=false;autoAttempt=Date()
            start(.safari,skipDialog:true,quietly:true)
            return
        }
        let age=Date().timeIntervalSince(exitResult?.date ?? Date.distantPast)
        guard (exitResult==nil || (externalIP==nil && age>300) || age>1800),
              Date().timeIntervalSince(autoAttempt)>45 else{return}
        autoAttempt=Date()
        start(.verify,quietly:true)
        #endif
    }
    func showResolvers(){
        if freshBrowser?.facts.resolvers?.isEmpty != false {start(.safari);return}
        guard !masked else{return}
        reveal?()
        if selected==nil && !showAll {showDNS=true}
    }
    func clearMeasurements(){
        externalIP=nil;externalRegion=nil;exitResult=nil;browser=nil;browserFailure=nil;showDNS=false
    }
    var meterLabel:String {
        let entry=facts.entry==nil ? "入口待查":"入口已核实"
        let address=externalIP==nil ? "出口待测":"出口已测"
        let web=browserStatus + " · " + browserRefreshText
        let note=exitResult.flatMap{$0.data.good ? nil:$0.data.detail}
        return entry+" · "+address+" · "+web+(note.map{"\n"+$0} ?? "")
    }
    var togglePanel:(()->Void)?
    var onRefresh:(()->Void)?
    private var generation=0
    private var firewallRevision=0
    @Published private(set) var reviewingFirewall=false
    func reviewFirewall(){
        // Discard a local report that started before the write. Keep the
        // network generation intact until the new report confirms a change.
        firewallRevision+=1
        reviewingFirewall=true
        update()
    }
    func invalidateNetwork(){
        generation+=1
        reviewingFirewall=false
        facts = .empty
        clearMeasurements()
    }
    var iconUpdate:(()->Void)?
    var reveal:(()->Void)?
    var refreshing:Bool {job != nil}
    var ready:Bool {!reviewingFirewall && isReady(info)}
    var fresh:Bool {guard let dt=exitResult?.date else{return false}; return Date().timeIntervalSince(dt)<300}
    var headline:String {
        if updated==nil {return "正在读取本机状态"}
        if !ready {return "网络设置待核对"}
        if fresh, let x=exitResult {return x.data.good ? "出口与基准一致":"出口检查未通过"}
        return "本机网络已连接"
    }
    var statusSymbol:String {
        if updated==nil {return "network"}
        if !ready || (fresh && exitResult?.data.good==false) {return "exclamationmark.shield"}
        if fresh {return "checkmark.shield"}
        return "shield.lefthalf.filled"
    }
    func reading(_ k:String)->Reading {info[k] ?? (updated==nil ? .waiting:.missing)}
    func update() {
        guard !loading else {return}
        loading=true
        let epoch=generation
        let firewallEpoch=firewallRevision
        DispatchQueue.global(qos:.utility).async {
            let report=localReport()
            let incoming=report.rows
            DispatchQueue.main.async {
                if epoch != self.generation || firewallEpoch != self.firewallRevision {
                    self.loading=false
                    self.update()
                    return
                }
                if MeasurementPolicy.invalidate(old:self.info,new:incoming,previous:self.facts,
                                                current:report.facts,reviewingFirewall:self.reviewingFirewall) {
                    self.generation+=1
                    self.clearMeasurements()
                }
                self.reviewingFirewall=false
                self.facts=report.facts
                self.info=incoming;self.updated=Date();self.loading=false;self.iconUpdate?();self.onRefresh?()
            }
        }
    }
    func flash(_ msg:String){
        toast=msg
        DispatchQueue.main.asyncAfter(deadline:.now()+2.5){[weak self] in if self?.toast==msg {self?.toast=""}}
    }
    func copyStatus() {
        guard let stamp=updated else {return}
        let date=DateFormatter.localizedString(from:stamp,dateStyle:.short,timeStyle:.medium)
        let verdict=exitResult.map {shortTime($0.date)+"  "+$0.data.headline} ?? "本次未检查"
        let t="本机网络状态  "+date+"\n"+summary(info)+"\n出口检测  "+verdict
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(t,forType:.string)
        flash("已复制状态摘要")
    }
    func external(_ name:String) {
        let u=URL(fileURLWithPath:"/Applications/"+name+".app")
        if !NSWorkspace.shared.open(u) {flash("未能打开 "+name)}
    }
    func start(_ action:Job,skipDialog:Bool=false,quietly:Bool=false) {
        guard job==nil else {return}
        if !skipDialog,let msg=action.confirmation {
            let alert=NSAlert()
            alert.messageText=action.label
            alert.informativeText=msg
            let sensitive = action == .rebase
            alert.alertStyle=sensitive ? .warning:.informational
            let ok=alert.addButton(withTitle:sensitive ? "确认"+action.label:"开始检测")
            ok.keyEquivalent=sensitive ? "":"\r"
            let cancel=alert.addButton(withTitle:"取消");cancel.keyEquivalent="\u{1b}"
            guard alert.runModal() == .alertFirstButtonReturn else {return}
        }
        quiet=quietly
        if action == .safari {
            lastBrowserAttempt=Date()
            browserFailure=nil
            // Keep a verified result during refresh, only up to its original expiry.
            if freshBrowser == nil { browser=nil }
        }
        job=action; began=Date()
        let epoch=generation
        phase="正在核对 VPN、DNS、LuLu 和出口"
        DispatchQueue.global(qos:.userInitiated).async {
            let (check,address,region)=checkDetails(action == .rebase)
            let current=DispatchQueue.main.sync { () -> Bool in
                guard self.generation==epoch else{return false}
                self.externalRegion=region
                self.externalIP=address
                if !check.good || action == .rebase || (self.browser?.facts.browserIP != nil && self.browser?.facts.browserIP != address) {self.browser=nil;self.showDNS=false}
                self.exitResult=Record(job:Job.verify.label,data:check)
                self.iconUpdate?()
                return true
            }
            guard current else{self.finish(action,Outcome("warn","网络已变化","检测期间网络发生了变化，请重新检查。"));return}
            guard check.good else {self.finish(action,check);return}
            switch action {
            case .launch(let i):
                DispatchQueue.main.async {
                    guard self.generation==epoch else{self.finish(action,Outcome("warn","暂缓打开","网络刚刚变化，请重新检查。"));return}
                    self.phase="检查通过，正在打开 "+clients[i].name
                    clients[i].present{self.finish(action,$0)}
                }
            case .safari,.observe:
                DispatchQueue.main.async {
                    self.phase=action == .safari ? "等待 Safari 返回 DNS 和 WebRTC 结果":"正在观察 DNS 和 WebRTC 连接"
                    self.began=Date()
                }
                if action == .safari {
                    let (result,measured)=browserDetails(automated:quietly)
                    DispatchQueue.main.async {
                        guard self.generation==epoch else {
                            self.finish(action,Outcome("warn","网络已变化","本次 Safari 检测已作废。请重新检测。"));return
                        }
                        self.browser=measured
                        self.browserFailure=measured == nil ? result.detail:nil
                        self.finish(action,result)
                    }
                }else {self.finish(action,observe())}
            default:self.finish(action,check)
            }
        }
    }
    private func finish(_ action:Job,_ value:Outcome) {
        DispatchQueue.main.async {
            guard self.job==action else{return}
            if action == .safari {
                if !value.good && self.browserFailure == nil && self.browser == nil {
                    self.browserFailure=value.headline
                }
                let missing = self.browser?.facts.rtcOK == nil || self.browser?.facts.resolverOK == nil
                self.browserFailures = missing ? min(2,self.browserFailures+1) : 0
            }
            let record=Record(job:action.label,data:value)
            self.recent.insert(record,at:0)
            if self.recent.count>12 {self.recent.removeLast()}
            self.job=nil; self.phase=""
            self.update()
            self.iconUpdate?()
            if self.quiet {self.quiet=false;return}
            switch action {
            case .launch where value.good:break
            case .verify where value.good:self.flash("出口检查通过")
            default:self.reveal?();self.selected=record
            }
        }
    }
}
