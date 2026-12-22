import AppKit
import SwiftUI
import WidgetKit

let title = "NetKit"
let args = Array(CommandLine.arguments.dropFirst()).filter{!$0.hasPrefix("-psn_")}
let startTests=args==["--desktop-only","--measure-safari"]
let desktopOnly=args==["--desktop-only"] || startTests
if args==["--widget-status"] {
    CardRelay.pull{v in
        guard let v=v else {print("本机监测未响应");exit(1)}
        func mark(_ value:Bool?)->String{v.displayed(.result(value)).label}
        print("系统组件",v.widgetAdded.map{$0 ? "已添加":"未添加"} ?? "待确认","入口",mark(v.entryOK),"出口",mark(v.exitOK),"系统 DNS",mark(v.dnsOK),"WebRTC",mark(v.rtcOK),"Safari DNS",mark(v.resolverOK),"Claude",v.displayed(v.telemetryMark).label)
        print("节点正常",v.healthy,"入口",v.entry != nil,"出口",v.exit != nil,"系统DNS",v.systemDNS.count,"WebRTC",v.webRTC != nil,"浏览器DNS",v.safariDNS.count,"遥测",v.telemetry,"检测中",v.testing,"已隐藏",v.hidden)
        print("Safari 自动复测",v.automatic==true ? "25 分钟":"关闭","上次样本",v.browserAt.map(shortTime) ?? v.browserPlaceholder,"下次",v.nextBrowserAt.map(shortTime) ?? "—")
        let pairs=[(v.entry,v.entryRegion),(v.exit,v.exitRegion),(v.webRTC,v.rtcRegion),(v.safariDNS.first,v.safariRegion)]
        let rows=pairs.filter{$0.0 != nil}.count+min(2,v.systemDNS.count)
        let labels=pairs.filter{$0.0 != nil && $0.1 != nil}.count+(v.systemRegions?.count ?? 0)
        print("卡片地区标注",labels,"/",rows)
        exit(0)
    }
    dispatchMain()
}
if !args.isEmpty && !desktopOnly {cli(args)}

final class Delegate:NSObject,NSApplicationDelegate,NSWindowDelegate {
    var window:NSWindow!
    let model=Dashboard()
    lazy var monitor=LiveMonitor(model)
    var desk:DesktopPanel!
    var status:NSStatusItem!
    private let provider=CardPublisher()
    private var sent:CardData?
    private var lastPublish=Date.distantPast
    private var lastPresence=Date.distantPast
    private var added:Bool?
    private var presence="系统小组件待确认"
    private func publish(){
        #if !PREVIEW && !SMOKE
        var current=model.card(monitor).sanitized()
        current.widgetAdded=added
        provider.publish(current)
        var comparable=current;comparable.stamp = .distantPast
        let age=Date().timeIntervalSince(lastPublish)
        let finished = sent?.testing == true && !current.testing
        let changed = current.browserAt != sent?.browserAt || current.browserExpired != sent?.browserExpired
        if (comparable != sent && (age>7 || finished || changed || current.hidden != sent?.hidden || current.healthy != sent?.healthy)) || age>=900 {
            sent=comparable;lastPublish=Date()
            WidgetCenter.shared.reloadTimelines(ofKind:CardData.kind)
        }
        #endif
    }
    private func checkPresence(){
        #if !PREVIEW && !SMOKE
        if Date().timeIntervalSince(lastPresence)<28 {return}
        lastPresence=Date()
        WidgetCenter.shared.getCurrentConfigurations { result in
            DispatchQueue.main.async {
                switch result {
                case .success(let widgets):
                    let found=widgets.contains{ $0.kind==CardData.kind }
                    self.added=found
                    self.presence=found ? "已添加系统组件":"系统组件尚未添加"
                    if found && self.model.desktopOn && !UserDefaults.standard.bool(forKey:"AllowBothCards") {self.setDisplay(false)}
                case .failure:self.added=nil;self.presence="系统组件查询失败"
                }
                self.updateIcon()
            }
        }
        #endif
    }
    func application(_ application:NSApplication,open urls:[URL]){
        if urls.contains(where:{$0.scheme=="netkit-mac" && $0.host=="details"}) {
            DispatchQueue.main.async {
                self.reveal()
                if self.model.selected==nil && !self.model.showAll {self.model.showDNS=true}
            }
        }
    }
    var timer:Timer?
    var changes:NSObjectProtocol?
    func applicationDidFinishLaunching(_ notification:Notification){
        let appMenu=NSMenu()
        let rootItem=appMenu.addItem(withTitle:title,action:nil,keyEquivalent:"")
        let cmds=NSMenu()
        cmds.addItem(withTitle:"显示主窗口",action:#selector(reveal),keyEquivalent:"0").target=self
        cmds.addItem(withTitle:"关闭窗口",action:#selector(NSWindow.performClose(_:)),keyEquivalent:"w")
        cmds.addItem(.separator())
        cmds.addItem(withTitle:"退出"+title,action:#selector(NSApplication.terminate(_:)),keyEquivalent:"q")
        rootItem.submenu=cmds
        let edit=appMenu.addItem(withTitle:"编辑",action:nil,keyEquivalent:"")
        let sub=NSMenu(title:"编辑")
        sub.addItem(withTitle:"复制",action:#selector(NSText.copy(_:)),keyEquivalent:"c")
        sub.addItem(withTitle:"全选",action:#selector(NSText.selectAll(_:)),keyEquivalent:"a")
        edit.submenu=sub
        NSApp.mainMenu=appMenu
        status=NSStatusBar.system.statusItem(withLength:NSStatusItem.squareLength)
        if let btn=status.button {
            btn.target=self;btn.action=#selector(pressed(_:))
            btn.sendAction(on:[.leftMouseUp,.rightMouseUp])
        }
        model.iconUpdate={[weak self] in self?.updateIcon()}
        model.reveal={[weak self] in self?.reveal()}
        let frame=NSRect(x:0,y:0,width:880,height:650)
        window=NSWindow(contentRect:frame,styleMask:[.titled,.closable,.miniaturizable,.resizable,.fullSizeContentView],backing:.buffered,defer:false)
        window.title=title
        window.titleVisibility = .hidden
        window.titlebarAppearsTransparent=true
        window.isMovableByWindowBackground=true
        window.isReleasedWhenClosed=false
        window.delegate=self
        let view=NSHostingView(rootView:MainPanel(m:model))
        view.sizingOptions=[]
        view.frame=frame
        window.contentView=view
        window.setContentSize(frame.size)
        window.minSize=NSSize(width:795,height:530)
        window.center()
        window.setFrameAutosaveName("NetKitDashboard")
        model.requestBrowserAtStart=startTests
        desk=DesktopPanel(model,monitor)
        monitor.pinPanel={[weak self] in self?.pin()}
        monitor.hidePanel={[weak self] in self?.setDisplay(false)}
        monitor.openMain={[weak self] in self?.model.page = .home; self?.reveal()}
        monitor.mainShown={[weak self] in
            guard let w=self?.window else{return false}
            return w.isVisible && !w.isMiniaturized && w.occlusionState.contains(.visible)
        }
        model.togglePanel={[weak self] in self?.toggleWidget()}
        model.onRefresh={[weak self] in self?.monitor.refreshed()}
        #if !PREVIEW && !SMOKE
        provider.start()
        if UserDefaults.standard.bool(forKey:"showFloatingMonitor") {setDisplay(true)}
        monitor.activate()
        checkPresence()
        #else
        setDisplay(true)
        #endif
        updateIcon()
        if !desktopOnly {reveal()}
        #if PREVIEW
        DispatchQueue.main.asyncAfter(deadline:.now()+3.22){
            guard let v=self.desk.contentView,let rep=v.bitmapImageRepForCachingDisplay(in:v.bounds) else{return}
            v.cacheDisplay(in:v.bounds,to:rep)
            let url=URL(fileURLWithPath:FileManager.default.currentDirectoryPath).appendingPathComponent("preview-widget.png")
            try? rep.representation(using:.png,properties:[:])?.write(to:url)
        }
        for (idx,tab) in Screen.allCases.enumerated(){
            DispatchQueue.main.asyncAfter(deadline:.now()+1.5+Double(idx)*0.7) {
                self.model.page=tab
                DispatchQueue.main.asyncAfter(deadline:.now()+0.35){
                    guard let v=self.window.contentView,let rep=v.bitmapImageRepForCachingDisplay(in:v.bounds) else{return}
                    v.cacheDisplay(in:v.bounds,to:rep)
                    let output=URL(fileURLWithPath:FileManager.default.currentDirectoryPath).appendingPathComponent("preview-\(idx).png")
                    try? rep.representation(using:.png,properties:[:])?.write(to:output)
                    if idx==3{NSApp.terminate(nil)}
                }
            }
        }
        #endif
        timer=Timer.scheduledTimer(withTimeInterval:10,repeats:true){[weak self]_ in
            guard let d=self else{return}
            d.checkPresence()
            d.updateIcon()
        }
        changes=NSWorkspace.shared.notificationCenter.addObserver(forName:NSWorkspace.didWakeNotification,object:nil,queue:.main){[weak self]_ in
            guard let self=self else{return}
            self.monitor.networkChanged()
        }
    }
    func applicationDidChangeScreenParameters(_ notification:Notification){desk?.fitScreen()}
    func setDisplay(_ value:Bool){
        model.desktopOn=value
        UserDefaults.standard.set(value,forKey:"showFloatingMonitor")
        if value {desk.fitScreen();desk.orderFrontRegardless();monitor.activate()}
        else {desk.orderOut(nil)}
        updateIcon()
    }
    @objc func toggleWidget(){UserDefaults.standard.set(!model.desktopOn,forKey:"AllowBothCards");setDisplay(!model.desktopOn)}
    @objc func pin(){
        monitor.pinned.toggle()
        UserDefaults.standard.set(monitor.pinned,forKey:"deskPin")
        desk.resolveLevel()
    }
    func updateIcon(){
        let stale=model.updated.map{Date().timeIntervalSince($0)>60} ?? true
        publish()
        let alert=monitor.issue(model)
        let symbol=stale ? "shield":alert != nil ? "exclamationmark.shield":model.statusSymbol
        let image=NSImage(systemSymbolName:symbol,accessibilityDescription:title)
        image?.isTemplate=true
        status.button?.image=image
        let desc=stale ? "点按刷新":(alert ?? model.headline)
        status.button?.toolTip=title+" · "+desc+"\n"+model.meterLabel+"\n"+presence+"\n点击打开，右键显示快捷操作"
    }
    @objc func reveal(){
        if window.isMiniaturized{window.deminiaturize(nil)}
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps:true)
        model.update()
    }
    @objc func pressed(_ sender:NSStatusBarButton){
        let e=NSApp.currentEvent
        if e?.type == .rightMouseUp || e?.modifierFlags.contains(.control)==true {
            let menu=NSMenu()
            menu.autoenablesItems=false
            func add(_ name:String,_ tag:Int,_ icon:String){
                let i=menu.addItem(withTitle:name,action:#selector(chosen(_:)),keyEquivalent:"")
                i.tag=tag;i.target=self;i.image=NSImage(systemSymbolName:icon,accessibilityDescription:nil)
                i.isEnabled=tag==0 || tag>=7 || !model.refreshing
            }
            add("显示网络概览",0,"square.grid.2x2")
            add(model.desktopOn ? "隐藏实时浮窗":"显示实时浮窗",8,"rectangle.on.rectangle")
            if model.desktopOn {
                add(monitor.pinned ? "取消浮窗置顶":"实时浮窗置顶",9,"pin")
                add("将浮窗移回左上角",10,"arrow.up.left")
            }
            add("查看网络地址",12,"network")
            add(model.masked ? "显示 IP 地址":"隐藏 IP 地址",11,model.masked ? "eye":"eye.slash")
            menu.addItem(.separator())
            add("检查出口",1,"arrow.up.arrow.down")
            add("Safari 实测",2,"safari")
            add("观察连接",3,"waveform")
            menu.addItem(.separator())
            add("检查并打开 Claude",4,"arrow.up.right.square")
            add("检查并打开 ChatGPT",5,"arrow.up.right.square")
            menu.addItem(.separator())
            add("退出助手",7,"power")
            status.menu=menu;sender.performClick(nil);status.menu=nil
        }else if window.isKeyWindow && window.attachedSheet==nil{window.orderOut(nil)}
        else{reveal()}
    }
    @objc func chosen(_ i:NSMenuItem) {
        if i.tag==7 {NSApp.terminate(nil);return}
        if i.tag==8 {toggleWidget();return}
        if i.tag==9 {pin();return}
        if i.tag==11 {model.masked.toggle();updateIcon();return}
        if i.tag==12 {reveal();if model.selected==nil && !model.showAll {model.showDNS=true};return}
        if i.tag==10 {
            if let f=NSScreen.main?.visibleFrame {desk.setFrameOrigin(NSPoint(x:f.minX+16,y:f.maxY-desk.frame.height-16))}
            desk.orderFrontRegardless()
            return
        }
        model.page = [2,3].contains(i.tag) ? .labs:.home
        reveal()
        if let job=[1:Job.verify,2:.safari,3:.observe,4:.launch(0),5:.launch(1)][i.tag] {model.start(job)}
    }
    func windowDidBecomeKey(_ notification:Notification){model.update()}
    func applicationShouldHandleReopen(_ sender:NSApplication,hasVisibleWindows flag:Bool)->Bool {reveal();return true}
    func applicationShouldTerminateAfterLastWindowClosed(_ sender:NSApplication)->Bool{false}
    func applicationShouldTerminate(_ sender:NSApplication)->NSApplication.TerminateReply{
        if model.job != nil{
            let a=NSAlert();a.messageText="请等待当前操作完成";a.informativeText="完成后可以退出助手，后台网络保护会继续运行。";a.runModal();return .terminateCancel
        }
        return .terminateNow
    }
}
let app=NSApplication.shared
let delegate=Delegate()
app.delegate=delegate
app.setActivationPolicy(.accessory)
app.run()
