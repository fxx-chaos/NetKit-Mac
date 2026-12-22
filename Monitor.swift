import AppKit
import SystemConfiguration
import SwiftUI

// No cookies, cache, redirect, authentication, proxy or external requests.
private final class LocalOnly:NSObject,URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}
private let monitorTarget: String = {
    guard let url = Bundle.main.url(forResource:"expected-node",withExtension:"txt"),
          let value = try? String(contentsOf:url, encoding:.utf8), !value.isEmpty else { return "示例节点" }
    return value
}()
private struct ReadingError:Error {
    let reason:String
    init(_ s:String) { reason=s }
}
struct Meter {
    let date=Date()
    var issue:String?
    var counts:[Int]?
    var files:[Date?]=[]
    struct Path:Equatable {
        let service:String
        let device:String
        let interfaceIndex:UInt32
        let dns:[String]
        let node:String
    }
    struct Tunnel:Equatable {
        let path:Path
        let connectedAt:UInt64
        let count:UInt64
        // utun names can be reused across sessions. Match the live VPN session
        // as well as the interface, and never log or retain the status dump.
        init?(_ status:String, path:Path) {
            guard !path.service.isEmpty, !path.node.isEmpty, path.device.hasPrefix("utun"),
                  path.interfaceIndex != 0, !path.dns.isEmpty else {return nil}
            let lines=status.split(separator:"\n")
            guard lines.first == "Connected" else {return nil}
            var fields=[String:[String]]()
            for line in lines {
                let pair=line.split(separator:":",maxSplits:1)
                guard pair.count==2 else {continue}
                let key=pair[0].trimmingCharacters(in:.whitespaces)
                if ["InterfaceName","ConnectTime","ConnectedCount","IsPrimaryInterface"].contains(key) {
                    fields[key,default:[]].append(pair[1].trimmingCharacters(in:.whitespaces))
                }
            }
            guard fields["IsPrimaryInterface"] == ["1"],
                  fields["InterfaceName"]?.filter({$0.hasPrefix("utun")}) == [path.device],
                  let start=fields["ConnectTime"], start.count==1,
                  let time=UInt64(start[0]),time>0,
                  let counts=fields["ConnectedCount"], counts.count==1,
                  let sessions=UInt64(counts[0]),sessions>0 else {return nil}
            self.path=path;connectedAt=time;count=sessions
        }
    }
    var tunnel:Tunnel?
    enum Change { case unchanged, firewall, network }
    func change(since old:Meter)->Change {
        guard issue == old.issue else {return .network}
        guard !old.files.isEmpty else {return .unchanged}
        guard tunnel == old.tunnel else {return .network}
        guard files != old.files else {return .unchanged}
        // Both LuLu and the system extension database also change for unrelated
        // apps. A complete local audit is still mandatory after every write.
        guard issue == nil, tunnel != nil, files.count == 3, old.files.count == 3,
              !files.contains(nil), !old.files.contains(nil) else {return .network}
        return .firewall
    }
}
private final class LocalSampler {
    typealias Dict=[String:Any]
    private let configStore = SCDynamicStoreCreate(nil,"NetKit meter" as CFString,nil,nil)
    private let session:URLSession
    private let paths=["/Library/Objective-See/LuLu/preferences.plist","/Library/Objective-See/LuLu/rules.plist","/Library/Preferences/com.apple.networkextension.plist"]
    init(){
        let c=URLSessionConfiguration.ephemeral
        c.connectionProxyDictionary=["HTTPEnable":0,"HTTPSEnable":0,"SOCKSEnable":0,"ProxyAutoConfigEnable":0,"ProxyAutoDiscoveryEnable":0]
        c.httpCookieStorage=nil;c.urlCredentialStorage=nil;c.urlCache=nil
        c.timeoutIntervalForResource=1.3;c.timeoutIntervalForRequest=1
        c.waitsForConnectivity=false
        session=URLSession(configuration:c,delegate:LocalOnly(),delegateQueue:nil)
    }
    private func get(_ resource:String) async throws -> Dict {
        let url=URL(string:"http://127.0.0.1:9790/"+resource)!
        let (payload,response)=try await session.data(from:url)
        guard let r=response as? HTTPURLResponse,r.statusCode==200,r.url==url,payload.count<4194304,
              let d=try JSONSerialization.jsonObject(with:payload) as? Dict else {throw ReadingError("本机状态不可读")}
        return d
    }
    private func system(_ path:String) -> Dict {
        guard let sc=configStore else{return [:]}
        return SCDynamicStoreCopyValue(sc,("State:/Network/Global/"+path) as CFString) as? Dict ?? [:]
    }
    private func checkSystem(_ expected:String) throws {
        guard let device=system("IPv4")["PrimaryInterface"] as? String,device.hasPrefix("utun") else{throw ReadingError("VPN 未接管路由")}
        guard !expected.isEmpty,device==expected else{throw ReadingError("VPN 正在核对")}
        let dns=system("DNS")
        guard let servers=dns["ServerAddresses"] as? [String],Set(servers)==["1.1.1.1","8.8.8.8"] else{throw ReadingError("DNS 配置有变")}
        if let index=dns["__IF_INDEX__"] as? Int,index != Int(if_nametoindex(device)) {throw ReadingError("DNS 接口有变")}
    }
    static func classify(_ cfg:Dict, _ groups:Dict,_ traffic:Dict) throws -> [Int] {
        guard let tun=cfg["tun"] as? Dict,tun["enable"] as? Bool==true,cfg["mixed-port"] as? Int==9890,cfg["ipv6"] as? Bool==false else {throw ReadingError("VPN 配置有变")}
        guard (tun["dns-hijack"] as? [String])?.contains("any:53")==true else {throw ReadingError("DNS 接管有变")}
        guard cfg["mode"] as? String=="rule" else {throw ReadingError("分流模式有变")}
        guard let ps=groups["proxies"] as? [String:Dict] else{throw ReadingError("节点待确认")}
        let gs=ps.values.filter{$0["type"] as? String=="Selector" && ($0["all"] as? [String])?.contains(monitorTarget)==true}
        guard ps["GLOBAL"]?["now"] as? String==monitorTarget,gs.count>=2,gs.allSatisfy({$0["now"] as? String==monitorTarget}) else {throw ReadingError("节点有变")}
        guard let flows=traffic["connections"] as? [Dict] else {throw ReadingError("连接状态待查")}
        let hosts=[["claude.ai","claude.com","anthropic.com","claudeusercontent.com","claudeusercontent.ai"],["chatgpt.com","openai.com","oaistatic.com","oaiusercontent.com"]]
        var n=[0,0]
        for flow in flows {
            guard let meta=flow["metadata"] as? Dict else{throw ReadingError("连接状态待查")}
            let host=(meta["host"] as? String ?? "").lowercased().trimmingCharacters(in:CharacterSet(charactersIn:"."))
            let chain=flow["chains"] as? [String] ?? []
            let ok=chain.first==monitorTarget
            let port=(meta["destinationPort"] as? String) ?? (meta["destinationPort"] as? Int).map(String.init) ?? ""
            if port=="53" || port=="853" {
                guard port=="853",ok,["1.1.1.1","8.8.8.8"].contains(meta["destinationIP"] as? String ?? "") else{throw ReadingError("DNS 路径有变")}
            }
            if ["3478","5349","19302","19305"].contains(port) && !ok {throw ReadingError("WebRTC 路径待查")}
            for i in 0...1 where hosts[i].contains(where:{host==$0 || host.hasSuffix("."+$0)}) {
                guard ok else{throw ReadingError((i==0 ? "Claude":"ChatGPT")+(chain.contains("DIRECT") ? " 直连":" 路径有变"))}
                n[i]+=1
                break
            }
        }
        return n
    }
    private func path(_ expected:String)->Meter.Path? {
        let v4=system("IPv4"), dns=system("DNS"), v6=system("IPv6")
        let index=if_nametoindex(expected)
        guard index != 0, v4["PrimaryInterface"] as? String == expected,
              let service=v4["PrimaryService"] as? String, !service.isEmpty,
              let servers=dns["ServerAddresses"] as? [String], !servers.isEmpty,
              dns["__IF_INDEX__"] as? Int == Int(index),
              v6["PrimaryInterface"] == nil, v6["Router"] == nil else {return nil}
        return Meter.Path(service:service,device:expected,interfaceIndex:index,
                          dns:servers.sorted(),node:monitorTarget)
    }
    private func readTunnel(_ path:Meter.Path)->Meter.Tunnel? {
        let process=Process(),pipe=Pipe()
        process.executableURL=URL(fileURLWithPath:"/usr/sbin/scutil")
        process.arguments=["--nc","status","Apps Connect"]
        process.environment=["PATH":"/usr/bin:/bin:/usr/sbin:/sbin","LC_ALL":"C"]
        process.standardInput=FileHandle.nullDevice
        process.standardOutput=pipe
        process.standardError=FileHandle.nullDevice
        do {try process.run()} catch {return nil}
        DispatchQueue.global(qos:.utility).asyncAfter(deadline:.now()+3) {
            if process.isRunning {process.terminate()}
        }
        let data=pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        guard process.terminationStatus==0 else {return nil}
        return Meter.Tunnel(String(decoding:data,as:UTF8.self),path:path)
    }
    func read(_ expected:String,previous:Meter?=nil) async -> Meter {
        var s=Meter()
        s.files=paths.map{try? FileManager.default.attributesOfItem(atPath:$0)[.modificationDate] as? Date}
        do{
            try checkSystem(expected)
            let before=path(expected)
            async let config=get("configs")
            async let groups=get("proxies")
            async let traffic=get("connections")
            let n=try await Self.classify(config,groups,traffic)
            try checkSystem(expected)
            if let before=before, before == path(expected) {
                // Require a new session read after any file change or network
                // notification. Do not spawn a utility on every two-second tick.
                if let old=previous,old.files==s.files,old.tunnel?.path==before {
                    s.tunnel=old.tunnel
                } else {
                    s.tunnel=readTunnel(before)
                }
            }
            s.counts=n
        }catch let err as ReadingError {s.issue=err.reason}
        catch{s.issue="代理状态未确认"}
        return s
    }
}

final class LiveMonitor:ObservableObject {
    @Published var sample=Meter()
    @Published var history=[[Int]]()
    @Published var changing=true
    @Published var hover=false
    @Published var pinned=UserDefaults.standard.bool(forKey:"deskPin")
    private let sampler=LocalSampler()
    private weak var model:Dashboard?
    private var timer:Timer?
    private var observer:SCDynamicStore?
    private var revision=0
    private var cutoff=Date.distantPast
    private var busy=false
    private var deferred:DispatchWorkItem?
    private var enabled=false
    var isActive:Bool {enabled}
    var mainShown:(()->Bool)?
    var pinPanel:(()->Void)?
    var hidePanel:(()->Void)?
    var openMain:(()->Void)?
    init(_ model:Dashboard) {self.model=model}
    func activate(){
        guard !enabled else{return}
        enabled=true;changing=true
        var ctx=SCDynamicStoreContext(version:0,info:Unmanaged.passUnretained(self).toOpaque(),retain:nil,release:nil,copyDescription:nil)
        let callback:SCDynamicStoreCallBack={_,_,ptr in
            if let ptr=ptr{Unmanaged<LiveMonitor>.fromOpaque(ptr).takeUnretainedValue().networkChanged()}
        }
        observer=SCDynamicStoreCreate(nil,"NetKit network updates" as CFString,callback,&ctx)
        if let sc=observer {
            let patterns=["State:/Network/Global/(IPv4|IPv6|DNS|Proxies)$","State:/Network/Service/[^/]+/(VPN|IPv4|IPv6|DNS)$","Setup:/Network/Service/[^/]+/(VPN|DNS|IPv4)$"]
            SCDynamicStoreSetNotificationKeys(sc,nil,patterns as CFArray)
            SCDynamicStoreSetDispatchQueue(sc,.main)
        }
        let t=Timer(timeInterval:2,repeats:true){[weak self]_ in self?.tick()}
        t.tolerance=0.18;RunLoop.main.add(t,forMode:.common);timer=t
        model?.update()
        tick()
    }
    func deactivate(){
        enabled=false;revision+=1;deferred?.cancel();deferred=nil
        timer?.invalidate();timer=nil
        if let sc=observer {SCDynamicStoreSetDispatchQueue(sc,nil)}
        observer=nil;history=[];changing=true
        model?.iconUpdate?()
    }
    func networkChanged(){
        guard enabled else{return}
        revision+=1;changing=true;history=[];cutoff=Date()
        model?.invalidateNetwork()
        model?.iconUpdate?()
        deferred?.cancel()
        let item=DispatchWorkItem{[weak self] in
            guard let self=self,self.enabled else{return}
            self.deferred=nil
            self.model?.update()
            self.tick()
        }
        deferred=item
        DispatchQueue.main.asyncAfter(deadline:.now()+0.26,execute:item)
    }
    func refreshed(){
        if enabled && (changing || sample.issue != nil) {tick()}
    }
    private func tick(){
        guard let m=model,enabled,!busy,deferred==nil else{return}
        guard let when=m.updated else {m.update();return}
        let interval:TimeInterval = !m.ready ? 6:(mainShown?() ?? false) ? 10:45
        if Date().timeIntervalSince(when)>=interval-0.45 {m.update()}
        let vpn=m.reading("vpn")
        let expected=vpn.ok ? vpn.value.components(separatedBy:" · ").last ?? "":""
        let rev=revision
        busy=true
        Task { @MainActor [weak self] in
            guard let self=self else{return}
            let x=await self.sampler.read(expected,previous:self.changing ? nil:self.sample)
            self.busy=false
            guard self.enabled else{return}
            if self.revision != rev {self.tick();return}
            let change=x.change(since:self.sample)
            switch change {
            case .network:
                self.cutoff=Date()
                m.invalidateNetwork()
                self.history=[]
                m.update()
            case .firewall:
                m.reviewFirewall()
            case .unchanged:
                break
            }
            if let n=x.counts {
                if x.date.timeIntervalSince(self.sample.date)>6 {self.history=[]}
                self.history=Array((self.history+[n]).suffix(30))
            }else{self.history=[]}
            self.sample=x
            self.changing=false
            if x.issue==nil && change == .unchanged {m.updateAddressIfNeeded()}
            m.iconUpdate?()
        }
    }
    func lastExit(_ m:Dashboard)->(Date,Bool)? {
        var val:(Date,Bool)?
        if let r=m.exitResult,r.date>=cutoff {val=(r.date,r.data.good)}
        return val
    }
    func issue(_ m:Dashboard)->String? {
        if changing || m.updated==nil {return "正在核对网络"}
        if m.reviewingFirewall {return "正在核对防火墙"}
        if Date().timeIntervalSince(sample.date)>6 || Date().timeIntervalSince(m.updated ?? Date.distantPast)>65 {return "监测数据过期"}
        if !m.reading("vpn").ok {return "VPN "+m.reading("vpn").value}
        if let reason=sample.issue {return reason}
        for k in ["node","mode","dns","firewall","auto"] where !m.reading(k).ok {
            return (titles[k] ?? "")+"待查"
        }
        if ["bad","warn"].contains(m.reading("traffic").state) {return m.reading("traffic").value}
        if let (_,ok)=lastExit(m), !ok {return "出口检查未通过"}
        if m.freshBrowser?.verified==false {return "Safari 检测待查"}
        if m.facts.code != true || m.facts.blocks != 5 {return "Claude 遥测待查"}
        if !m.reading("maintenance").ok {return "出口基准待确认"}
        return nil
    }
}
