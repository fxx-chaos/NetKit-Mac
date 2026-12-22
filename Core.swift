import Foundation
import AppKit

struct Reading: Codable, Equatable {
    let state: String
    let value: String
    let detail: String
    var ok: Bool { state == "ok" }
    static let waiting = Reading(state:"unknown", value:"读取中", detail:"正在核对本机设置")
    static let missing = Reading(state:"unknown", value:"未能读取", detail:"请刷新后重试")
}
typealias Snapshot = [String:Reading]
let itemOrder = ["vpn","node","mode","auto","dns","firewall","traffic","maintenance","claude","chatgpt"]
let titles = ["vpn":"VPN 隧道","node":"当前节点","mode":"路由模式","auto":"Wi-Fi 自动连接","dns":"系统 DNS","firewall":"LuLu 防火墙","traffic":"应用连接","maintenance":"出口基准","claude":"Claude Code 设置","chatgpt":"Codex 设置"]
let mandatoryKeys = ["vpn","node","mode","auto","dns","firewall"]
func isReady(_ s: Snapshot) -> Bool {
    mandatoryKeys.allSatisfy {s[$0]?.ok == true} && s["traffic"]?.state != "bad" && s["traffic"]?.state != "warn"
}
func shortTime(_ d:Date) -> String {
    let f=DateFormatter()
    f.dateFormat="HH:mm:ss"
    return f.string(from:d)
}
func summary(_ s:Snapshot) -> String {
    itemOrder.map { key in
        let a=s[key] ?? Reading.missing
        return "\(titles[key] ?? key)  \(a.value)  \(a.detail)"
    }.joined(separator:"\n")
}
struct Outcome: Codable {
    let state:String, headline:String, detail:String
    init(_ state:String, _ headline:String, _ detail:String) {
        self.state=state;self.headline=headline;self.detail=detail
    }
    var good: Bool {state=="ok"}
}
struct RunData {
    let code: Int32, message: String
}
let root = Bundle.main.resourceURL ?? URL(fileURLWithPath:"/nonexistent")
func runTool(_ file: String, args: [String] = [], timeout: Int = 40, captureError: Bool = false) -> RunData {
    let url=root.appendingPathComponent(file)
    guard FileManager.default.fileExists(atPath:url.path) else {return RunData(code:127,message:"缺少内置检查组件。")}
    let p=Process(), pipe=Pipe()
    let py = file.hasSuffix(".py")
    p.executableURL = URL(fileURLWithPath:py ? "/usr/bin/python3":"/bin/zsh")
    p.arguments=(py ? ["-I","-B"]:["-f"])+[url.path]+args
    p.currentDirectoryURL=root
    p.environment=["PATH":"/usr/bin:/bin:/usr/sbin:/sbin","HOME":NSHomeDirectory(),"LC_ALL":"en_US.UTF-8","LANG":"en_US.UTF-8","PYTHONUTF8":"1","USER":NSUserName()]
    p.standardInput=FileHandle.nullDevice
    p.standardOutput=pipe
    p.standardError=captureError ? pipe.fileHandleForWriting : FileHandle.nullDevice
    do {try p.run()} catch {return RunData(code:126,message:"无法启动系统检查组件。")}
    let finished=DispatchSemaphore(value:0)
    DispatchQueue.global(qos:.utility).async {p.waitUntilExit();finished.signal()}
    guard finished.wait(timeout:.now()+Double(timeout)) == .success else {
        if p.isRunning {p.terminate()}
        return RunData(code:124,message:"本次操作超时，未能确认结果。")
    }
    let data=pipe.fileHandleForReading.readDataToEndOfFile()
    let text=String(decoding:data,as:UTF8.self).trimmingCharacters(in:.whitespacesAndNewlines)
    return RunData(code:p.terminationStatus,message:text)
}
func snapshot() -> Snapshot {
    let data=runTool("snapshot.py",timeout:9)
    if data.code==0,let s=try? JSONDecoder().decode(Snapshot.self,from:Data(data.message.utf8)), itemOrder.allSatisfy({s[$0] != nil}) {return s}
    return Dictionary(uniqueKeysWithValues:itemOrder.map { ($0,Reading.missing) })
}
struct DesktopFacts:Decodable {
    let dns:[String]
    let entry:String?
    let blocks:Int?
    let code:Bool?
    static let empty=DesktopFacts(dns:[],entry:nil,blocks:nil,code:nil)
}
struct LocalReport: Decodable {
    var rows:Snapshot
    var facts:DesktopFacts
}
struct BrowserFacts:Decodable {
    let webRTC:String?
    let browserIP:String?
    let resolvers:[String]?
    var resolverCountries:[String:String]?
    let rtcOK:Bool?
    let resolverOK:Bool?
    var hasObservations:Bool {webRTC != nil || browserIP != nil || resolvers?.isEmpty==false || rtcOK != nil || resolverOK != nil}
}
struct BrowserMeasurement {
    let timestamp:Date
    let facts:BrowserFacts
    let verified:Bool
}
func localReport() -> LocalReport {
    let data=runTool("snapshot.py",args:["--desktop"],timeout:12)
    if data.code==0,let report=try? JSONDecoder().decode(LocalReport.self,from:Data(data.message.utf8)), itemOrder.allSatisfy({report.rows[$0] != nil}) {return report}
    return LocalReport(rows:Dictionary(uniqueKeysWithValues:itemOrder.map { ($0,Reading.missing) }),facts:.empty)
}
func checkExit(_ reset:Bool = false) -> Outcome {checkDetails(reset,false).0}
func checkDetails(_ reset:Bool, _ addresses:Bool=true) -> (Outcome,String?,String?) {
    let output=runTool("check.zsh",args:(addresses ? ["--addresses"]:[])+(reset ? ["--establish"]:[]),timeout:reset ? 70:48)
    let passed=output.code==0
    let heading = passed ? (reset ? "已更新出口基准":"出口与基准一致") : (reset ? "未更新出口基准":"出口检查未通过")
    let lines=output.message.components(separatedBy:"\n")
    let prefix="@address="
    let address=lines.first(where:{$0.hasPrefix(prefix)}).map{String($0.dropFirst(prefix.count))}
    let geo="@region="
    let region=lines.first(where:{$0.hasPrefix(geo)}).map{String($0.dropFirst(geo.count))}
    let msg=lines.filter{!$0.hasPrefix(prefix) && !$0.hasPrefix(geo)}.joined(separator:"\n")
    var v4=in_addr()
    let ip=address.flatMap{inet_pton(AF_INET,$0,&v4)==1 ? $0:nil}
    return (Outcome(passed ? "ok":"bad",heading,msg.isEmpty ? "检查未返回结果，请稍后重试。":msg),ip,ip == nil ? nil:region)
}
func safariTest() -> Outcome {browserDetails(false).0}
func browserDetails(_ addresses:Bool=true, automated:Bool=false) -> (Outcome,BrowserMeasurement?) {
    var flags = addresses ? ["--addresses"] : []
    if automated { flags.append("--auto") }
    let out=runTool("safari.py",args:flags,timeout:100)
    guard let reply=try? JSONDecoder().decode(Outcome.self,from:Data(out.message.utf8)) else {
        return (Outcome("bad","Safari 测试未完成",out.code==124 ? out.message:"请检查 Safari 自动化权限或测试页的连接。"),nil)
    }
    if reply.state=="error" || (out.code != 0 && reply.good) {return (Outcome("bad",reply.headline,reply.detail),nil)}
    let measured=try? JSONDecoder().decode(BrowserFacts.self,from:Data(out.message.utf8))
    guard let sample=measured,sample.hasObservations else{return (reply,nil)}
    return (reply,BrowserMeasurement(timestamp:Date(),facts:sample,verified:reply.good))
}
func observe() -> Outcome {
    let out=runTool("observe.py",args:["--observe"],timeout:52,captureError:true)
    let title = [0:"连接观察完成",3:"部分连接没有样本",4:"发现异常连接"][Int(out.code)] ?? "连接观察中断"
    return Outcome(out.code==0 ? "ok":out.code==3 ? "warn":"bad",title,out.message.isEmpty ? "未能读取本机连接表。":out.message)
}
struct Client {
    let name:String, id:String
    var path:URL {URL(fileURLWithPath:"/Applications/\(name).app")}
    var running:NSRunningApplication? {NSRunningApplication.runningApplications(withBundleIdentifier:id).first}
    var installed:Bool {Bundle(url:path)?.bundleIdentifier==id}
    var setup:NSWorkspace.OpenConfiguration {
        let cfg=NSWorkspace.OpenConfiguration()
        if name=="ChatGPT" {
            let server="http://127.0.0.1:9890", except="localhost,127.0.0.1,::1,.local"
            cfg.environment=["HTTPS_PROXY":server,"HTTP_PROXY":server,"http_proxy":server,"https_proxy":server,"NO_PROXY":except,"no_proxy":except]
            cfg.arguments=["--proxy-server=\(server)","--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1","--webrtc-ip-handling-policy=disable_non_proxied_udp","--disable-quic"]
        }
        cfg.activates=true
        return cfg
    }
    func present(_ done:@escaping(Outcome)->Void) {
        guard installed else {done(Outcome("bad","无法找到 \(name)","应用路径或标识已更改，请检查应用程序文件夹。"));return}
        if let instance=running {
            if instance.isActive || instance.activate(options:[.activateAllWindows]) {
                done(Outcome("ok","已切换至 \(name)","已核对出口。已有进程未重启，启动参数保持不变。"))
            } else {done(Outcome("warn","\(name) 正在运行","检查已通过，但未能把应用带到前台。"))}
            return
        }
        NSWorkspace.shared.openApplication(at:path,configuration:setup){ proc,err in
            DispatchQueue.main.async {
                guard err == nil, let instance=proc else {done(Outcome("bad","未能打开 \(name)","请检查安装状态。"));return}
                DispatchQueue.main.asyncAfter(deadline:.now()+3.2) {
                    if instance.isTerminated {done(Outcome("bad","\(name) 启动后退出","请检查应用本身的启动提示。"))}
                    else {done(Outcome("ok","已打开 \(name)","已核对网络与应用进程。登录状态以应用内显示为准。"))}
                }
            }
        }
    }
}
let clients=[Client(name:"Claude",id:"com.anthropic.claudefordesktop"),Client(name:"ChatGPT",id:"com.openai.codex")]
func jsonPrint<T:Encodable>(_ x:T){
    let enc=JSONEncoder()
    enc.outputFormatting=[.sortedKeys,.withoutEscapingSlashes]
    guard let text=try? enc.encode(x) else {exit(2)}
    print(String(decoding:text,as:UTF8.self))
}
func cli(_ input:[String]) -> Never {
    let json=input.contains("--json")
    let args=input.filter{$0 != "--json"}
    let usage="""
    NetKit · 本机命令
      --status             查看本机状态，不查询公网
      --widget-status      测试本机小组件数据连接，不打印 IP
      --check              完整检查 VPN、分流、DNS、LuLu 和出口
      --open claude        检查通过后打开或切换到 Claude
      --open chatgpt       检查通过后打开或切换到 ChatGPT
      --safari             检查后用 Safari 打开两个 BrowserLeaks 测试页面
      --observe            检查后观察 30 秒 DNS 和 WebRTC 连接
      --json               以 JSON 输出，可与上述命令组合
    返回值 0 表示通过，1 表示异常或未确认，2 表示调用参数错误。
    """
    if args==["--help"] || args==["-h"] {print(usage);exit(0)}
    if args==["--status"] || (json && args.isEmpty) {
        let s=snapshot()
        if json {jsonPrint(s)} else {print(summary(s));print("本机快照不包含实时公网出口，请使用 --check。")}
        exit(isReady(s) ? 0:1)
    }
    func finish(_ r:Outcome)->Never {
        if json {jsonPrint(r)} else {print(r.headline+"\n"+r.detail)}
        exit(r.good ? 0:1)
    }
    let client=args.count==2 && args.first=="--open" ? clients.first{$0.name.lowercased()==args[1].lowercased()}:nil
    guard client != nil || [["--check"],["--check-only"],["--safari"],["--observe"]].contains(args) else {
        if json {jsonPrint(Outcome("bad","参数错误","请使用 --help 查看命令。"))} else {print(usage)}
        exit(2)
    }
    let gate=checkExit()
    if !gate.good {finish(gate)}
    if let c=client {
        let app=NSApplication.shared
        app.setActivationPolicy(.accessory)
        DispatchQueue.main.async{c.present{ finish($0) }}
        DispatchQueue.main.asyncAfter(deadline:.now()+22){finish(Outcome("warn","调用超时","请核对应用是否已经启动。"))}
        app.run()
        exit(1)
    }
    if args==["--safari"] {finish(safariTest())}
    if args==["--observe"] {finish(observe())}
    finish(gate)
}
