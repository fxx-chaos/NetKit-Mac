"""Run the production change classifier and sample policy on synthetic data only."""
from pathlib import Path
import os
import subprocess


def section(file, start, end):
    text = Path(__file__).with_name(file + ".swift").read_text()
    return text[text.index(start):text.index(end, text.index(start))]


def test_measurements():
    source = "\n".join([
        "import Foundation",
        section("Core", "struct Reading:", "func shortTime"),
        section("Core", "struct DesktopFacts:", "struct LocalReport:"),
        section("Shared", "struct CardData:", "enum RowMark:"),
        section("Monitor", "struct Meter {", "private final class LocalSampler"),
        section("Session", "enum MeasurementPolicy {", "final class Dashboard:"),
        """
        let now=Date()
        let session=[
            "Connected","  IsPrimaryInterface : 1","  InterfaceName : en1",
            "  InterfaceName : utun4","  ConnectTime : 1010","  ConnectedCount : 7"
        ].joined(separator:"\\n")
        func path(_ service:String="service",_ device:String="utun4",_ index:UInt32=18,
                  _ dns:[String]=["first","second"],_ node:String="target")->Meter.Path {
            Meter.Path(service:service,device:device,interfaceIndex:index,dns:dns,node:node)
        }
        var old=Meter()
        old.files=[now,now,now]
        old.tunnel=Meter.Tunnel(session,path:path())
        precondition(old.tunnel != nil)
        var uncertain=old
        uncertain.tunnel=nil
        var rewrite=uncertain
        rewrite.files[2]=now.addingTimeInterval(1)
        precondition(rewrite.change(since:uncertain) == .network)
        precondition(rewrite.change(since:old) == .network)
        for bad in ["", "Disconnected", "Connected",session.replacingOccurrences(of:"1010",with:"0"),
                    session.replacingOccurrences(of:"utun4",with:"utun5"),
                    session.replacingOccurrences(of:"ConnectedCount",with:"Other")] {
            precondition(Meter.Tunnel(bad,path:path()) == nil)
        }
        for changed in [session.replacingOccurrences(of:"1010",with:"2020"),
                        session.replacingOccurrences(of:"Count : 7",with:"Count : 8")] {
            rewrite.tunnel=Meter.Tunnel(changed,path:path())
            precondition(rewrite.change(since:old) == .network)
        }
        for next in [path("other"),path("service","utun5"),path("service","utun4",19),
                     path("service","utun4",18,["other"]),path("service","utun4",18,["first","second"],"other")] {
            rewrite.tunnel=Meter.Tunnel(session,path:next)
            precondition(rewrite.change(since:old) == .network)
        }
        precondition(old.change(since:Meter()) == .unchanged)
        precondition(old.change(since:old) == .unchanged)
        for i in 0..<3 {
            var meter=old
            meter.files[i]=now.addingTimeInterval(1)
            precondition(meter.change(since:old) == .firewall)
            meter.issue="changed"
            precondition(meter.change(since:old) == .network)
            meter.issue=nil;meter.files[i]=nil
            precondition(meter.change(since:old) == .network)
        }
        let ok=Reading(state:"ok",value:"same",detail:"ok")
        let report=Dictionary(uniqueKeysWithValues:itemOrder.map {($0,ok)})
        func invalid(_ next:Snapshot, entry:String?="alpha", dns:[String]=["one","two"])->Bool {
            let a=DesktopFacts(dns:["one","two"],entry:"alpha",blocks:5,code:true)
            let b=DesktopFacts(dns:dns,entry:entry,blocks:5,code:true)
            return MeasurementPolicy.invalidate(old:report,new:next,previous:a,current:b,reviewingFirewall:true)
        }
        precondition(!invalid(report))
        precondition(!invalid(report,dns:["two","one"]))
        precondition(invalid(report,dns:["three","two"]))
        precondition(invalid(report,entry:"beta"))
        precondition(invalid(report,entry:nil))
        for k in mandatoryKeys {
            var next=report
            next[k]=Reading(state:"bad",value:"same",detail:"bad")
            precondition(invalid(next))
            next[k]=Reading(state:"ok",value:"different",detail:"ok")
            precondition(invalid(next))
        }
        var changed=report
        changed["traffic"]=Reading(state:"warn",value:"other",detail:"warn")
        precondition(invalid(changed))
        for age in [-1,0,570,1899,1900,2400] {
            let fresh=MeasurementPolicy.freshBrowserSample(now.addingTimeInterval(-Double(age)),now:now)
            precondition(fresh == (age >= 0 && age < 1900))
        }
        func next(_ age:Double, _ sample:Bool, _ failures:Int, enabled:Bool=true)->Bool {
            let at=MeasurementPolicy.nextBrowserCheck(enabled:enabled,last:now.addingTimeInterval(-age),
                hasSample:sample, failures:failures,now:now)
            return at.map { $0 <= now } ?? false
        }
        precondition(!next(2000,true,0,enabled:false))
        precondition(!next(1499,true,0) && next(1500,true,0))
        precondition(!next(179,false,1) && next(180,false,1))
        precondition(!next(180,false,2) && next(1500,false,2))
        precondition(!next(179,false,0) && next(180,false,0))
        precondition(next(-1,true,0))
        precondition(MeasurementPolicy.nextBrowserCheck(enabled:true,last:nil,hasSample:false,failures:0) == .distantPast)
        var card = CardData()
        card.webRTC="example"
        card.rtcOK=true
        card.rtcRegion="sample"
        card.safariDNS=["sample"]
        card.safariRegion="sample"
        card.resolverOK=true
        card.browserAt=now
        card.expireBrowser(at:now.addingTimeInterval(1899))
        precondition(card.webRTC != nil && card.rtcOK == true && card.resolverOK == true)
        card.expireBrowser(at:now.addingTimeInterval(1900))
        precondition(card.webRTC == nil && card.rtcOK == nil && card.safariDNS.isEmpty && card.resolverOK == nil)
        precondition(card.rtcRegion == nil && card.safariRegion == nil && card.browserPlaceholder=="已过期")
        card.webFailed=true
        precondition(card.browserPlaceholder=="读取失败")
        card.testing=true
        precondition(card.browserPlaceholder=="检测中…")
        print("Offline measurement policy passed")
        """
    ])
    subprocess.run(["/usr/bin/swift", "-"], input=source, text=True, check=True,
                   env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": os.environ["HOME"]})


if __name__ == "__main__":
    test_measurements()
