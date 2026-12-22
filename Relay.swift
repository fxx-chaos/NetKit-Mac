import Foundation
import Network
import CryptoKit

// Fixed-purpose read-only snapshots. Both sides enforce loopback. Each request
// binds its response to a new nonce. No hostnames, commands or network routing.
enum CardRelay {
    static let queue=DispatchQueue(label:"org.netkitmac.monitor.card",qos:.utility)
    static let key:SymmetricKey? = {
        #if NATIVE_WIDGET
        let bundle=Bundle.main
        #else
        guard let plugins=Bundle.main.builtInPlugInsURL,let bundle=Bundle(url:plugins.appendingPathComponent("NetworkWidget.appex")) else{return nil}
        #endif
        guard let u=bundle.url(forResource:"channel",withExtension:"key"),
              let data=try? Data(contentsOf:u),data.count==32 else{return nil}
        return SymmetricKey(data:data)
    }()
    static let port=NWEndpoint.Port(rawValue:48477)!
    static let local=NWEndpoint.Host.ipv4(.loopback)
    static var parameters:NWParameters {
        let p=NWParameters.tcp;p.requiredInterfaceType = .loopback
        return p
    }
    static func pull(_ deliver:@escaping(CardData?)->Void) {
        guard let key=key else {deliver(nil);return}
        let c=NWConnection(host:local,port:port,using:parameters)
        let challenge=SymmetricKey(size:.bits256).withUnsafeBytes {Data($0)}
        var finished=false
        func done(_ x:CardData?) {
            guard !finished else{return}
            finished=true
            c.stateUpdateHandler=nil;c.cancel();deliver(x)
        }
        func receive(_ data:Data=Data()){
            c.receive(minimumIncompleteLength:1,maximumLength:12288){part,_,end,err in
                let next=data+(part ?? Data())
                if err != nil || next.count>12288 {done(nil);return}
                if !end {receive(next);return}
                guard let box=try? AES.GCM.SealedBox(combined:next),
                      let clear=try? AES.GCM.open(box,using:key,authenticating:challenge),
                      let summary=try? JSONDecoder().decode(CardData.self,from:clear) else {done(nil);return}
                done(summary)
            }
        }
        c.stateUpdateHandler={state in
            switch state {
            case .ready:
                c.send(content:challenge,completion:.contentProcessed{ error in
                    if error != nil {done(nil)}else{receive()}
                })
            case .failed,.cancelled:done(nil)
            default:break
            }
        }
        c.start(queue:queue)
        queue.asyncAfter(deadline:.now()+2.5){done(nil)}
    }
}
#if !NATIVE_WIDGET
final class CardPublisher {
    private var listener:NWListener?
    private var latest:CardData?
    private var active=0
    func publish(_ value:CardData){
        CardRelay.queue.async {self.latest=value.sanitized()}
    }
    func start(){
        guard let key=CardRelay.key else{return}
        let p=CardRelay.parameters
        p.requiredLocalEndpoint = .hostPort(host:CardRelay.local,port:CardRelay.port)
        p.allowLocalEndpointReuse=true
        guard let l=try? NWListener(using:p) else{return}
        listener=l
        l.newConnectionHandler={ [weak self] c in
            guard let self=self,self.active<8,case .hostPort(let h,_)=c.endpoint,h==CardRelay.local else {c.cancel();return}
            self.active+=1
            var finished=false
            func close(){
                guard !finished else{return}
                finished=true;self.active-=1;c.cancel()
            }
            c.start(queue:CardRelay.queue)
            c.receive(minimumIncompleteLength:32,maximumLength:32){nonce,_,_,error in
                guard error==nil,let nonce=nonce,nonce.count==32,let card=self.latest,
                      let raw=try? JSONEncoder().encode(card),
                      let data=try? AES.GCM.seal(raw,using:key,authenticating:nonce).combined else{close();return}
                c.send(content:data,contentContext:.finalMessage,isComplete:true,completion:.contentProcessed{_ in close()})
            }
            CardRelay.queue.asyncAfter(deadline:.now()+2){close()}
        }
        l.start(queue:CardRelay.queue)
    }
}
#endif
