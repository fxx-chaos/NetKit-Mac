import SwiftUI
import WidgetKit

struct CardEntry:TimelineEntry {
    let date:Date
    let summary:CardData
}
struct LocalProvider:TimelineProvider {
    func placeholder(in context:Context)->CardEntry {CardEntry(date:Date(),summary:.gallery())}
    func getSnapshot(in context:Context,completion:@escaping (CardEntry)->Void){
        if context.isPreview {completion(placeholder(in:context));return}
        CardRelay.pull{completion(CardEntry(date:Date(),summary:$0 ?? .absent()))}
    }
    func getTimeline(in context:Context,completion:@escaping(Timeline<CardEntry>)->Void) {
        CardRelay.pull{data in
            let now=Date()
            var value=data ?? .absent()
            let staleTime=value.stamp.addingTimeInterval(1200)
            value.expireBrowser(at:now)
            if staleTime<=now {value.stale=true}
            var items=[CardEntry(date:now,summary:value)]
            // A new local snapshot does not extend an older browser sample.
            // Age it out even if WidgetKit defers the next reload request.
            var events=Set<Date>()
            if !value.shouldOpen && !value.stale { events.insert(staleTime) }
            if let at=value.browserAt { events.insert(at.addingTimeInterval(1900)) }
            let timeout=now.addingTimeInterval(120)
            if value.testing {events.insert(timeout)}
            for event in events.sorted() where event>now {
                value.expireBrowser(at:event)
                if event>=staleTime {value.stale=true}
                if value.testing && event>=timeout {value.testing=false; value.webFailed=true}
                items.append(CardEntry(date:event,summary:value))
            }
            let interval:TimeInterval = value.shouldOpen ? 120 : (data?.testing == true ? 90 : 900)
            completion(Timeline(entries:items,policy:.after(now.addingTimeInterval(interval))))
        }
    }
}
@main
struct NetworkWidget:Widget {
    var body:some WidgetConfiguration {
        StaticConfiguration(kind:CardData.kind,provider:LocalProvider()){entry in
            StatusFace(card:entry.summary)
                .padding(.horizontal,16).padding(.vertical,11)
                .containerBackground(.background,for:.widget)
                .widgetURL(URL(string:"netkit-mac://details"))
        }
        .configurationDisplayName("网络状态")
        .description("查看节点、入口和出口 IP、WebRTC、DNS 地址及所属地区与 Claude 遥测设置。")
        .supportedFamilies([.systemMedium])
        .contentMarginsDisabled()
    }
}
