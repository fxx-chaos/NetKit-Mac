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
            if staleTime<=now {value.stale=true}
            var items=[CardEntry(date:now,summary:value)]
            if !value.shouldOpen && !value.stale {
                value.stale=true
                items.append(CardEntry(date:staleTime,summary:value))
            }
            completion(Timeline(entries:items,policy:.after(now.addingTimeInterval(900))))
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
