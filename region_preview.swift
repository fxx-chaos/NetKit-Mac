import SwiftUI
import AppKit

// Render only the real widget's masked state. Never read the host, a running
// widget, user preferences, a subscription, or a network interface.
@main
struct Images {
    @MainActor static func main() throws {
        _ = NSApplication.shared
        var sample = CardData.privateExample()
        // Deliberately non-address values exercise the actual redaction path.
        let marker = "PRIVATE_TEST_VALUE"
        sample.entry = marker
        sample.exit = marker
        sample.webRTC = marker
        sample.systemDNS = [marker]
        sample.safariDNS = [marker]
        sample.entryRegion = marker
        sample.exitRegion = marker
        sample.rtcRegion = marker
        sample.systemRegions = [marker]
        sample.safariRegion = marker
        sample.title = marker
        let card = sample.sanitized()
        let data = try JSONEncoder().encode(card)
        precondition(!String(decoding: data, as: UTF8.self).contains(marker))
        precondition(card.hidden && card.entry == nil && card.exit == nil && card.webRTC == nil)
        precondition(card.systemDNS.isEmpty && card.safariDNS.isEmpty)
        precondition(card.entryRegion == nil && card.exitRegion == nil && card.rtcRegion == nil)
        precondition(card.systemRegions == nil && card.safariRegion == nil)
        precondition(card.displayed(.result(card.rtcOK)) == .checked && card.telemetryMark == .limited)
        var stale = card
        stale.stale = true
        precondition(stale.displayed(.checked) == .waiting && stale.displayed(stale.telemetryMark) == .waiting)
        precondition(RowMark.result(nil) == .waiting && RowMark.result(nil,busy:true) == .pending && RowMark.result(false) == .caution)
        let content = HStack(spacing: 16) {
            face(card, .light)
            face(card, .dark)
        }
        let renderer = ImageRenderer(content: content)
        renderer.scale = 2
        guard let image = renderer.cgImage, let png = NSBitmapImageRep(cgImage: image)
            .representation(using: .png, properties: [:]) else { throw CocoaError(.fileWriteUnknown) }
        try png.write(to: URL(fileURLWithPath: "build/widget-private.png"), options: .atomic)
    }

    @MainActor static func face(_ card: CardData, _ scheme: ColorScheme) -> some View {
        StatusFace(card: card)
            .padding(.horizontal, 16).padding(.vertical, 11)
            .frame(width: 344, height: 164)
            .background(scheme == .dark ? Color(white: 0.13) : Color(white: 0.97))
            .clipShape(RoundedRectangle(cornerRadius: 22, style: .continuous))
            .environment(\.colorScheme, scheme)
    }
}
