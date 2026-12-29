#if os(macOS)
import AppKit
import Foundation
import RelockerUI
import SwiftUI

/// Draws both apps' icons from the same drawing as the logo inside the app, into the asset
/// catalogs under `apps/apple`: `relocker-checks render-icons --apps <apps/apple>`. The Mac's at
/// every size its catalog holds; the iPhone's once, at 1024. The files are committed, and each
/// catalog's Contents.json names them.
public enum IconRenderer {
    /// The Mac catalog's sizes in points, each at 1x and 2x.
    public static let points: [Int] = [16, 32, 128, 256, 512]

    static let macCatalog = "macOS/App/Assets.xcassets/AppIcon.appiconset"
    static let iPhoneCatalog = "iOS/App/Assets.xcassets/AppIcon.appiconset"

    /// Writes the Mac's icon-<points>@<scale>x.png and the iPhone's icon-1024.png. Both catalogs
    /// must already be there, so a wrong folder writes nothing. Returns the files written.
    @MainActor
    public static func renderAll(apps: URL) throws -> [URL] {
        let mac = apps.appendingPathComponent(macCatalog, isDirectory: true)
        let iPhone = apps.appendingPathComponent(iPhoneCatalog, isDirectory: true)
        for catalog in [mac, iPhone] where !FileManager.default.fileExists(atPath: catalog.appendingPathComponent("Contents.json").path) {
            throw CheckFailure(description: "no icon set at \(catalog.path): give the apps/apple folder")
        }
        NSApplication.shared.setActivationPolicy(.prohibited)
        var written: [URL] = []
        for size in points {
            for scale in [1, 2] {
                let url = mac.appendingPathComponent("icon-\(size)@\(scale)x.png")
                try png(MacIcon(side: CGFloat(size * scale), smallMark: size <= 32), pixels: size * scale).write(to: url)
                written.append(url)
            }
        }
        let url = iPhone.appendingPathComponent("icon-1024.png")
        try png(IPhoneIcon(side: 1024), pixels: 1024, opaque: true).write(to: url)
        written.append(url)
        return written
    }

    /// One icon, `pixels` square. `opaque` drops the alpha channel, which an iPhone icon
    /// mustn't have: iOS rounds the corners itself.
    @MainActor
    static func png(_ icon: some View, pixels: Int, opaque: Bool = false) throws -> Data {
        let renderer = ImageRenderer(content: icon)
        renderer.scale = 1
        guard var image = renderer.cgImage else {
            throw CheckFailure(description: "the \(pixels)-pixel icon couldn't be drawn")
        }
        if opaque {
            guard let space = CGColorSpace(name: CGColorSpace.sRGB),
                  let context = CGContext(
                      data: nil, width: pixels, height: pixels, bitsPerComponent: 8, bytesPerRow: 0,
                      space: space, bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue
                  ) else {
                throw CheckFailure(description: "no bitmap for the \(pixels)-pixel icon")
            }
            context.draw(image, in: CGRect(x: 0, y: 0, width: pixels, height: pixels))
            guard let flat = context.makeImage() else {
                throw CheckFailure(description: "the \(pixels)-pixel icon couldn't be flattened")
            }
            image = flat
        }
        guard let data = NSBitmapImageRep(cgImage: image).representation(using: .png, properties: [:]) else {
            throw CheckFailure(description: "the \(pixels)-pixel icon couldn't be encoded as PNG")
        }
        return data
    }
}

/// macOS's icon grid: on a 1024 canvas, an 824 tile centred, with rounded corners and a soft
/// shadow below it. The logo fills the tile. `smallMark` draws the mark larger, as the logo does
/// at 32 points and below, so the keyhole stays open in Finder's lists and the menu bar.
struct MacIcon: View {
    let side: CGFloat
    let smallMark: Bool

    var body: some View {
        let unit = side / 1024
        let tile = 824 * unit
        ZStack {
            RoundedRectangle(cornerRadius: 185.4 * unit, style: .continuous)
                .fill(RelockerMark.tile)
                .shadow(color: .black.opacity(0.3), radius: 5 * unit, x: 0, y: 10 * unit)
            RelockerMark(enlarged: smallMark)
                .fill(.white, style: FillStyle(eoFill: true))
        }
        .frame(width: tile, height: tile)
        .frame(width: side, height: side)
    }
}

/// The iPhone's icon: the logo's tile to every edge, square, since iOS rounds the corners itself.
/// The mark keeps its natural size; iOS shows no icon small enough to need the enlarged one.
struct IPhoneIcon: View {
    let side: CGFloat

    var body: some View {
        ZStack {
            Rectangle().fill(RelockerMark.tile)
            RelockerMark(enlarged: false)
                .fill(.white, style: FillStyle(eoFill: true))
        }
        .frame(width: side, height: side)
    }
}
#endif
