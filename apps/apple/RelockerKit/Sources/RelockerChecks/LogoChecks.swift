import CoreGraphics
import Foundation
import RelockerUI
import SwiftUI

/// The apps draw Relocker's logo in code. These keep that drawing the web app's.
enum LogoChecks {
    static func run(_ run: CheckRun) {
        run.check("the apps' logo is relocker.svg's drawing: the same path, tile and colours") {
            let svg = try webFile("relocker.svg")
            try expectEqual(squeezed(try attribute("d", in: svg)), squeezed(RelockerMark.pathData), "the path")
            try expect(svg.contains("viewBox=\"0 0 \(Int(RelockerMark.side)) \(Int(RelockerMark.side))\""), "the drawing's square")
            try expect(svg.contains("rx=\"\(Int(RelockerMark.cornerRadius))\""), "the tile's corner radius")
            try expectEqual(gradientStops(in: svg).map(\.colour), RelockerMark.stops.map(\.colour), "the gradient's colours")
            try expectEqual(gradientStops(in: svg).map(\.location), RelockerMark.stops.map(\.location), "the gradient's stops")
        }

        run.check("the small logo is favicon.svg's: the same path, drawn 1.4 times larger") {
            let svg = try webFile("favicon.svg")
            try expectEqual(squeezed(try attribute("d", in: svg)), squeezed(RelockerMark.pathData), "the path")
            try expect(svg.contains("scale(\(RelockerMark.enlargement))"), "the enlargement")
        }

        run.check("Relocker OTP opens with its own icon: the logo its screens show is the same picture") {
            var catalog = URL(fileURLWithPath: "\(#filePath)")
            // Sources/RelockerChecks/LogoChecks.swift -> apps/apple
            for _ in 0..<4 { catalog.deleteLastPathComponent() }
            catalog.appendPathComponent("Authenticator/Assets.xcassets")
            let icon = try Data(contentsOf: catalog.appendingPathComponent("AppIcon.appiconset/icon-1024.png"))
            let logo = try Data(contentsOf: catalog.appendingPathComponent("Logo.imageset/icon-1024.png"))
            try expect(icon == logo, "copy AppIcon.appiconset/icon-1024.png over Logo.imageset/icon-1024.png")
        }

        run.check("a site's monogram is the same colour on every launch, whatever the case of its name") {
            // FNV-1a of the lowercased name, modulo the palette's twelve colours, worked out by hand.
            // Swift's own hashing changes with each launch, so a tile coloured by it would too.
            for (site, index) in [("github.com", 5), ("GitHub.com", 5), ("example.com", 2), ("fastmail.com", 3)] {
                try expectEqual(Monogram.paletteIndex(for: site), index, site)
            }
        }

        run.check("the logo's path reads whole: the gear filled, the keyhole cut out of it") {
            let drawing = RelockerMark().path(in: CGRect(x: 0, y: 0, width: RelockerMark.side, height: RelockerMark.side))
            // The outermost points the SVG names: x from 302 to 954, y from 294 to 950.
            let bounds = drawing.boundingRect
            try expect(abs(bounds.minX - 302) < 0.5 && abs(bounds.maxX - 954) < 0.5, "across: \(bounds)")
            try expect(abs(bounds.minY - 294) < 0.5 && abs(bounds.maxY - 950) < 0.5, "down: \(bounds)")
            for (inside, point) in [
                (true, CGPoint(x: 628, y: 400)), (true, CGPoint(x: 450, y: 627)), (true, CGPoint(x: 628, y: 860)),
                (false, CGPoint(x: 628, y: 557)), (false, CGPoint(x: 628, y: 700)), (false, CGPoint(x: 100, y: 100))
            ] {
                // Sample the filled pixels; Path.contains has reported the keyhole as filled in headless CI.
                for evenOdd in [true, false] {
                    let rule = evenOdd ? "even-odd" : "non-zero"
                    let filled = try rasterContains(drawing, at: point, evenOdd: evenOdd)
                    try expect(filled == inside,
                               "\(point) should be \(inside ? "filled" : "empty") with \(rule) fill")
                }
            }
            // The enlarged mark keeps its centre.
            let small = RelockerMark(enlarged: true).path(in: CGRect(x: 0, y: 0, width: RelockerMark.side, height: RelockerMark.side))
            try expect(abs(small.boundingRect.midX - bounds.midX) < 1 && small.boundingRect.width > bounds.width * 1.39, "the enlarged mark")
        }
    }

    private static func rasterContains(_ drawing: Path, at point: CGPoint, evenOdd: Bool) throws -> Bool {
        var pixel = [UInt8](repeating: 0, count: 1)
        return try pixel.withUnsafeMutableBytes { bytes in
            guard let context = CGContext(data: bytes.baseAddress, width: 1, height: 1,
                                          bitsPerComponent: 8, bytesPerRow: 1,
                                          space: CGColorSpaceCreateDeviceGray(),
                                          bitmapInfo: CGImageAlphaInfo.none.rawValue) else {
                throw CheckFailure(description: "could not create a bitmap for the logo")
            }
            context.setShouldAntialias(false)
            context.setFillColor(gray: 1, alpha: 1)
            context.translateBy(x: 0.5 - point.x, y: 0.5 - point.y)
            context.addPath(drawing.cgPath)
            context.drawPath(using: evenOdd ? .eoFill : .fill)
            context.flush()
            return bytes[0] > 127
        }
    }

    private static func webFile(_ name: String) throws -> String {
        // Sources/RelockerChecks/LogoChecks.swift -> the repository's root.
        var url = URL(fileURLWithPath: "\(#filePath)")
        for _ in 0..<6 { url.deleteLastPathComponent() }
        return try String(contentsOf: url.appendingPathComponent("apps/web/public/\(name)"), encoding: .utf8)
    }

    private static func attribute(_ name: String, in svg: String) throws -> String {
        guard let start = svg.range(of: " \(name)=\""), let end = svg[start.upperBound...].firstIndex(of: "\"") else {
            throw CheckFailure(description: "no \(name) attribute")
        }
        return String(svg[start.upperBound..<end])
    }

    private static func gradientStops(in svg: String) -> [(colour: UInt32, location: Double)] {
        svg.components(separatedBy: "<stop").dropFirst().map { stop in
            let colour = (try? attribute("stop-color", in: " " + stop)).flatMap { UInt32($0.dropFirst(), radix: 16) } ?? 0
            let location = (try? attribute("offset", in: " " + stop)).flatMap(Double.init) ?? 0
            return (colour, location)
        }
    }

    private static func squeezed(_ text: String) -> String {
        text.split(whereSeparator: \.isWhitespace).joined(separator: " ")
    }
}
