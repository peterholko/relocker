import SwiftUI

/// An item's tile in the lists: the first letter of its title on a colour chosen by its site.
/// Drawn here, never fetched: a site's own icon would tell the site, and anyone watching the
/// network, which sites are in the vault.
public struct Monogram: View {
    let title: String
    let site: String
    let size: CGFloat

    public init(title: String, site: String, size: CGFloat) {
        self.title = title
        self.site = site
        self.size = size
    }

    /// Dark enough under white letters, and far enough apart to tell neighbours in a list apart.
    static let palette: [UInt32] = [
        0x1D4ED8, // blue
        0x6D28D9, // violet
        0xBE185D, // pink
        0xB91C1C, // red
        0xC2410C, // orange
        0xA16207, // amber
        0x15803D, // green
        0x0F766E, // teal
        0x0E7490, // cyan
        0x4338CA, // indigo
        0x7E22CE, // purple
        0x475569  // slate
    ]

    /// The palette entry for a site: the same on every launch and every Mac, since it hashes the
    /// site's name itself (FNV-1a) rather than using Swift's per-launch hashing. Case doesn't count.
    public static func paletteIndex(for site: String) -> Int {
        var hash: UInt32 = 0x811C_9DC5
        for byte in site.lowercased().utf8 {
            hash ^= UInt32(byte)
            hash = hash &* 0x0100_0193
        }
        return Int(hash % UInt32(palette.count))
    }

    /// The title's first letter or digit, as a capital; a symbol stands in when there's none.
    static func letter(of title: String) -> String? {
        title.first { $0.isLetter || $0.isNumber }.map { String($0).uppercased() }
    }

    public var body: some View {
        let rgb = Self.palette[Self.paletteIndex(for: site)]
        let colour = Color(
            red: Double(rgb >> 16 & 0xFF) / 255, green: Double(rgb >> 8 & 0xFF) / 255, blue: Double(rgb & 0xFF) / 255
        )
        ZStack {
            RoundedRectangle(cornerRadius: size * 0.24, style: .continuous)
                .fill(colour.gradient)
            if let letter = Self.letter(of: title) {
                Text(letter)
                    .font(.system(size: size * 0.5, weight: .semibold, design: .rounded))
            } else {
                Image(systemName: "key.fill").font(.system(size: size * 0.42, weight: .semibold))
            }
        }
        .foregroundStyle(.white)
        .frame(width: size, height: size)
        .accessibilityHidden(true)
    }
}
