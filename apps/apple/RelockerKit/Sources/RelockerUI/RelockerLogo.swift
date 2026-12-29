import SwiftUI

/// Relocker's logo: a white gear with a keyhole, on a tile shading from blue to teal. It is the
/// drawing in `apps/web/public/relocker.svg`, number for number, so the apps and the web app
/// show the same mark at any size, with no image files. A check keeps the two the same.
public struct RelockerLogo: View {
    public var size: CGFloat

    public init(size: CGFloat = 64) {
        self.size = size
    }

    public var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: size * RelockerMark.cornerRadius / RelockerMark.side)
                .fill(RelockerMark.tile)
            // At 32 points and below the mark is drawn larger, as favicon.svg does for browser
            // tabs, so the keyhole stays open.
            RelockerMark(enlarged: size <= 32)
                .fill(.white, style: FillStyle(eoFill: true))
        }
        .frame(width: size, height: size)
        .accessibilityElement()
        .accessibilityLabel("Relocker")
    }
}

/// The gear and keyhole alone, fitted to the square it's given (centred if the space isn't square).
public struct RelockerMark: Shape {
    /// The drawing's square, and its tile's corner radius, in the SVG's units.
    public static let side: CGFloat = 1254
    public static let cornerRadius: CGFloat = 265

    /// The tile's gradient stops, as relocker.svg gives them: an sRGB colour and where it sits.
    public static let stops: [(colour: UInt32, location: Double)] = [
        (0x1849F0, 0), (0x1163F6, 0.24), (0x0482EF, 0.5), (0x019DD8, 0.75), (0x01B2AF, 0.9), (0x00B99B, 1)
    ]

    /// The tile's gradient, from top left to bottom right.
    public static let tile = LinearGradient(
        stops: stops.map { Gradient.Stop(color: hex($0.colour), location: $0.location) },
        startPoint: .topLeading,
        endPoint: .bottomTrailing
    )

    /// The path's `d` attribute in relocker.svg, as it is written there. The keyhole is the
    /// second shape, wound opposite the gear so it stays cut out under either fill rule.
    public static let pathData = """
        M599 337H656L692 294L763 320L767 374Q790 390 811 408L867 397L915 462
        L880 510Q889 535 896 561L954 583V668L896 690Q890 714 879 737L915 788
        L867 852L808 838Q789 855 767 869L763 923L692 950L656 908H599L563 950
        L492 923L489 869Q467 854 450 838L386 851L340 788L375 737Q366 714 360 691
        L302 668V583L359 562Q365 535 374 509L340 462L385 397L442 408
        Q463 389 489 373L492 320L563 294Z
        M582 624L548 757Q546 773 561 773H695Q710 773 708 757L673 624
        C697 609 711 585 711 557C711 511 674 474 628 474
        C582 474 545 511 545 557C545 584 559 608 582 624Z
        """

    /// How much larger the small-size mark is, about the centre: favicon.svg's `scale(1.4)`.
    public static let enlargement: CGFloat = 1.4

    /// The drawing in the SVG's own units.
    static let drawing: Path = SVGPath.parse(pathData)

    public var enlarged: Bool

    public init(enlarged: Bool = false) {
        self.enlarged = enlarged
    }

    public func path(in rect: CGRect) -> Path {
        let side = min(rect.width, rect.height)
        let scale = side / Self.side * (enlarged ? Self.enlargement : 1)
        // Scale about the drawing's centre, then put that centre on the rect's.
        let centre = Self.side / 2
        let transform = CGAffineTransform(translationX: rect.midX, y: rect.midY)
            .scaledBy(x: scale, y: scale)
            .translatedBy(x: -centre, y: -centre)
        return Self.drawing.applying(transform)
    }

    private static func hex(_ value: UInt32) -> Color {
        Color(
            .sRGB,
            red: Double((value >> 16) & 0xFF) / 255,
            green: Double((value >> 8) & 0xFF) / 255,
            blue: Double(value & 0xFF) / 255
        )
    }
}

/// Reads the absolute commands SVG paths are written with here: M, L, H, V, Q, C and Z.
/// Anything else stops the path where it is, which the logo check would catch.
enum SVGPath {
    static func parse(_ data: String) -> Path {
        var path = Path()
        var tokens = tokenize(data)[...]
        var command: Character = "M"
        var current = CGPoint.zero

        func number() -> CGFloat? {
            guard case let .number(value)? = tokens.first else { return nil }
            tokens.removeFirst()
            return value
        }
        func point() -> CGPoint? {
            guard let x = number(), let y = number() else { return nil }
            return CGPoint(x: x, y: y)
        }

        while !tokens.isEmpty {
            if case let .command(letter) = tokens.first! {
                command = letter
                tokens.removeFirst()
            }
            switch command {
            case "M":
                guard let to = point() else { return path }
                path.move(to: to)
                current = to
                // Pairs after a moveto are linetos.
                command = "L"
            case "L":
                guard let to = point() else { return path }
                path.addLine(to: to)
                current = to
            case "H":
                guard let x = number() else { return path }
                current = CGPoint(x: x, y: current.y)
                path.addLine(to: current)
            case "V":
                guard let y = number() else { return path }
                current = CGPoint(x: current.x, y: y)
                path.addLine(to: current)
            case "Q":
                guard let control = point(), let to = point() else { return path }
                path.addQuadCurve(to: to, control: control)
                current = to
            case "C":
                guard let first = point(), let second = point(), let to = point() else { return path }
                path.addCurve(to: to, control1: first, control2: second)
                current = to
            case "Z":
                path.closeSubpath()
                // The pen goes back to the subpath's start; the next command is an M here.
                if case .number? = tokens.first { return path }
            default:
                return path
            }
        }
        return path
    }

    enum Token: Equatable {
        case command(Character)
        case number(CGFloat)
    }

    /// Commands and numbers, in order. A minus sign starts a new number, as SVG allows.
    static func tokenize(_ data: String) -> [Token] {
        var tokens: [Token] = []
        var digits = ""
        func flush() {
            if let value = Double(digits) { tokens.append(.number(CGFloat(value))) }
            digits = ""
        }
        for character in data {
            if character == "-" {
                flush()
                digits = "-"
            } else if character.isASCII, character.isNumber || character == "." {
                digits.append(character)
            } else if character.isLetter {
                flush()
                tokens.append(.command(character))
            } else {
                flush()
            }
        }
        flush()
        return tokens
    }
}
