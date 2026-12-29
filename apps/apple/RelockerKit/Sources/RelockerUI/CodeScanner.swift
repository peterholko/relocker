#if os(iOS)
import AVFoundation
import SwiftUI
import VisionKit

/// VisionKit's live QR scanner, for the link code on the web app's Devices page and the Secret Key
/// on the Emergency Kit. Nothing is recorded; each code is handed over once.
@MainActor
enum CodeScanner {
    static var isSupported: Bool { DataScannerViewController.isSupported }
}

/// A sheet with the camera. `onCode` returns nil to accept a code (and close the sheet itself), or
/// why it isn't the right one, which is shown while scanning goes on.
struct CodeScannerSheet: View {
    let title: String
    let prompt: String
    let onCode: (String) -> String?
    @Environment(\.dismiss) private var dismiss
    @State private var problem: String?
    @State private var allowed: Bool?

    var body: some View {
        NavigationStack {
            Group {
                switch allowed {
                case .some(true):
                    ZStack(alignment: .bottom) {
                        CameraScanner { text in
                            problem = onCode(text)
                            return problem == nil
                        }
                            .ignoresSafeArea(edges: .bottom)
                        Text(problem ?? prompt)
                            .font(.callout)
                            .foregroundStyle(problem == nil ? Color.primary : Color.red)
                            .padding(12)
                            .background(.thinMaterial, in: RoundedRectangle(cornerRadius: 12))
                            .padding()
                    }
                case .some(false):
                    VStack(spacing: 16) {
                        Text("Camera access is off for Relocker. Turn it on in Settings, or go back and type it instead.")
                            .multilineTextAlignment(.center)
                        Button("Open Settings") {
                            if let url = URL(string: UIApplication.openSettingsURLString) { UIApplication.shared.open(url) }
                        }
                    }
                    .padding(24)
                case .none:
                    ProgressView()
                }
            }
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
            }
        }
        .task { allowed = await Self.cameraAllowed() }
    }

    @MainActor
    private static func cameraAllowed() async -> Bool {
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized:
            return DataScannerViewController.isAvailable
        case .notDetermined:
            return await AVCaptureDevice.requestAccess(for: .video) && DataScannerViewController.isAvailable
        default:
            return false
        }
    }
}

private struct CameraScanner: UIViewControllerRepresentable {
    /// True when the code was the right one. Nothing after it is passed on.
    let onCode: (String) -> Bool

    func makeUIViewController(context: Context) -> DataScannerViewController {
        let scanner = DataScannerViewController(
            recognizedDataTypes: [.barcode(symbologies: [.qr])],
            qualityLevel: .balanced,
            recognizesMultipleItems: false,
            isHighFrameRateTrackingEnabled: false,
            isPinchToZoomEnabled: true,
            isGuidanceEnabled: true,
            isHighlightingEnabled: true
        )
        scanner.delegate = context.coordinator
        return scanner
    }

    func updateUIViewController(_ scanner: DataScannerViewController, context: Context) {
        context.coordinator.onCode = onCode
        if !scanner.isScanning { try? scanner.startScanning() }
    }

    static func dismantleUIViewController(_ scanner: DataScannerViewController, coordinator: Coordinator) {
        scanner.stopScanning()
    }

    func makeCoordinator() -> Coordinator { Coordinator(onCode: onCode) }

    final class Coordinator: NSObject, DataScannerViewControllerDelegate {
        var onCode: (String) -> Bool
        /// The camera reports a code again when it loses and regains it, which can happen before
        /// the sheet is gone. A code that was accepted is acted on once.
        private var accepted = false

        init(onCode: @escaping (String) -> Bool) {
            self.onCode = onCode
        }

        func dataScanner(_ scanner: DataScannerViewController, didAdd addedItems: [RecognizedItem], allItems: [RecognizedItem]) {
            guard !accepted else { return }
            for item in addedItems {
                if case let .barcode(barcode) = item, let payload = barcode.payloadStringValue {
                    accepted = onCode(payload)
                    return
                }
            }
        }
    }
}
#endif
