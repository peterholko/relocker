import AVFoundation
import AuthenticatorCore
import RelockerCore
import SwiftUI
import VisionKit

struct AddAccountView: View {
    @ObservedObject var model: AuthenticatorModel
    @Environment(\.dismiss) private var dismiss

    private enum Step: Equatable {
        case choose
        case scan
        case manual
        /// Already saved: the code shows only once the account is safely in the list.
        case added(OTPAccount)
    }

    @State private var step = Step.choose
    @State private var error: String?
    @State private var cameraDenied = false

    var body: some View {
        NavigationStack {
            Group {
                switch step {
                case .choose:
                    chooser
                case .scan:
                    scanner
                case .manual:
                    ManualEntry(model: model, saved: { step = .added($0) })
                case let .added(account):
                    AddedAccount(model: model, account: account, done: { dismiss() })
                }
            }
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                // Once saved, there's nothing to cancel.
                if !isAdded {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Cancel") { dismiss() }
                    }
                }
                if step == .scan || step == .manual {
                    ToolbarItem(placement: .topBarLeading) {
                        Button("Back") {
                            error = nil
                            step = .choose
                        }
                    }
                }
            }
        }
    }

    private var isAdded: Bool {
        if case .added = step { return true }
        return false
    }

    private var title: String {
        switch step {
        case .choose: "Add Account"
        case .scan: "Scan Setup Code"
        case .manual: "Enter Setup Key"
        case .added: "Account Added"
        }
    }

    private var chooser: some View {
        Form {
            Section {
                if QRScanner.isSupported {
                    Button {
                        Task { await startScanning() }
                    } label: {
                        Label("Scan a QR code", systemImage: "qrcode.viewfinder")
                    }
                }
                PasteButton(payloadType: String.self) { strings in
                    guard let text = strings.first else { return }
                    Task { @MainActor in read(text) }
                }
                .labelStyle(.titleAndIcon)
                Button {
                    step = .manual
                } label: {
                    Label("Type a setup key", systemImage: "keyboard")
                }
            } footer: {
                if QRScanner.isSupported {
                    Text("Scan the QR code the site shows when you turn on two-step sign-in, or paste its otpauth:// setup link. If the QR code is on this iPhone's screen, use the setup key printed next to it.")
                } else {
                    Text("This device has no camera for scanning, so paste the site's otpauth:// setup link or type its setup key.")
                }
            }
            if cameraDenied {
                Section {
                    Text("Camera access is off for this app. Turn it on in Settings, or type the setup key instead.")
                    Button("Open Settings") {
                        if let url = URL(string: UIApplication.openSettingsURLString) { UIApplication.shared.open(url) }
                    }
                }
            }
            if let error {
                Section { Text(error).foregroundStyle(.red) }
            }
        }
    }

    private var scanner: some View {
        ZStack(alignment: .bottom) {
            QRScanner { payload in read(payload) }
                .ignoresSafeArea(edges: .bottom)
            Text(error ?? "Point the camera at the site's setup QR code.")
                .font(.callout)
                .foregroundStyle(error == nil ? Color.primary : Color.red)
                .padding(12)
                .background(.thinMaterial, in: RoundedRectangle(cornerRadius: 12))
                .padding()
        }
    }

    private func startScanning() async {
        error = nil
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized:
            break
        case .notDetermined:
            guard await AVCaptureDevice.requestAccess(for: .video) else {
                cameraDenied = true
                return
            }
        default:
            cameraDenied = true
            return
        }
        guard QRScanner.isAvailable else {
            cameraDenied = true
            return
        }
        cameraDenied = false
        step = .scan
    }

    /// Saves a scanned or pasted account at once, before its code is shown: a site accepts the
    /// code as soon as it's typed, so an account that was only previewed would be lost for good.
    private func read(_ text: String) {
        do {
            var account = try OTPAccount.parse(setupLink: text)
            if account.title.isEmpty { account.issuer = "New account" }
            step = .added(try model.add(account))
            error = nil
        } catch {
            self.error = error.localizedDescription
        }
    }
}

/// A just-saved account: its live code for finishing the site's setup, and its names and group,
/// which can still be changed. Leaving without Done keeps it as scanned.
private struct AddedAccount: View {
    @ObservedObject var model: AuthenticatorModel
    let account: OTPAccount
    let done: () -> Void
    @State private var issuer = ""
    @State private var name = ""
    @State private var group: String?
    @State private var error: String?

    var body: some View {
        Form {
            Section {
                AccountRow(account: account)
                if account.algorithm != .sha1 || account.digits != 6 || account.period != 30 {
                    LabeledContent("Settings", value: "\(account.digits) digits, every \(account.period) s, \(account.algorithm.rawValue)")
                }
            } header: {
                Label("Saved", systemImage: "checkmark.circle.fill")
                    .foregroundStyle(.green)
            } footer: {
                Text("Type this code where the site asks for it to finish turning on two-step sign-in.")
            }
            Section("Name") {
                TextField("Service, such as GitHub", text: $issuer)
                TextField("Account, such as your email", text: $name)
                    .textInputAutocapitalization(.never)
            }
            if !model.state.groups.isEmpty {
                Section { GroupPicker(groups: model.state.groups, group: $group) }
            }
            if let error {
                Section { Text(error).foregroundStyle(.red) }
            }
        }
        .autocorrectionDisabled()
        .toolbar {
            ToolbarItem(placement: .confirmationAction) {
                Button("Done", action: finish)
            }
        }
        .onAppear {
            issuer = account.issuer
            name = account.name
            group = account.group
        }
    }

    private func finish() {
        let newIssuer = issuer.trimmingCharacters(in: .whitespacesAndNewlines)
        let newName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard newIssuer != account.issuer || newName != account.name || group != account.group else { return done() }
        do {
            try model.edit(account, issuer: newIssuer, name: newName, group: group)
            done()
        } catch {
            self.error = error.localizedDescription
        }
    }
}

private struct ManualEntry: View {
    @ObservedObject var model: AuthenticatorModel
    let saved: (OTPAccount) -> Void
    @State private var issuer = ""
    @State private var name = ""
    @State private var setupKey = ""
    @State private var algorithm = OTPAlgorithm.sha1
    @State private var digits = 6
    @State private var period = 30
    @State private var error: String?

    var body: some View {
        Form {
            Section("Name") {
                TextField("Service, such as GitHub", text: $issuer)
                TextField("Account, such as your email", text: $name)
                    .textInputAutocapitalization(.never)
            }
            Section {
                TextField("Setup key", text: $setupKey, axis: .vertical)
                    .font(.body.monospaced())
                    .textInputAutocapitalization(.characters)
            } header: {
                Text("Setup key")
            } footer: {
                Text("Sites show it next to the QR code, often labelled \"Can't scan?\". Spaces don't matter.")
            }
            Section {
                DisclosureGroup("Code settings") {
                    Picker("Digits", selection: $digits) {
                        ForEach(OTPAccount.digitRange, id: \.self) { Text("\($0)").tag($0) }
                    }
                    Picker("Changes every", selection: $period) {
                        ForEach([30, 60, 15, 90, 120], id: \.self) { Text("\($0) seconds").tag($0) }
                    }
                    Picker("Algorithm", selection: $algorithm) {
                        ForEach(OTPAlgorithm.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                    }
                }
            } footer: {
                Text("Leave these alone unless the site says otherwise: almost every site uses 6 digits every 30 seconds with SHA1.")
            }
            if let error {
                Section { Text(error).foregroundStyle(.red) }
            }
            Section {
                Button("Save Account", action: save)
                    .disabled(setupKey.trimmingCharacters(in: .whitespaces).isEmpty
                        || (issuer.trimmingCharacters(in: .whitespaces).isEmpty && name.trimmingCharacters(in: .whitespaces).isEmpty))
            }
        }
        .autocorrectionDisabled()
    }

    private func save() {
        do {
            let text = setupKey.trimmingCharacters(in: .whitespacesAndNewlines)
            var account: OTPAccount
            if text.lowercased().hasPrefix("otpauth") {
                account = try OTPAccount.parse(setupLink: text)
                if !issuer.isEmpty { account.issuer = issuer.trimmingCharacters(in: .whitespacesAndNewlines) }
                if !name.isEmpty { account.name = name.trimmingCharacters(in: .whitespacesAndNewlines) }
            } else {
                account = try OTPAccount.manual(issuer: issuer, name: name, setupKey: text, algorithm: algorithm, digits: digits, period: period)
            }
            saved(try model.add(account))
        } catch {
            self.error = error.localizedDescription
        }
    }
}

/// VisionKit's live QR scanner. It reports each new code once; the parent decides what to do with it.
struct QRScanner: UIViewControllerRepresentable {
    let onCode: (String) -> Void

    static var isSupported: Bool { DataScannerViewController.isSupported }
    static var isAvailable: Bool { DataScannerViewController.isAvailable }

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
        var onCode: (String) -> Void

        init(onCode: @escaping (String) -> Void) {
            self.onCode = onCode
        }

        func dataScanner(_ scanner: DataScannerViewController, didAdd addedItems: [RecognizedItem], allItems: [RecognizedItem]) {
            for item in addedItems {
                if case let .barcode(barcode) = item, let payload = barcode.payloadStringValue {
                    onCode(payload)
                    return
                }
            }
        }
    }
}
