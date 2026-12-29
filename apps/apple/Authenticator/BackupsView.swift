import AuthenticatorCore
import RelockerCore
import SwiftUI
import UIKit
import UniformTypeIdentifiers

struct BackupsView: View {
    @ObservedObject var model: AuthenticatorModel
    @Environment(\.dismiss) private var dismiss
    @State private var showingKey = false
    @State private var replacing = false
    @State private var exportFile: BackupFile?
    @State private var exportFilename = ""
    @State private var splitParts: [ExportPart] = []
    @State private var exportingSplit = false
    @State private var importing = false
    @State private var restoreData: RestoreData?
    @State private var error: String?

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    LabeledContent("Accounts", value: "\(model.state.accounts.count)")
                    LabeledContent("Last backup", value: model.state.lastBackup?.formatted(date: .abbreviated, time: .shortened) ?? "Never")
                        .accessibilityIdentifier("lastBackup")
                    if model.state.changedSinceBackup, model.state.lastBackup != nil, !model.state.accounts.isEmpty {
                        Label("Accounts changed since then.", systemImage: "exclamationmark.triangle.fill")
                            .foregroundStyle(.orange)
                    }
                } footer: {
                    Text("Your accounts live only on this iPhone and aren't in iCloud or device backups. An encrypted backup file, opened with your backup key, is the way to get them onto a new iPhone.")
                }

                Section {
                    if model.backupKey == nil {
                        Button("Create Backup Key") {
                            do {
                                try model.createBackupKey()
                                showingKey = true
                            } catch {
                                self.error = error.localizedDescription
                            }
                        }
                    } else if !model.state.backupKeyConfirmed {
                        Label("Your backup key isn't confirmed yet.", systemImage: "exclamationmark.circle")
                            .foregroundStyle(.orange)
                        Button("Write Down and Confirm Key") { showingKey = true }
                    } else {
                        Button("Show Backup Key") {
                            Task {
                                if await model.confirmOwner(reason: "Show your backup key.") { showingKey = true }
                            }
                        }
                        .disabled(model.confirming)
                        Button("Replace Backup Key", role: .destructive) { replacing = true }
                            .disabled(model.confirming)
                    }
                } header: {
                    Text("Backup key")
                } footer: {
                    Text("Write it on paper or print it, and keep it apart from the backup files. Don't keep it in Relocker: you'd need these codes to reach it.")
                }

                Section {
                    if let next = splitParts.first {
                        Label(
                            "Saving backup part \(next.index) of \(next.total). Save every part before this backup is complete.",
                            systemImage: "doc.on.doc"
                        )
                        .foregroundStyle(.orange)
                        Button("Save Part \(next.index) of \(next.total)", systemImage: "square.and.arrow.up") {
                            exportingSplit = true
                        }
                        Button("Cancel Multi-Part Export", role: .destructive) {
                            splitParts = []
                            exportingSplit = false
                        }
                    } else {
                        Button("Export Encrypted Backup", systemImage: "square.and.arrow.up") {
                            Task { await export() }
                        }
                        .disabled(!model.canExport || model.confirming)
                    }
                    Button("Restore from a Backup", systemImage: "square.and.arrow.down") { importing = true }
                } footer: {
                    Text(
                        model.state.accounts.count > BackupArchive.maxAccounts
                            ? "Your \(model.state.accounts.count) accounts exceed the single-file restore limit (\(BackupArchive.maxAccounts)), so export splits them into multiple restorable .rlauth files. Restore every part on a new iPhone."
                            : "Save the file to iCloud Drive, a USB drive or your Mac. It's encrypted, so it's safe anywhere, but useless without the backup key. Export again after adding accounts."
                    )
                }

                if let error {
                    Section { Text(error).foregroundStyle(.red) }
                }

                Section("This build") {
                    if let build = BuildStamp.current {
                        LabeledContent("Version", value: build.label)
                        if let built = build.built {
                            LabeledContent("Built", value: built.formatted(date: .abbreviated, time: .shortened))
                        }
                    }
                    if let expiry = BuildExpiry.date {
                        LabeledContent("Stops opening", value: expiry.formatted(date: .abbreviated, time: .omitted))
                            .foregroundStyle(BuildExpiry.isSoon ? .orange : .primary)
                    }
                }
            }
            .navigationTitle("Backups")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
            .sheet(isPresented: $showingKey) {
                BackupKeyView(model: model)
            }
            .sheet(item: $restoreData) { item in
                RestoreView(model: model, data: item.data)
            }
            .fileExporter(
                isPresented: Binding(get: { exportFile != nil }, set: { if !$0 { exportFile = nil } }),
                document: exportFile,
                contentType: .authenticatorBackup,
                defaultFilename: exportFilename.isEmpty ? Self.backupFilename() : exportFilename
            ) { result in
                switch result {
                case .success:
                    model.markBackedUp()
                    error = nil
                case let .failure(failure):
                    error = failure.localizedDescription
                }
                exportFile = nil
            }
            .fileExporter(
                isPresented: $exportingSplit,
                document: splitParts.first?.file,
                contentType: .authenticatorBackup,
                defaultFilename: splitParts.first?.filename ?? Self.backupFilename()
            ) { result in
                switch result {
                case .success:
                    if !splitParts.isEmpty { splitParts.removeFirst() }
                    error = nil
                    if splitParts.isEmpty {
                        model.markBackedUp()
                    } else {
                        DispatchQueue.main.async { exportingSplit = true }
                    }
                case let .failure(failure):
                    error = failure.localizedDescription
                }
            }
            .fileImporter(isPresented: $importing, allowedContentTypes: [.authenticatorBackup, .json, .data]) { result in
                switch result {
                case let .success(url):
                    load(url)
                case let .failure(failure):
                    error = failure.localizedDescription
                }
            }
            .confirmationDialog("Replace your backup key?", isPresented: $replacing, titleVisibility: .visible) {
                Button("Replace Key", role: .destructive) {
                    Task {
                        do {
                            if try await model.replaceBackupKey() { showingKey = true }
                        } catch {
                            self.error = error.localizedDescription
                        }
                    }
                }
            } message: {
                Text("Do this if the key may have been seen. Backups you already made still need the old key, and exports pause until you confirm the new one.")
            }
        }
    }

    /// "Relocker OTP 2026-11-29 0857.rlauth" (or "(part 1 of 2)" when split): the time keeps a
    /// second backup on the same day from replacing the first.
    static func backupFilename(now: Date = Date(), part: Int? = nil, total: Int = 1) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "yyyy-MM-dd HHmm"
        let suffix = part.map { " part \($0) of \(total)" } ?? ""
        return "Relocker OTP \(formatter.string(from: now))\(suffix).\(BackupArchive.fileExtension)"
    }

    /// Asks for Face ID, then hands the file, or the first of several, to the system's file picker.
    private func export() async {
        do {
            guard let parts = try await model.exportBackupParts() else { return }
            let stamp = Date()
            error = nil
            if parts.count == 1, let single = parts.first {
                exportFilename = Self.backupFilename(now: stamp)
                exportFile = BackupFile(data: single)
            } else {
                splitParts = parts.enumerated().map { offset, data in
                    ExportPart(
                        index: offset + 1,
                        total: parts.count,
                        filename: Self.backupFilename(now: stamp, part: offset + 1, total: parts.count),
                        file: BackupFile(data: data)
                    )
                }
                exportingSplit = !splitParts.isEmpty
            }
        } catch {
            self.error = error.localizedDescription
        }
    }

    private func load(_ url: URL) {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        do {
            let size = try url.resourceValues(forKeys: [.fileSizeKey]).fileSize ?? 0
            guard size <= BackupArchive.maxBytes else {
                throw AuthenticatorError.invalidBackup("That file is too large to be a backup.")
            }
            let data = try Data(contentsOf: url)
            _ = try BackupArchive.header(data)
            restoreData = RestoreData(data: data)
            error = nil
        } catch {
            self.error = error.localizedDescription
        }
    }
}

private struct ExportPart {
    let index: Int
    let total: Int
    let filename: String
    let file: BackupFile
}

private struct RestoreData: Identifiable {
    let id = UUID()
    let data: Data
}

/// Shows the backup key once it's made (and later, after Face ID), and asks for it back.
struct BackupKeyView: View {
    @ObservedObject var model: AuthenticatorModel
    @Environment(\.dismiss) private var dismiss
    @State private var typed = ""
    @State private var error: String?

    var body: some View {
        NavigationStack {
            Form {
                if let key = model.backupKey {
                    Section {
                        Text(Self.lines(key.text))
                            .font(.system(.body, design: .monospaced).weight(.semibold))
                            .textSelection(.disabled)
                            .frame(maxWidth: .infinity, alignment: .center)
                            .padding(.vertical, 6)
                        Button("Print", systemImage: "printer") { Self.print(key) }
                    } header: {
                        Text("Your backup key")
                    } footer: {
                        Text("Copy it exactly onto paper, or print it. Keep it somewhere safe and separate from your backup files.")
                    }

                    if !model.state.backupKeyConfirmed {
                        Section {
                            TextField("RLAB-…", text: $typed, axis: .vertical)
                                .accessibilityIdentifier("backupKeyField")
                                .font(.body.monospaced())
                                .textInputAutocapitalization(.characters)
                                .autocorrectionDisabled()
                            Button("Confirm") {
                                do {
                                    try model.confirmBackupKey(typed)
                                    model.show("Backup key confirmed")
                                    dismiss()
                                } catch {
                                    self.error = error.localizedDescription
                                }
                            }
                            .disabled(typed.trimmingCharacters(in: .whitespaces).isEmpty)
                        } header: {
                            Text("Type it back from your copy")
                        } footer: {
                            Text("This proves your copy is readable. Exports start once it matches.")
                        }
                    }
                    if let error {
                        Section { Text(error).foregroundStyle(.red) }
                    }
                }
            }
            .navigationTitle("Backup Key")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
        }
    }

    /// Four groups of five per line.
    static func lines(_ text: String) -> String {
        let groups = text.split(separator: "-").map(String.init)
        return stride(from: 0, to: groups.count, by: 4)
            .map { groups[$0..<min($0 + 4, groups.count)].joined(separator: "-") }
            .joined(separator: "-\n")
    }

    static func print(_ key: BackupKey) {
        let html = """
        <html><body style="font-family: -apple-system, Helvetica; padding: 36px; color: #17283f">
        <h1 style="font-size: 22px">Relocker OTP backup key</h1>
        <p>Made \(Date().formatted(date: .long, time: .omitted)). It opens the encrypted backups (.rlauth files) this app exports.</p>
        <p style="font-family: Menlo, Courier, monospace; font-size: 17px; font-weight: 600; line-height: 1.7; border: 2px solid #1765ce; border-radius: 8px; padding: 14px">\(lines(key.text).replacingOccurrences(of: "\n", with: "<br>"))</p>
        <p>To restore on a new iPhone: install Relocker OTP, open Backups, choose Restore from a Backup, pick the latest .rlauth file and type this key.</p>
        <p>Keep this page apart from the backup files, and not in Relocker itself.</p>
        </body></html>
        """
        let controller = UIPrintInteractionController.shared
        let info = UIPrintInfo(dictionary: nil)
        info.jobName = "Relocker OTP backup key"
        info.outputType = .general
        controller.printInfo = info
        controller.printFormatter = UIMarkupTextPrintFormatter(markupText: html)
        controller.present(animated: true)
    }
}

/// Opens a backup (with this app's own key when it matches, or a typed one), previews it and
/// adds the missing accounts.
struct RestoreView: View {
    @ObservedObject var model: AuthenticatorModel
    let data: Data
    @Environment(\.dismiss) private var dismiss
    @State private var typedKey = ""
    @State private var opened: (accounts: [OTPAccount], key: BackupKey)?
    @State private var result: (added: Int, skipped: Int)?
    @State private var error: String?

    private var header: BackupArchive.Header? { try? BackupArchive.header(data) }

    var body: some View {
        NavigationStack {
            Form {
                if let header {
                    Section {
                        LabeledContent("Made", value: header.created.formatted(date: .abbreviated, time: .shortened))
                    }
                }
                if let result {
                    Section {
                        Label("Restored \(result.added) account\(result.added == 1 ? "" : "s").", systemImage: "checkmark.circle.fill")
                            .foregroundStyle(.green)
                        if result.skipped > 0 {
                            Text("\(result.skipped) already here, so skipped.").foregroundStyle(.secondary)
                        }
                    }
                } else if let opened {
                    let fresh = opened.accounts.filter { account in !model.state.accounts.contains { $0.makesSameCodes(as: account) } }
                    Section {
                        ForEach(opened.accounts) { account in
                            let present = !fresh.contains(account)
                            HStack {
                                VStack(alignment: .leading) {
                                    Text(account.title)
                                    let detail = [account.subtitle, account.group ?? ""].filter { !$0.isEmpty }.joined(separator: " · ")
                                    if !detail.isEmpty {
                                        Text(detail).font(.caption).foregroundStyle(.secondary)
                                    }
                                }
                                Spacer()
                                if present {
                                    Text("Already here").font(.caption).foregroundStyle(.secondary)
                                }
                            }
                        }
                    } header: {
                        Text("\(opened.accounts.count) account\(opened.accounts.count == 1 ? "" : "s") in this backup")
                    }
                    Section {
                        Button(fresh.isEmpty ? "Nothing to Restore" : "Restore \(fresh.count) Account\(fresh.count == 1 ? "" : "s")") {
                            do {
                                result = try model.restore(opened.accounts, key: opened.key)
                            } catch {
                                self.error = error.localizedDescription
                            }
                        }
                        .disabled(fresh.isEmpty)
                    } footer: {
                        Text("Accounts already here are left as they are.")
                    }
                } else {
                    Section {
                        TextField("RLAB-…", text: $typedKey, axis: .vertical)
                            .accessibilityIdentifier("restoreKeyField")
                            .font(.body.monospaced())
                            .textInputAutocapitalization(.characters)
                            .autocorrectionDisabled()
                        Button("Open Backup") { open(with: typedKey) }
                            .disabled(typedKey.trimmingCharacters(in: .whitespaces).isEmpty)
                    } header: {
                        Text("Backup key")
                    } footer: {
                        Text(model.backupKey == nil
                            ? "Type the backup key you wrote down. It becomes this app's key for future backups too."
                            : "This backup was made with a different key. Type the key it was made with.")
                    }
                }
                if let error {
                    Section { Text(error).foregroundStyle(.red) }
                }
            }
            .navigationTitle("Restore")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button(result == nil ? "Cancel" : "Done") { dismiss() }
                }
            }
            .onAppear {
                if let header, let key = model.ownKey(for: header) { open(key) }
            }
        }
    }

    private func open(with text: String) {
        do {
            open(try BackupKey(text: text))
        } catch {
            self.error = error.localizedDescription
        }
    }

    private func open(_ key: BackupKey) {
        do {
            opened = (try BackupArchive.open(data, key: key), key)
            error = nil
        } catch {
            self.error = error.localizedDescription
        }
    }
}
