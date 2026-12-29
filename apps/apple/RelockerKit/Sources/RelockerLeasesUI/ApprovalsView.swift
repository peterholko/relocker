#if os(iOS)
import RelockerCore
import RelockerLeases
import SwiftUI
import UIKit

/// Approving leases for the owner's Mac: setting up the key, showing it for the Mac to enroll,
/// and reading, showing and approving a request.
public struct ApprovalsView: View {
    @ObservedObject var model: LeaseApprovalsModel
    @Environment(\.dismiss) private var dismiss

    public init(model: LeaseApprovalsModel) {
        self.model = model
    }

    private enum Step {
        case start
        case review(LeaseReview)
        /// Signed and recorded: the approval line is ready to copy back.
        case approved(LeaseReview, line: String)
    }

    @State private var step = Step.start
    /// Kept here, so that going back from a pasted request finds the place to paste still open.
    @State private var pasting = false

    public var body: some View {
        NavigationStack {
            Group {
                switch model.key {
                case .notLoaded:
                    Color.clear
                case .missing:
                    SetUpApprovals(model: model)
                case let .unavailable(message):
                    Form {
                        Section { Text(message).foregroundStyle(.red) }
                    }
                case let .ready(approver):
                    switch step {
                    case .start:
                        ApprovalsStart(model: model, approver: approver, pasting: $pasting, opened: { step = .review($0) })
                    case let .review(review):
                        LeaseRequestView(
                            model: model, review: review,
                            approved: { step = .approved(review, line: $0) },
                            declined: { step = .start }
                        )
                    case let .approved(review, line):
                        ApprovedLeaseView(review: review, line: line)
                    }
                }
            }
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                if isReviewing {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Cancel") { step = .start }
                    }
                } else {
                    ToolbarItem(placement: .confirmationAction) {
                        Button("Done") { dismiss() }
                    }
                }
            }
        }
        .task { model.load() }
    }

    private var isReviewing: Bool {
        if case .ready = model.key, case .review = step { return true }
        return false
    }

    private var title: String {
        guard case .ready = model.key else { return "Approve Leases" }
        switch step {
        case .start: return "Approve Leases"
        case .review: return "Lease Request"
        case .approved: return "Approved"
        }
    }
}

private struct SetUpApprovals: View {
    @ObservedObject var model: LeaseApprovalsModel
    @State private var error: String?

    var body: some View {
        Form {
            Section {
                VStack(alignment: .leading, spacing: 10) {
                    Text("Approve leases for a Mac").font(.headline)
                    Text("A lease lets the agents on your Mac work in the repositories and on the servers it names, until it ends. Once this is set up, you can approve or renew a lease from this iPhone while you're away from the Mac.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                    Text("Setting up makes a key inside this iPhone's Secure Enclave. The key never leaves this iPhone, and it signs only after Face ID. Once a face is added to Face ID it no longer signs, and it doesn't move to a new iPhone.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                    Button("Set Up") {
                        do {
                            try model.setUp()
                            error = nil
                        } catch {
                            self.error = error.localizedDescription
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .padding(.top, 4)
                }
                .padding(.vertical, 8)
            } footer: {
                Text("After that, you enroll this iPhone at the Mac, by typing a fingerprint there. If the Mac still lists an earlier key from this iPhone, remove it there first with relocker phone rm. The key lasts as long as this iPhone's link to your vault: link the iPhone again, and you set this up again.")
            }
            if let error {
                Section { Text(error).foregroundStyle(.red) }
            }
        }
    }
}

/// Enrolling at the Mac, through the owner's server. Copy and paste is the way round it.
private struct ApprovalsStart: View {
    @ObservedObject var model: LeaseApprovalsModel
    let approver: LeaseApprover
    @Binding var pasting: Bool
    let opened: (LeaseReview) -> Void
    @State private var typed = ""
    @State private var error: String?
    @State private var removing = false

    var body: some View {
        Form {
            if let fingerprint = model.offerFingerprint {
                enroll(fingerprint)
                requests
                Section {
                    Button(pasting ? "Hide Copy and Paste" : "Copy and Paste Instead", systemImage: "doc.on.clipboard") { pasting.toggle() }
                } footer: {
                    Text("For when your server can't be reached, or doesn't carry lease requests.")
                }
            }
            if pasting || model.offerFingerprint == nil {
                // Until this key has approved something, enrolling it at the Mac is the next thing to do.
                if model.lastLeaseApproved == nil { key }
                request
                if let error {
                    Section { Text(error).foregroundStyle(.red) }
                }
                if model.lastLeaseApproved != nil { key }
            }
            Section {
                Button("Remove Key", role: .destructive) { removing = true }
            }
        }
        // A pasted request fills the screen's width many times over. Scrolling puts the keyboard away.
        .scrollDismissesKeyboard(.immediately)
        // Straight after Set Up, enrolling is all there is to do.
        .task { if model.lastLeaseApproved == nil, model.offering == .none { await model.offerKeys() } }
        .confirmationDialog("Remove this iPhone's approval key?", isPresented: $removing, titleVisibility: .visible) {
            Button("Remove Key", role: .destructive) {
                do {
                    try model.remove()
                } catch {
                    self.error = error.localizedDescription
                    pasting = true
                }
            }
        } message: {
            Text("Leases can then no longer be approved from this iPhone until it is enrolled again at the Mac. On the Mac, `relocker phone rm` removes its copy of the key.")
        }
    }

    // MARK: Through the server

    @ViewBuilder private func enroll(_ fingerprint: String) -> some View {
        Section {
            switch model.offering {
            case .none:
                Button("Enroll at Your Mac", systemImage: "desktopcomputer") { Task { await model.offerKeys() } }
            case .sending:
                HStack(spacing: 10) {
                    ProgressView()
                    Text("Sending this iPhone's public keys to your server…")
                }
            case let .waiting(until):
                TimelineView(.periodic(from: .now, by: 15)) { context in
                    if context.date < until {
                        VStack(alignment: .leading, spacing: 10) {
                            Text("1. On your Mac, run `relocker phone add`.")
                            Text("2. When it asks, type this fingerprint:")
                            Text(fingerprint)
                                .font(.title3.monospaced().weight(.semibold))
                                .minimumScaleFactor(0.6)
                                .lineLimit(1)
                                .accessibilityLabel(Self.spelled(fingerprint))
                                .accessibilityIdentifier("offerFingerprint")
                            Text("Ready until \(until.formatted(date: .omitted, time: .shortened)).")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        .padding(.vertical, 4)
                    } else {
                        Button("Enroll at Your Mac", systemImage: "desktopcomputer") { Task { await model.offerKeys() } }
                    }
                }
            case let .failed(failure):
                Text(failure.localizedDescription).foregroundStyle(.red)
                Button("Try Again") { Task { await model.offerKeys() } }
            }
        } header: {
            Text(model.lastLeaseApproved == nil ? "Enroll this iPhone" : "Enroll again")
        } footer: {
            Text("Read the fingerprint from this screen, and nowhere else. It's how your Mac knows the keys are this iPhone's and not someone else's.")
        }
    }

    private var requests: some View {
        Section {
            if let last = model.lastLeaseApproved {
                LabeledContent("Last approved", value: last.formatted(date: .abbreviated, time: .shortened))
            }
            Button("Check for a Request", systemImage: "arrow.clockwise") { Task { await model.checkNow() } }
                .disabled(model.checked == .asking)
            switch model.checked {
            case .notYet: EmptyView()
            case .asking: Text("Asking your server…").foregroundStyle(.secondary)
            case .nothingWaiting: Text("No request is waiting.").foregroundStyle(.secondary)
            case let .failed(why): Text(why.localizedDescription).foregroundStyle(.red)
            }
        } header: {
            Text("Requests")
        } footer: {
            Text("Once enrolled, a request from your Mac shows by itself when you open Relocker. It waits for 10 minutes.")
        }
    }

    /// Letter by letter, as someone typing it at the Mac needs to hear it.
    private static func spelled(_ fingerprint: String) -> String {
        fingerprint.split(separator: "-").map { $0.map(String.init).joined(separator: " ") }.joined(separator: ", ")
    }

    // MARK: Copy and paste

    private var request: some View {
        Section {
            // The system's own Paste button: it reads the clipboard without iOS asking each time.
            PasteButton(payloadType: String.self) { strings in
                guard let text = strings.first else { return }
                Task { @MainActor in read(text) }
            }
            .labelStyle(.titleAndIcon)
            TextField("relocker-lease-request:…", text: $typed, axis: .vertical)
                .accessibilityIdentifier("leaseRequestField")
                .font(.footnote.monospaced())
                .lineLimit(1...4)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
            Button("Read Request") { read(typed) }
                .disabled(typed.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
        } header: {
            Text("Paste request")
        } footer: {
            Text("On your Mac, `relocker lease renew` prints a request as one line. Copy it, then paste it here. You see everything in it before you approve.")
        }
    }

    private var key: some View {
        Section {
            LabeledContent("Fingerprint") {
                Text(approver.fingerprint)
                    .font(.body.monospaced().weight(.semibold))
                    .foregroundStyle(.primary)
            }
            .accessibilityIdentifier("approvalKeyFingerprint")
            // The line runs to thousands of characters. Its start and end are enough to recognize it.
            Text(approver.keyLine)
                .font(.footnote.monospaced())
                .lineLimit(3)
                .truncationMode(.middle)
                .accessibilityIdentifier("approvalKeyLine")
            CopyLineButton(title: "Copy Key", line: approver.keyLine)
            ShareLink(item: approver.keyLine) {
                Label("Share Key", systemImage: "square.and.arrow.up")
            }
            if let last = model.lastLeaseApproved {
                LabeledContent("Last approved", value: last.formatted(date: .abbreviated, time: .shortened))
            }
        } header: {
            Text("This iPhone's key")
        } footer: {
            VStack(alignment: .leading, spacing: 6) {
                Text("To enroll this iPhone, run `relocker phone add` followed by this line on your Mac. Your Mac then shows a fingerprint. Go on only if it is the same as the one here.")
                Text("The line isn't a secret, so send it to the Mac any way you like.")
                #if targetEnvironment(simulator)
                Text("In the simulator this is a software key, and it asks for no Face ID.")
                #endif
            }
        }
    }

    private func read(_ text: String) {
        do {
            let review = try model.read(text)
            typed = ""
            error = nil
            opened(review)
        } catch {
            self.error = error.localizedDescription
        }
    }
}

/// A pasted request, and what to do with it.
private struct LeaseRequestView: View {
    @ObservedObject var model: LeaseApprovalsModel
    let review: LeaseReview
    let approved: (String) -> Void
    let declined: () -> Void
    @State private var approving = false
    @State private var error: String?

    var body: some View {
        // The request's age moves on while it is being read.
        TimelineView(.periodic(from: .now, by: 15)) { context in
            details(age: review.age(at: context.date))
        }
        // A swipe mustn't close the sheet while Face ID is up for this request.
        .interactiveDismissDisabled(approving)
    }

    private func details(age: LeaseReview.Age) -> some View {
        Form {
            LeaseRequestDetails(review: review, age: age)
            if let error {
                Section { Text(error).foregroundStyle(.red) }
            }
            Section {
                Button {
                    Task { await approve() }
                } label: {
                    Label(approving ? "Waiting for Face ID…" : "Approve with Face ID", systemImage: "faceid")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .listRowInsets(EdgeInsets())
                .listRowBackground(Color.clear)
            }
            .disabled(approving)
            Section {
                Button(action: declined) {
                    Text("Don't approve").frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                .controlSize(.large)
                .listRowInsets(EdgeInsets())
                .listRowBackground(Color.clear)
            }
            .disabled(approving)
        }
    }

    private func approve() async {
        approving = true
        error = nil
        defer { approving = false }
        do {
            approved(try await model.approve(review))
        } catch {
            self.error = error.localizedDescription
        }
    }
}

/// Everything in a request, with what the last approved lease didn't have shown first. Sections of
/// a form: whichever way the request came, the owner reads the same thing.
struct LeaseRequestDetails: View {
    let review: LeaseReview
    let age: LeaseReview.Age

    private var request: LeaseRequest { review.request }
    private var differences: LeaseDifferences { review.differences }

    var body: some View {
        let datedAhead = if case .ahead = age { true } else { false }
        Section {
            LabeledContent("From", value: request.mac)
                .accessibilityIdentifier("leaseMac")
        }
        // A request dated ahead of this iPhone's clock would run for longer than its length
        // says, so even "the same lease" isn't routine. That note goes first, with what's new.
        if datedAhead {
            Section { note(age) }
                .listRowBackground(Color.orange.opacity(0.14))
        }
        changes
        repositories
        servers
        times
        warnings
        if !datedAhead {
            Section { note(age) }
        }
    }

    // MARK: What's new

    @ViewBuilder private var changes: some View {
        if differences.isSameLease {
            Section {
                Label("Same as the last lease you approved here: the same repositories and servers, for no longer.", systemImage: "equal.circle.fill")
            }
        } else if differences.isFirst {
            Section {
                Label {
                    Text("This iPhone's key hasn't approved a lease before, so everything here is new. Read all of it.")
                } icon: {
                    Image(systemName: "exclamationmark.circle.fill").foregroundStyle(.orange)
                }
            }
            .listRowBackground(Color.orange.opacity(0.14))
        } else {
            if differences.addsSomething {
                Section {
                    ForEach(differences.addedRepositories, id: \.self) { repository in
                        added(repository, detail: "Repository", monospaced: true)
                    }
                    ForEach(differences.addedHosts, id: \.self) { host in
                        added("\(host.user)@\(host.name)", detail: "Server \(host.fingerprint), key \(host.key)", monospaced: false)
                    }
                    if differences.longerBy > 0 {
                        added("Runs \(LeaseWords.length(differences.longerBy)) longer", detail: "Than the last lease you approved here", monospaced: false)
                    }
                } header: {
                    Label("New in this request", systemImage: "exclamationmark.circle.fill")
                        .foregroundStyle(.orange)
                }
                .listRowBackground(Color.orange.opacity(0.14))
            } else {
                Section {
                    Label("Nothing new. This asks for less than the last lease you approved here.", systemImage: "minus.circle")
                }
            }
            if !differences.removedRepositories.isEmpty || !differences.removedHosts.isEmpty {
                Section("In the last lease, not in this one") {
                    ForEach(differences.removedRepositories, id: \.self) { repository in
                        Text(repository).font(.body.monospaced()).foregroundStyle(.secondary)
                    }
                    ForEach(differences.removedHosts, id: \.self) { host in
                        Text("\(host.user)@\(host.name)").foregroundStyle(.secondary)
                    }
                }
            }
        }
    }

    private func added(_ title: String, detail: String, monospaced: Bool) -> some View {
        Label {
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(monospaced ? .body.monospaced() : .body)
                Text(detail).font(.caption).foregroundStyle(.secondary)
            }
        } icon: {
            Image(systemName: "plus.circle.fill").foregroundStyle(.orange)
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("New: \(title). \(detail)")
    }

    // MARK: Everything in it

    private var repositories: some View {
        Section("Repositories") {
            if request.repositories.isEmpty {
                Text("None").foregroundStyle(.secondary)
            }
            ForEach(request.repositories, id: \.self) { repository in
                HStack {
                    Text(repository).font(.body.monospaced())
                    Spacer(minLength: 8)
                    if differences.addedRepositories.contains(repository) { NewBadge() }
                }
                .accessibilityElement(children: .combine)
            }
        }
    }

    private var servers: some View {
        Section {
            if request.hosts.isEmpty {
                Text("None").foregroundStyle(.secondary)
            }
            ForEach(request.hosts, id: \.self) { host in
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("\(host.user)@\(host.name)")
                        Text("Server \(host.fingerprint)")
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                        Text("Key \(host.key)")
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                    }
                    Spacer(minLength: 8)
                    if differences.addedHosts.contains(host) { NewBadge() }
                }
                .accessibilityElement(children: .combine)
            }
        } header: {
            Text("Servers")
        } footer: {
            if !request.hosts.isEmpty {
                Text("Agents can sign in to these servers, only as the account shown and only with the key shown. A server is known by its fingerprint. The name is only what your Mac calls it.")
            }
        }
    }

    private var times: some View {
        Section {
            LabeledContent("Starts", value: LeaseWords.time(request.issued))
            LabeledContent("Ends", value: LeaseWords.time(request.until))
            LabeledContent("Length") {
                HStack(spacing: 8) {
                    if differences.longerBy > 0 { NewBadge(text: "Longer") }
                    Text(LeaseWords.length(request.duration))
                }
            }
            .accessibilityElement(children: .combine)
            .accessibilityIdentifier("leaseLength")
        } header: {
            Text("When")
        } footer: {
            Text("Times are in this iPhone's time zone.")
        }
    }

    @ViewBuilder private var warnings: some View {
        if !request.warnings.isEmpty {
            Section {
                ForEach(Array(request.warnings.enumerated()), id: \.offset) { warning in
                    Label {
                        Text(warning.element)
                    } icon: {
                        Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                    }
                }
            } header: {
                Text("Warnings from your Mac")
            } footer: {
                Text("Your Mac wrote these. This iPhone can't check them.")
            }
        }
    }

    @ViewBuilder private func note(_ age: LeaseReview.Age) -> some View {
        switch age {
        case let .open(seconds):
            Label("Made \(LeaseWords.length(seconds)) ago. Your Mac accepts a request for 10 minutes only.", systemImage: "clock")
        case let .expired(seconds):
            Label {
                Text("Made \(LeaseWords.length(seconds)) ago. Your Mac accepts a request for 10 minutes only, so it has probably stopped waiting for this one. Ask it for a new request.")
            } icon: {
                Image(systemName: "clock.badge.exclamationmark").foregroundStyle(.orange)
            }
        case let .ahead(seconds):
            Label {
                Text("This request is dated \(LeaseWords.length(seconds)) from now, so the clock on your Mac or on this iPhone is wrong. Your Mac accepts a request for 10 minutes only.")
            } icon: {
                Image(systemName: "clock.badge.exclamationmark").foregroundStyle(.orange)
            }
        }
    }
}

/// The approval, to copy back to wherever the request came from.
private struct ApprovedLeaseView: View {
    let review: LeaseReview
    let line: String

    var body: some View {
        Form {
            Section {
                // As long as the key's line: shown in part, copied whole.
                Text(line)
                    .font(.footnote.monospaced())
                    .lineLimit(3)
                    .truncationMode(.middle)
                    .accessibilityIdentifier("approvalLine")
                CopyLineButton(title: "Copy Approval", line: line)
            } header: {
                Label("Approved", systemImage: "checkmark.circle.fill")
                    .foregroundStyle(.green)
            } footer: {
                Text("Paste this line back where the request came from, or run `relocker lease approve` followed by it on your Mac. It works once, and only while your Mac still has the request open.")
            }
            Section {
                LabeledContent("From", value: review.request.mac)
                LabeledContent("Ends", value: LeaseWords.time(review.request.until))
            }
        }
    }
}

/// Copies a line and says so on the button itself: the app's usual notice sits behind this sheet.
private struct CopyLineButton: View {
    let title: String
    let line: String
    @State private var copied = false

    var body: some View {
        Button(copied ? "Copied" : title, systemImage: copied ? "checkmark" : "doc.on.doc") {
            // Neither line is secret, so Universal Clipboard may carry it to the Mac.
            UIPasteboard.general.string = line
            copied = true
            Task {
                try? await Task.sleep(for: .seconds(2))
                copied = false
            }
        }
    }
}

/// Marks what the last approved lease didn't have. Words as well as colour, and dark on orange so
/// it reads in light and dark mode.
private struct NewBadge: View {
    var text = "New"

    var body: some View {
        Text(text)
            .font(.caption.weight(.semibold))
            .foregroundStyle(.black)
            .padding(.horizontal, 8)
            .padding(.vertical, 2)
            .background(Color.orange, in: Capsule())
    }
}

enum LeaseWords {
    /// "1 day", "2 days, 3 hours", "25 minutes".
    static func length(_ seconds: Int) -> String {
        guard seconds >= 60 else { return "less than a minute" }
        return Duration.seconds(seconds).formatted(.units(allowed: [.days, .hours, .minutes], width: .wide, maximumUnitCount: 2))
    }

    /// A time in the request, in this iPhone's time zone: "Fri, 4 Dec 2026 at 09:00".
    static func time(_ seconds: Int) -> String {
        Date(timeIntervalSince1970: TimeInterval(seconds))
            .formatted(.dateTime.weekday(.abbreviated).day().month(.abbreviated).year().hour().minute())
    }
}
#endif
