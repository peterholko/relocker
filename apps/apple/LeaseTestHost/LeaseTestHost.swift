import RelockerCore
import RelockerLeases
import RelockerLeasesUI
import SwiftUI

// Only for LeaseUITests: Relocker's own lease approval screens, with the owner's server and the Mac
// behind it played here, in memory. It is an app of its own so that Relocker needs no switch for
// testing. It is never part of Relocker, and talks to nothing.

@main
struct LeaseTestHost: App {
    @StateObject private var mac: StandInMac
    @StateObject private var model: LeaseApprovalsModel
    @State private var window = LeaseRequestWindow()
    @State private var showing = false
    @Environment(\.scenePhase) private var phase

    init() {
        let mac = StandInMac()
        _mac = StateObject(wrappedValue: mac)
        _model = StateObject(wrappedValue: LeaseApprovalsModel(
            keychainGroup: nil, currentLink: { "test-host" }, relay: { method, path, json, _ in try await mac.call(method, path, json) }))
    }

    var body: some Scene {
        WindowGroup {
            Form {
                Button("Approve Leases for a Mac") { showing = true }
                Section("The Mac") {
                    Text(mac.enrolled ?? "No keys").accessibilityIdentifier("macFingerprint")
                    Text(mac.heard).accessibilityIdentifier("macHeard")
                    Button("Ask for octo/app") { mac.ask("octo/app") }
                    Button("Ask for octo/secrets Soon") { mac.askSoon("octo/secrets") }
                    Button("Ask Twice") {
                        mac.ask("octo/app")
                        mac.askSoon("octo/secrets")
                    }
                }
            }
            .sheet(isPresented: $showing) { ApprovalsView(model: model) }
            .onChange(of: phase, initial: true) { _, phase in
                if phase == .background { model.close() }
                if phase == .active { model.cameToFront() }
                window.update(model, allowed: phase == .active)
            }
            .onChange(of: model.arrival != nil) { window.update(model, allowed: phase == .active) }
        }
    }
}

/// The server's one request and the Mac that made it, as far as the iPhone can tell.
@MainActor
final class StandInMac: ObservableObject {
    @Published private(set) var enrolled: String?
    @Published private(set) var heard = "Nothing"
    private var offer: PhoneOffer?
    private var held: (id: String, request: LeaseRequest, sealed: Bytes, answerKey: LeaseAnswerKey, state: String)?

    func ask(_ repository: String) {
        guard #available(iOS 26.0, *), let offer else { return }
        let now = Int(Date().timeIntervalSince1970)
        do {
            let request = try LeaseRequest(
                nonce: Encoding.randomBytes(LeaseRequest.nonceLength), mac: "Stand-in Mac", repositories: [repository], hosts: [], issued: now, until: now + 3_600)
            let sent = try LeaseRelay.seal(request, for: offer)
            held = (Encoding.newUUID(), request, sent.sealed, sent.answerKey, "waiting")
            heard = "Waiting for \(repository)"
        } catch { heard = "\(error)" }
    }

    func askSoon(_ repository: String) {
        Task {
            try? await Task.sleep(for: .seconds(6))
            ask(repository)
        }
    }

    func call(_ method: String, _ path: String, _ json: Data?) throws -> Data {
        let body = try json.map { try JSONDecoder().decode([String: String].self, from: $0) } ?? [:]
        switch (method, path) {
        case ("PUT", "/api/lease-relay/phone-key"):
            let offer = try PhoneOffer.parse(bytes: try Encoding.fromBase64URL(body["keys"] ?? ""))
            (self.offer, enrolled) = (offer, offer.fingerprint)
            return Data(#"{"ok":true,"expiresIn":600}"#.utf8)
        case ("GET", "/api/lease-relay/request"):
            guard let held else { return Data(#"{"request":null}"#.utf8) }
            let sealed = held.state == "waiting" ? #","sealed":"\#(Encoding.base64URL(held.sealed))""# : ""
            return Data(#"{"request":{"id":"\#(held.id)","state":"\#(held.state)","expiresIn":600\#(sealed)}}"#.utf8)
        default:
            guard var held, method == "PUT", path == "/api/lease-relay/request/\(held.id)/answer", held.state == "waiting" else {
                throw APIError.server(status: 404, code: "REQUEST_GONE", message: "")
            }
            switch try held.answerKey.open(try Encoding.fromBase64URL(body["answer"] ?? "")) {
            case let .approved(approval):
                // The Mac's own check, against the request it made and the key it enrolled.
                let good = approval.approves(held.request, phoneKey: offer?.approvalKey ?? [])
                (held.state, heard) = good ? ("started", "Started \(held.request.repositories[0])") : ("refused", "Refused")
            case .declined:
                (held.state, heard) = ("refused", "Declined \(held.request.repositories[0])")
            }
            self.held = held
            return Data(#"{"ok":true}"#.utf8)
        }
    }
}
