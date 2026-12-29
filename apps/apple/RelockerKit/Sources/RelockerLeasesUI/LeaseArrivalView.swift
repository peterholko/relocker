#if os(iOS)
import RelockerCore
import RelockerLeases
import SwiftUI
import UIKit

/// A request that came through the owner's server: everything in it, Approve and Decline, and
/// what became of the answer.
struct LeaseArrivalView: View {
    @ObservedObject var model: LeaseApprovalsModel

    var body: some View {
        NavigationStack {
            Group {
                switch model.arrival {
                case let .request(request):
                    // The request's age moves on while it is being read, and so does its time.
                    TimelineView(.periodic(from: .now, by: 5)) { context in
                        form(request, now: context.date)
                    }
                case .unreadable:
                    unreadable
                case nil:
                    Color.clear
                }
            }
            .navigationTitle("Lease Request")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    if isReading { Button("Not Now") { model.dismissArrival() } }
                }
                ToolbarItem(placement: .confirmationAction) {
                    if isOver { Button("Done") { model.dismissArrival() } }
                }
            }
        }
    }

    private var stage: WaitingLease.Stage? {
        if case let .request(request) = model.arrival { return request.stage }
        return nil
    }

    private var isReading: Bool { stage == .reading }

    private var isOver: Bool {
        switch stage {
        case .reading, .signing, .sending: return false
        default: return true
        }
    }

    @ViewBuilder private func form(_ request: WaitingLease, now: Date) -> some View {
        let ranOut = request.hasRunOut(at: now)
        Form {
            switch request.stage {
            case .reading, .signing:
                if request.stage == .reading, ranOut { over(.ranOut) }
                LeaseRequestDetails(review: request.review, age: request.review.age(at: now))
                if let problem = request.problem {
                    Section { Text(problem).foregroundStyle(.red) }
                }
                actions(request.stage == .signing)
                    .disabled(request.stage == .signing || ranOut)
            case .sending:
                Section {
                    HStack(spacing: 10) {
                        ProgressView()
                        Text("Sending your answer…")
                    }
                }
            case let .unsent(_, approving, why):
                Section {
                    Text("Your answer wasn't sent: \(why)").foregroundStyle(.red)
                    Button("Send Again") { Task { await model.sendAgain() } }
                        .disabled(ranOut)
                } footer: {
                    Text(approving ? "You have already approved this, so it won't ask for Face ID again." : "Nothing was approved.")
                }
                summary(request)
            case .sent:
                result("Sent to your Mac", "Your Mac checks the approval and starts the lease. This usually takes a few seconds.", "paperplane.circle.fill", .blue)
                summary(request)
            case .declined:
                result("Declined", "Your Mac is told. Nothing was approved.", "xmark.circle.fill", .secondary)
                summary(request)
            case let .ended(how):
                ended(how)
                summary(request)
            case let .over(why):
                over(why)
                // Still there to look at, with nothing left to press.
                LeaseRequestDetails(review: request.review, age: request.review.age(at: now))
            }
        }
    }

    private func actions(_ signing: Bool) -> some View {
        Group {
            Section {
                Button {
                    Task { await model.approveArrival() }
                } label: {
                    Label(signing ? "Waiting for Face ID…" : "Approve with Face ID", systemImage: "faceid")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .listRowInsets(EdgeInsets())
                .listRowBackground(Color.clear)
            } header: {
                Text("Approve only a request you asked for.").textCase(nil)
            }
            Section {
                Button(role: .destructive) {
                    Task { await model.declineArrival() }
                } label: {
                    Text("Decline").frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                .controlSize(.large)
                .listRowInsets(EdgeInsets())
                .listRowBackground(Color.clear)
            }
        }
    }

    private func result(_ title: LocalizedStringKey, _ detail: LocalizedStringKey, _ image: String, _ color: Color) -> some View {
        Section {
            Label {
                VStack(alignment: .leading, spacing: 4) {
                    Text(title).font(.headline)
                    Text(detail).font(.callout).foregroundStyle(.secondary)
                }
            } icon: {
                Image(systemName: image).foregroundStyle(color)
            }
            .accessibilityElement(children: .combine)
            .accessibilityIdentifier("leaseResult")
        }
    }

    /// What the Mac told the server. The server passes it on with no proof, and the words say so.
    @ViewBuilder private func ended(_ how: LeaseRelayClient.Result) -> some View {
        switch how {
        case .started:
            result("Your server reports: lease started", "On the Mac, `relocker lease status` shows it.", "checkmark.circle.fill", .green)
        case .refused:
            result("Your server reports: your Mac refused it", "No lease was started. On the Mac, ask again with `relocker lease renew`.", "exclamationmark.circle.fill", .orange)
        case .expired:
            result("Your server reports: it ran out", "Your Mac stopped waiting before it had an answer. On the Mac, ask again with `relocker lease renew`.", "clock.badge.exclamationmark", .orange)
        }
    }

    @ViewBuilder private func over(_ why: WaitingLease.Over) -> some View {
        switch why {
        case .ranOut:
            result("This request ran out", "Your Mac has stopped waiting for it. Nothing was approved.", "clock.badge.exclamationmark", .orange)
        case .replaced:
            result("A newer request replaced this one", "This one can't be approved any more.", "arrow.triangle.2.circlepath.circle.fill", .orange)
            Section { Button("Show the New Request") { model.dismissArrival() } }
        case .answeredAlready:
            result("This request already has an answer", "It didn't come from this screen. If it wasn't you, look at your devices in Relocker on the web.", "exclamationmark.triangle.fill", .orange)
        }
    }

    private func summary(_ request: WaitingLease) -> some View {
        Section {
            LabeledContent("From", value: request.review.request.mac)
            LabeledContent("Ends", value: LeaseWords.time(request.review.request.until))
        }
    }

    private var unreadable: some View {
        Form {
            result("Your Mac sent a request this iPhone can't open", "It was made for other keys than the ones on this iPhone, or was damaged on the way. Enroll this iPhone again: in Settings, open Approve Leases for a Mac.", "lock.trianglebadge.exclamationmark", .orange)
        }
    }
}

/// Shows a request over whatever else the app has up, the vault's own sheets included, in a window
/// of its own below the privacy shield. A sheet can't do it: iOS shows no second one over a first.
@MainActor
public final class LeaseRequestWindow {
    private var window: UIWindow?

    public init() {}

    /// `allowed` says whether this is a moment to bring a request up: the app is in front, with no
    /// prompt of its own on the way. One that is up already stays until it's put away.
    public func update(_ model: LeaseApprovalsModel, allowed: Bool) {
        guard model.arrival != nil else {
            window?.isHidden = true
            window = nil
            return
        }
        guard window == nil, allowed,
            let scene = UIApplication.shared.connectedScenes.compactMap({ $0 as? UIWindowScene }).first else { return }
        let window = RequestWindow(windowScene: scene)
        window.windowLevel = .normal + 1
        window.rootViewController = UIHostingController(rootView: LeaseArrivalView(model: model))
        // VoiceOver must not reach what is behind it.
        window.accessibilityViewIsModal = true
        window.alpha = 0
        window.isHidden = false
        self.window = window
        UIView.animate(withDuration: 0.25) { window.alpha = 1 }
        UIAccessibility.post(notification: .screenChanged, argument: window)
    }
}

/// Never the key window: it has nothing to type in, and a text field behind it keeps its place.
private final class RequestWindow: UIWindow {
    override var canBecomeKey: Bool { false }
}

/// Time to finish sending an answer after the owner has left the app.
@MainActor
public enum LeaseBackgroundTime {
    public static func begin() -> @MainActor () -> Void {
        let application = UIApplication.shared
        var task = UIBackgroundTaskIdentifier.invalid
        let end: @MainActor () -> Void = {
            guard task != .invalid else { return }
            application.endBackgroundTask(task)
            task = .invalid
        }
        task = application.beginBackgroundTask(withName: "Send a lease approval") { MainActor.assumeIsolated { end() } }
        return end
    }
}
#endif
