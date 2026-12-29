import AuthenticationServices
import Foundation
#if os(macOS)
import AppKit
#endif

/// Device linking in ASWebAuthenticationSession. The callback is a claimed
/// HTTPS URL (the Worker's app-site-association lists it), so only this app
/// receives the code, not whichever app registered a custom scheme.
@MainActor
public final class WebAuthorization: NSObject, ASWebAuthenticationPresentationContextProviding {
    private var session: ASWebAuthenticationSession?
    private let anchor: @MainActor () -> ASPresentationAnchor

    /// `anchor` gives the window to present over. The iPhone app passes its key
    /// window: shared code can't reach UIApplication, which AutoFill extensions lack.
    public init(anchor: (@MainActor () -> ASPresentationAnchor)? = nil) {
        self.anchor = anchor ?? WebAuthorization.defaultAnchor
        super.init()
    }

    @MainActor
    static func defaultAnchor() -> ASPresentationAnchor {
        #if os(macOS)
        NSApplication.shared.keyWindow ?? NSApplication.shared.windows.first ?? ASPresentationAnchor()
        #else
        ASPresentationAnchor()
        #endif
    }

    public func authorize(url: URL, callback: URL) async throws -> URL {
        guard session == nil else { throw Linking.Failure.mismatch }
        guard callback.scheme == "https", let host = callback.host else { throw Linking.Failure.mismatch }
        defer { session = nil }
        return try await withCheckedThrowingContinuation { continuation in
            let session = ASWebAuthenticationSession(url: url, callback: .https(host: host, path: callback.path)) { returned, error in
                if let returned {
                    continuation.resume(returning: returned)
                } else {
                    continuation.resume(throwing: error ?? Linking.Failure.mismatch)
                }
            }
            session.presentationContextProvider = self
            // Use the browser's existing Relocker session: the approval still needs a fresh authenticator code.
            session.prefersEphemeralWebBrowserSession = false
            self.session = session
            if !session.start() {
                self.session = nil
                continuation.resume(throwing: Linking.Failure.mismatch)
            }
        }
    }

    nonisolated public func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        MainActor.assumeIsolated { anchor() }
    }
}
