import Foundation

/// An approval key found where it is kept.
public struct KeptApprovalKey: Equatable, Sendable {
    /// The vault link it was made under, or nil when its record doesn't say.
    public let link: String?

    public init(link: String?) {
        self.link = link
    }
}

/// Where an iPhone keeps its approval key. The app's own Keychain group, outside the checks.
public protocol ApprovalKeyPlace {
    /// Nil only when no key is there. Throws when that can't be told.
    func keptKey() throws -> KeptApprovalKey?
    /// Throws if any of it may be left.
    func removeKey() throws
}

/// Whether an approval key may still be used.
public enum ApprovalStanding: Equatable, Sendable {
    /// None is kept: none was made, or the one there has just been deleted.
    case noKey
    /// It was made under the link this iPhone has now.
    case current
    /// Its link is gone and it couldn't be deleted. It must not be used.
    case blocked(String)
    /// The key or the link couldn't be read. Nothing is deleted on a guess, and nothing is signed.
    case unknown(String)
}

/// Ties an approval key to the vault link it was made under, so that removing the iPhone from the
/// vault, or linking it again, ends the key too.
///
/// The removal may be noticed by the app's AutoFill extension, which can wipe the link but is kept
/// away from this key on purpose. So the two processes need no message between them, which could be
/// lost: the key's own record says which link it belongs to, and that alone makes it out of date
/// once the link is gone or replaced. A crash in the middle leaves the same thing to find.
///
/// This covers the iPhone. The Mac goes on trusting an enrolled key until `relocker phone rm`.
public enum ApprovalEnrollment {
    /// Deletes a key whose link isn't the current one, and says where that leaves things. Safe to
    /// call at any time, and it must be called before each use of the key.
    public static func settle(_ place: some ApprovalKeyPlace, currentLink: () throws -> String?) -> ApprovalStanding {
        let kept: KeptApprovalKey?, link: String?
        do { kept = try place.keptKey() } catch { return .unknown(unreadable(error)) }
        do { link = try currentLink() } catch { return kept == nil ? .noKey : .unknown(unreadable(error)) }
        if let keyLink = kept?.link, keyLink == link { return .current }
        do {
            try place.removeKey()
            // The place's own answer, not the deletion's.
            if try place.keptKey() != nil { return .blocked(leftover("it is still there")) }
        } catch {
            return kept == nil ? .noKey : .blocked(leftover(error.localizedDescription))
        }
        return .noKey
    }

    private static func unreadable(_ error: Error) -> String {
        "Relocker couldn't tell whether this iPhone's approval key still belongs to its link to your vault, so it isn't used: \(error.localizedDescription)"
    }

    private static func leftover(_ why: String) -> String {
        "This iPhone's approval key belongs to a link that is gone. It isn't used, but it couldn't be deleted: \(why) Relocker tries again each time it opens. At the Mac, remove this iPhone with relocker phone rm."
    }
}
