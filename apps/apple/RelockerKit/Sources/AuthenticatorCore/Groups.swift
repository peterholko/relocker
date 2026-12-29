import Foundation

/// Groups, such as Personal and Work. An account is in one group or in none. Groups only sort the
/// accounts: they're all in the one sealed file, behind the same Face ID.
extension AuthenticatorState {
    /// The groups a new install starts with, and one that had accounts before there were groups.
    public static let startingGroups = ["Personal", "Work"]

    /// The accounts in a group, or all of them, in the order the list shows.
    public func accounts(in group: String?) -> [OTPAccount] {
        guard let group else { return sortedAccounts }
        return sortedAccounts.filter { $0.group == group }
    }

    /// Shows one group, or every account. Remembered across locks; no backup is due for it.
    public mutating func select(_ group: String?) {
        selectedGroup = group.flatMap { groups.contains($0) ? $0 : nil }
    }

    /// Adds a group, or renames `existing`, and makes `members` exactly the accounts in it. One
    /// that was in another group moves; one left out is then in no group. Returns the saved name.
    @discardableResult
    public mutating func saveGroup(_ existing: String?, name: String, members: Set<UUID>) throws -> String {
        let name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty else { throw AuthenticatorError.invalidSetup("Give the group a name.") }
        guard OTPAccount.isGroupName(name) else {
            throw AuthenticatorError.invalidSetup("A group's name can be at most \(OTPAccount.maxGroupLength) characters, on one line.")
        }
        guard name.caseInsensitiveCompare("All") != .orderedSame else {
            throw AuthenticatorError.invalidSetup("All is the list of every account. Choose another name.")
        }
        if let existing, !groups.contains(existing) {
            throw AuthenticatorError.invalidSetup("That group isn't here any more.")
        }
        if let taken = groups.first(where: { $0 != existing && $0.caseInsensitiveCompare(name) == .orderedSame }) {
            throw AuthenticatorError.invalidSetup("There's a group called \(taken) already.")
        }
        groups.removeAll { $0 == existing }
        insertGroup(name)
        if let existing, selectedGroup == existing { selectedGroup = name }
        for index in accounts.indices {
            let before = accounts[index].group
            if members.contains(accounts[index].id) {
                accounts[index].group = name
            } else if before != nil, before == existing || before == name {
                accounts[index].group = nil
            }
            if accounts[index].group != before { changedSinceBackup = true }
        }
        return name
    }

    /// Removes a group. Its accounts stay, in no group.
    public mutating func deleteGroup(_ name: String) {
        groups.removeAll { $0 == name }
        if selectedGroup == name { selectedGroup = nil }
        for index in accounts.indices where accounts[index].group == name {
            accounts[index].group = nil
            changedSinceBackup = true
        }
    }

    /// The group to put a restored account in: the one here with that name, in any case, or a new one.
    mutating func groupForRestored(_ name: String?) -> String? {
        guard let name else { return nil }
        if let here = groups.first(where: { $0.caseInsensitiveCompare(name) == .orderedSame }) { return here }
        insertGroup(name)
        return name
    }

    private mutating func insertGroup(_ name: String) {
        groups.append(name)
        groups.sort { $0.localizedStandardCompare($1) == .orderedAscending }
    }
}
