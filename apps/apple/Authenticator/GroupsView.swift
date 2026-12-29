import AuthenticatorCore
import SwiftUI

/// Switches the list between every account and one group's.
struct GroupSwitcher: View {
    @ObservedObject var model: AuthenticatorModel

    var body: some View {
        let picker = Picker("Group", selection: Binding(get: { model.state.selectedGroup }, set: { model.select(group: $0) })) {
            Text("All").tag(String?.none)
            ForEach(model.state.groups, id: \.self) { Text($0).tag(Optional($0)) }
        }
        // More names than this don't fit side by side.
        if model.state.groups.count <= 3 {
            picker
                .pickerStyle(.segmented)
                .listRowBackground(Color.clear)
                .listRowInsets(EdgeInsets())
        } else {
            picker
                .pickerStyle(.menu)
                .accessibilityIdentifier("groupSwitcher")
        }
    }
}

/// Chooses the group one account is in.
struct GroupPicker: View {
    let groups: [String]
    @Binding var group: String?

    var body: some View {
        Picker("Group", selection: $group) {
            Text("None").tag(String?.none)
            ForEach(groups, id: \.self) { Text($0).tag(Optional($0)) }
        }
        .accessibilityIdentifier("groupPicker")
    }
}

/// Every group, to add, rename, fill or delete.
struct GroupsView: View {
    private enum Route: Hashable {
        case new
        case edit(String)
    }

    @ObservedObject var model: AuthenticatorModel
    /// Opened for this one group, so saving it closes the sheet.
    private let opening: String?
    @State private var path: [Route]
    @Environment(\.dismiss) private var dismiss

    init(model: AuthenticatorModel, opening: String? = nil) {
        self.model = model
        self.opening = opening
        _path = State(initialValue: opening.map { [.edit($0)] } ?? [])
    }

    var body: some View {
        NavigationStack(path: $path) {
            List {
                Section {
                    ForEach(model.state.groups, id: \.self) { group in
                        NavigationLink(value: Route.edit(group)) {
                            LabeledContent(group, value: "\(model.state.accounts(in: group).count)")
                        }
                    }
                    NavigationLink(value: Route.new) {
                        Label("New Group", systemImage: "plus")
                    }
                } footer: {
                    Text("An account is in one group or in none. All shows every account. Groups only sort the list: one Face ID opens them all.")
                }
            }
            .navigationTitle("Groups")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
            .navigationDestination(for: Route.self) { route in
                switch route {
                case .new:
                    EditGroupView(model: model, existing: nil, done: finish)
                case let .edit(group):
                    EditGroupView(model: model, existing: group, done: finish)
                }
            }
        }
    }

    private func finish() {
        if opening == nil { path.removeAll() } else { dismiss() }
    }
}

/// One group's name and the accounts in it. Nothing changes until Save.
private struct EditGroupView: View {
    @ObservedObject var model: AuthenticatorModel
    let existing: String?
    let done: () -> Void
    @State private var name: String
    @State private var members: Set<UUID>
    @State private var deleting = false
    @State private var error: String?

    init(model: AuthenticatorModel, existing: String?, done: @escaping () -> Void) {
        self.model = model
        self.existing = existing
        self.done = done
        _name = State(initialValue: existing ?? "")
        _members = State(initialValue: Set(existing.map { model.state.accounts(in: $0).map(\.id) } ?? []))
    }

    var body: some View {
        Form {
            Section("Name") {
                TextField("Group name", text: $name)
                    .autocorrectionDisabled()
            }
            if let error {
                Section { Text(error).foregroundStyle(.red) }
            }
            if !model.state.accounts.isEmpty {
                Section {
                    ForEach(model.state.sortedAccounts) { account in
                        row(account)
                    }
                } header: {
                    Text("Accounts")
                } footer: {
                    Text("Ticking an account that's in another group moves it here.")
                }
            }
            if existing != nil {
                Section {
                    Button("Delete Group", role: .destructive) { deleting = true }
                }
            }
        }
        .navigationTitle(existing ?? "New Group")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .confirmationAction) {
                Button("Save") {
                    do {
                        try model.saveGroup(existing, name: name, members: members)
                        done()
                    } catch {
                        self.error = error.localizedDescription
                    }
                }
                .disabled(name.trimmingCharacters(in: .whitespaces).isEmpty)
            }
        }
        .confirmationDialog("Delete the group \(existing ?? "")?", isPresented: $deleting, titleVisibility: .visible) {
            Button("Delete Group", role: .destructive) {
                guard let existing else { return }
                model.deleteGroup(existing)
                done()
            }
        } message: {
            Text("Its accounts stay in the app, in no group.")
        }
    }

    private func row(_ account: OTPAccount) -> some View {
        let member = members.contains(account.id)
        let elsewhere = account.group.flatMap { $0 == existing ? nil : "in \($0)" }
        let detail = [account.subtitle, elsewhere ?? ""].filter { !$0.isEmpty }.joined(separator: " · ")
        return Button {
            if member { members.remove(account.id) } else { members.insert(account.id) }
        } label: {
            HStack {
                VStack(alignment: .leading) {
                    Text(account.title).foregroundStyle(Color.primary)
                    if !detail.isEmpty {
                        Text(detail).font(.caption).foregroundStyle(Color.secondary)
                    }
                }
                Spacer()
                Image(systemName: member ? "checkmark.circle.fill" : "circle")
                    .foregroundStyle(member ? Color.accentColor : Color.secondary)
                    .accessibilityHidden(true)
            }
        }
        .accessibilityAddTraits(member ? .isSelected : [])
    }
}
