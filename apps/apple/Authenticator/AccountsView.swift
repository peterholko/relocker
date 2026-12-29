import AuthenticatorCore
import SwiftUI

struct AccountsView: View {
    @ObservedObject var model: AuthenticatorModel
    @State private var search = ""
    @State private var adding = false
    @State private var showingBackups = false
    @State private var editing: OTPAccount?
    @State private var showingGroups = false
    @State private var filling: FilledGroup?
    @State private var deleting: OTPAccount?

    /// A group opened to choose its accounts.
    private struct FilledGroup: Identifiable {
        let id: String
    }

    private var query: String { search.trimmingCharacters(in: .whitespaces) }

    /// The group on screen's accounts. A search looks in every group.
    private var accounts: [OTPAccount] {
        guard !query.isEmpty else { return model.state.accounts(in: model.state.selectedGroup) }
        return model.state.sortedAccounts.filter { $0.title.localizedCaseInsensitiveContains(query) || $0.subtitle.localizedCaseInsensitiveContains(query) }
    }

    var body: some View {
        List {
            Banners(model: model, showBackups: { showingBackups = true })
            if model.state.accounts.isEmpty {
                EmptyAccounts(add: { adding = true })
            } else if query.isEmpty {
                if !model.state.groups.isEmpty {
                    Section { GroupSwitcher(model: model) }
                }
                if let group = model.state.selectedGroup, accounts.isEmpty {
                    EmptyGroup(name: group, choose: { filling = FilledGroup(id: group) })
                }
            }
            ForEach(accounts) { account in
                AccountRow(account: account, showsGroup: !query.isEmpty || model.state.selectedGroup == nil)
                    .contentShape(Rectangle())
                    .onTapGesture { model.copyCode(account) }
                    .accessibilityAction(named: "Copy code") { model.copyCode(account) }
                    .swipeActions(edge: .trailing) {
                        Button("Delete", role: .destructive) { deleting = account }
                        Button("Edit") { editing = account }
                            .tint(.gray)
                    }
                    .contextMenu {
                        Button("Copy Code", systemImage: "doc.on.doc") { model.copyCode(account) }
                        Button("Edit", systemImage: "pencil") { editing = account }
                        if !model.state.groups.isEmpty {
                            Menu("Move to Group", systemImage: "folder") {
                                GroupPicker(
                                    groups: model.state.groups,
                                    group: Binding(get: { account.group }, set: { model.move(account, to: $0) })
                                )
                            }
                        }
                        Button("Delete", systemImage: "trash", role: .destructive) { deleting = account }
                    }
            }
        }
        .listStyle(.insetGrouped)
        .listSectionSpacing(.compact)
        .searchable(text: $search, prompt: "Search all accounts")
        .navigationTitle("Authenticator")
        .toolbar {
            ToolbarItem(placement: .topBarLeading) {
                Button("Lock", systemImage: "lock") { model.lock() }
            }
            ToolbarItemGroup(placement: .topBarTrailing) {
                Button("Groups", systemImage: "folder") { showingGroups = true }
                Button("Backups", systemImage: "externaldrive") { showingBackups = true }
                Button("Add Account", systemImage: "plus") { adding = true }
            }
        }
        .sheet(isPresented: $adding) {
            AddAccountView(model: model)
        }
        .sheet(isPresented: $showingBackups) {
            BackupsView(model: model)
        }
        .sheet(isPresented: $showingGroups) {
            GroupsView(model: model)
        }
        .sheet(item: $filling) { group in
            GroupsView(model: model, opening: group.id)
        }
        .sheet(item: $editing) { account in
            EditAccountView(model: model, account: account)
        }
        .confirmationDialog(
            "Delete \(deleting?.title ?? "this account")?",
            isPresented: Binding(get: { deleting != nil }, set: { if !$0 { deleting = nil } }),
            titleVisibility: .visible,
            presenting: deleting
        ) { account in
            Button("Delete", role: .destructive) { model.delete(account) }
        } message: { account in
            Text("Codes for \(account.title) won't be available here any more. Turn off or move two-step sign-in on the site first, or make sure a backup has it.")
        }
        .overlay(alignment: .bottom) {
            if let notice = model.notice {
                Text(notice)
                    .font(.callout.weight(.medium))
                    .padding(.horizontal, 16)
                    .padding(.vertical, 10)
                    .background(.thinMaterial, in: Capsule())
                    .padding(.bottom, 16)
                    .transition(.move(edge: .bottom).combined(with: .opacity))
            }
        }
        .animation(.default, value: model.notice)
        .alert("Something went wrong", isPresented: Binding(get: { model.error != nil }, set: { if !$0 { model.error = nil } })) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(model.error ?? "")
        }
    }
}

private struct Banners: View {
    @ObservedObject var model: AuthenticatorModel
    let showBackups: () -> Void

    var body: some View {
        if let expiry = BuildExpiry.date, BuildExpiry.isSoon {
            Label {
                Text("This build stops opening \(expiry.relativeDescription). Install a fresh build from Xcode before then; your accounts stay.")
            } icon: {
                Image(systemName: "clock.badge.exclamationmark").foregroundStyle(.orange)
            }
            .font(.callout)
        }
        if !model.state.accounts.isEmpty, model.state.changedSinceBackup || model.state.lastBackup == nil {
            Button(action: showBackups) {
                Label {
                    Text(model.state.lastBackup == nil ? "No backup yet. Make one so a lost iPhone doesn't lock you out." : "Accounts changed since your last backup.")
                        .foregroundStyle(.primary)
                } icon: {
                    Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                }
                .font(.callout)
            }
        }
    }
}

private struct EmptyAccounts: View {
    let add: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("No accounts yet").font(.headline)
            Text("When a site such as Relocker shows a setup QR code for two-step sign-in, tap + and scan it, or type its setup key.")
                .font(.callout)
                .foregroundStyle(.secondary)
            Button(action: add) { Text("Add Account") }
                .buttonStyle(.borderedProminent)
                .padding(.top, 4)
        }
        .padding(.vertical, 8)
    }
}

private struct EmptyGroup: View {
    let name: String
    let choose: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("No accounts in \(name) yet").font(.headline)
            Text("Choose which of your accounts belong here. An account you add while \(name) is showing goes here too.")
                .font(.callout)
                .foregroundStyle(.secondary)
            Button(action: choose) { Text("Choose Accounts") }
                .buttonStyle(.borderedProminent)
                .padding(.top, 4)
        }
        .padding(.vertical, 8)
    }
}

struct AccountRow: View {
    let account: OTPAccount
    /// Names the account's group, where the list holds more than one.
    var showsGroup = false

    private var group: String? { showsGroup ? account.group : nil }
    private var detail: String { [account.subtitle, group ?? ""].filter { !$0.isEmpty }.joined(separator: " · ") }

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let remaining = account.secondsRemaining(at: context.date)
            let urgent = remaining <= 5
            HStack(alignment: .center, spacing: 12) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(account.title)
                        .font(.headline)
                        .lineLimit(1)
                    if !detail.isEmpty {
                        Text(detail)
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                    Text(account.groupedCode(at: context.date))
                        .font(.system(size: 32, weight: .semibold, design: .monospaced))
                        .foregroundStyle(urgent ? Color.red : Color.accentColor)
                        .contentTransition(.numericText())
                        .padding(.top, 2)
                }
                Spacer(minLength: 8)
                Countdown(remaining: remaining, period: account.period, urgent: urgent)
            }
            .padding(.vertical, 4)
            .accessibilityElement(children: .ignore)
            .accessibilityLabel("\(account.title) \(account.subtitle)")
            .accessibilityValue("Code \(account.code(at: context.date).map(String.init).joined(separator: " ")), \(remaining) seconds left\(group.map { ", in \($0)" } ?? "")")
            .accessibilityHint("Double-tap to copy the code.")
        }
    }
}

private struct Countdown: View {
    let remaining: Int
    let period: Int
    let urgent: Bool

    var body: some View {
        ZStack {
            Circle().stroke(Color.secondary.opacity(0.2), lineWidth: 4)
            Circle()
                .trim(from: 0, to: CGFloat(remaining) / CGFloat(period))
                .stroke(urgent ? Color.red : Color.accentColor, style: StrokeStyle(lineWidth: 4, lineCap: .round))
                .rotationEffect(.degrees(-90))
                .animation(.linear(duration: 1), value: remaining)
            Text("\(remaining)")
                .font(.caption.monospacedDigit().weight(.medium))
                .foregroundStyle(urgent ? .red : .secondary)
        }
        .frame(width: 36, height: 36)
    }
}

struct EditAccountView: View {
    @ObservedObject var model: AuthenticatorModel
    let account: OTPAccount
    @Environment(\.dismiss) private var dismiss
    @State private var issuer = ""
    @State private var name = ""
    @State private var group: String?
    @State private var error: String?

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("Service, such as GitHub", text: $issuer)
                    TextField("Account, such as your email", text: $name)
                        .textInputAutocapitalization(.never)
                } footer: {
                    Text("Renaming doesn't change the codes.")
                }
                if !model.state.groups.isEmpty {
                    Section { GroupPicker(groups: model.state.groups, group: $group) }
                }
                if let error {
                    Text(error).foregroundStyle(.red)
                }
            }
            .autocorrectionDisabled()
            .navigationTitle("Edit Account")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") {
                        do {
                            try model.edit(account, issuer: issuer, name: name, group: group)
                            dismiss()
                        } catch {
                            self.error = error.localizedDescription
                        }
                    }
                }
            }
            .onAppear {
                issuer = account.issuer
                name = account.name
                group = account.group
            }
        }
    }
}
