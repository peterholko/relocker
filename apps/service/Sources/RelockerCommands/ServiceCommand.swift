import Foundation
import ServiceKit

/// `relocker service`: the background program. It starts locked and holds nothing until
/// `relocker unlock` opens its key behind the system prompt. `relocker setup` runs once before
/// that, in the command you typed, and raises no prompt.
enum ServiceCommand {
    /// The keychain group this build is signed for, or nil for a Limited mode build.
    static var entitledGroup: String? { ServiceStorage.entitledGroup(try? PeerIdentity.own()) }

    /// The store an existing setup recorded, looked up whenever it is used.
    static func keychain(_ paths: ServicePaths) -> RecordedStore {
        RecordedStore(paths: paths, group: entitledGroup)
    }

    /// The service's mode, worked out when `relocker doctor` asks.
    static func mode(paths: ServicePaths, store: RecordedStore) -> ModeSummary {
        let own = Bundle.main.executableURL?.resolvingSymlinksInPath().path
        return ModeSummary(
            storage: try? ServiceRuntime.recordedStorage(paths), group: entitledGroup, storageProven: store.lastWorked == .teamKeychain,
            installLocked: Doctor.installIsLocked(program: own, around: LocalSurroundings()))
    }

    static func setUp() -> Int32 {
        let paths = ServicePaths.standard
        guard !ServiceRuntime.isSetUp(paths) else {
            // Files are there. Say so only if this build can use them.
            do {
                try ServiceRuntime.checkSetUp(paths)
                try ServiceStorage.check(recorded: ServiceRuntime.recordedStorage(paths), group: entitledGroup)
            } catch {
                print("\(error)")
                return 1
            }
            print("Relocker's service is already set up on this Mac. Its files are in \(paths.state.path).")
            return 0
        }
        do {
            // A build signed for your team's keychain group keeps the secrets there, once a test
            // item has gone in and come back out. If the group doesn't work, nothing is set up.
            let group = entitledGroup
            let setupID = ServiceStorage.newSetupID()
            let storage = try ServiceStorage.forNewSetup(group: group) { TeamKeychain(group: $0, statePath: paths.state.path, setupID: setupID).probe() }
            let store: BindingSecretStore & GenerationAnchor =
                storage == .teamKeychain
                ? TeamKeychain(group: group ?? "", statePath: paths.state.path, setupID: setupID) : LoginKeychain(statePath: paths.state.path, setupID: setupID)
            try ServiceRuntime.setUp(paths: paths, binding: store, anchor: store, protection: .standard, storage: storage, setupID: setupID)
            let whereSecret = storage == .teamKeychain
                ? "a secret in your team's keychain group (\(group ?? "")), which every build you sign can read, so updates keep your keys"
                : "a secret this build keeps in your login keychain (Limited mode: a new build means setting up again)"
            print("""
                Relocker's service is set up on this Mac.
                  Its key is sealed in \(paths.state.path), and opens only with this Mac's Secure Enclave,
                  your Mac password, and \(whereSecret).
                Next: `relocker unlock`. If you didn't use the installer, start the service first: `relocker service`.
                """)
            return 0
        } catch {
            FileHandle.standardError.write(Data("Relocker: \(error)\n".utf8))
            return 1
        }
    }

    static func run() -> Int32 {
        let paths = ServicePaths.standard
        do {
            try FileManager.default.createDirectory(atPath: paths.sockets, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            // A second copy would take the sockets from the first.
            if let running = try? UnixConnection.connect(path: paths.sockets + "/" + SocketServer.management) {
                running.close()
                FileHandle.standardError.write(Data("Relocker: the service is already running.\n".utf8))
                return 1
            }
            let logLock = NSLock()
            let log: (String) -> Void = { message in
                let stamp = Date().ISO8601Format()
                logLock.withLock { print("\(stamp) \(message)") }
            }
            let keychain = keychain(paths)
            // Beside each prompt, a window of Relocker's own explains it: this same program,
            // started again as `relocker prompt-window`. A window that dies early must not end
            // the service, so writing to it can't raise the signal that would.
            signal(SIGPIPE, SIG_IGN)
            let companion = Bundle.main.executableURL.map { WindowCompanion(tool: $0, log: log) }
            let runtime = ServiceRuntime(
                paths: paths, binding: keychain, anchor: keychain, protection: .standard, macName: Host.current().localizedName ?? "Mac",
                companion: companion ?? NoCompanion(), log: log)
            // Which mode it is in, worked out whenever `relocker doctor` asks.
            runtime.modeSummary = { mode(paths: paths, store: keychain) }
            // The ssh settings the service writes name this program, for their ProxyCommand.
            runtime.relockerPath = Bundle.main.executableURL?.resolvingSymlinksInPath().path
            // Every lease start shows on this Mac, so one you didn't expect doesn't go unseen.
            runtime.onLeaseStarted = { lease in LeaseNotifications.post(lease, log: log) }
            // The real service turns away changes that come through an AI agent.
            let server = try SocketServer(directory: paths.sockets, core: runtime.core, manager: runtime, courier: runtime.courier, turnsAgentsAway: true)
            server.start()

            // With no lease running, and no window open for the iPhone, the service locks when the screen does.
            DistributedNotificationCenter.default().addObserver(forName: Notification.Name("com.apple.screenIsLocked"), object: nil, queue: nil) { _ in
                runtime.core.screenLocked()
            }
            // Leases end on time even when nothing asks.
            let timer = DispatchSource.makeTimerSource(queue: .global())
            timer.schedule(deadline: .now() + 30, repeating: 30)
            timer.setEventHandler { _ = runtime.core.status() }
            timer.resume()
            // A linked service asks its server every few minutes whether this Mac is still welcome.
            let checkIns = DispatchSource.makeTimerSource(queue: .global())
            checkIns.schedule(deadline: .now() + 300, repeating: 300)
            checkIns.setEventHandler { runtime.checkIn() }
            checkIns.resume()
            var sources: [DispatchSourceSignal] = []
            var shuttingDown = false
            for number in [SIGTERM, SIGINT] {
                signal(number, SIG_IGN)
                let source = DispatchSource.makeSignalSource(signal: number, queue: .main)
                source.setEventHandler {
                    guard !shuttingDown else { return }
                    shuttingDown = true
                    // Stop accepting new requests first, then lock (ending leases and queueing
                    // GitHub token revocations), then give revocations a bounded window to finish.
                    server.stop()
                    timer.cancel()
                    checkIns.cancel()
                    runtime.lock()
                    // A request on the iPhone is taken back, if the server answers quickly.
                    runtime.courier.finish(timeout: 2)
                    let drain = runtime.core.waitForRevocations(timeout: 5)
                    if !drain.completed {
                        log("warning: timed out waiting for GitHub token revocations during shutdown; handed-out tokens may remain valid up to 1 hour. Revoke or suspend the GitHub App installation if needed.")
                    }
                    if !drain.failures.isEmpty {
                        log("warning: \(drain.failures.count) GitHub token revocation\(drain.failures.count == 1 ? "" : "s") failed during shutdown (\(drain.failures.joined(separator: "; "))); handed-out tokens may remain valid up to 1 hour.")
                    }
                    exit(0)
                }
                source.resume()
                sources.append(source)
            }
            log("Relocker's service is running, locked. Unlock it with `relocker unlock`.")
            withExtendedLifetime((timer, checkIns, sources)) { RunLoop.main.run() }
            return 0
        } catch {
            FileHandle.standardError.write(Data("Relocker: \(error)\n".utf8))
            return 1
        }
    }
}
