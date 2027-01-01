import Foundation
import NetworkExtension

/// Host-app controller for GPClient Open's iOS `NETunnelProviderManager`.
/// Exposes `@_cdecl` symbols called by Rust (`ios_ffi.rs`).
public final class IosVpnManager {
    public static let shared = IosVpnManager()
    private static let tunnelBundleId = "org.gpclientopen.desktop.PacketTunnel"

    private let lock = NSLock()
    private let startQueue = DispatchQueue(label: "org.gpclientopen.ios.vpn-manager")
    private var activeManager: NETunnelProviderManager?
    private var configObserver: NSObjectProtocol?

    private init() {
        configObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNConfigurationChange,
            object: nil,
            queue: nil
        ) { [weak self] _ in
            guard let self else { return }
            self.lock.lock()
            self.activeManager = nil
            self.lock.unlock()
        }
    }

    private func resolveManager(completion: @escaping (NETunnelProviderManager?, Error?) -> Void) {
        lock.lock()
        let cached = activeManager
        lock.unlock()
        if let cached {
            completion(cached, nil)
            return
        }
        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, error in
            if let error {
                completion(nil, error)
                return
            }
            let found = managers?.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == Self.tunnelBundleId
            })
            if let found, let self {
                self.lock.lock()
                self.activeManager = found
                self.lock.unlock()
            }
            completion(found, nil)
        }
    }

    public func startTunnel(
        configJson: String,
        isCancelled: @escaping () -> Bool = { false },
        withStartGate: ((() throws -> Void) -> Error?)? = nil,
        completion: @escaping (Error?) -> Void
    ) {
        startQueue.async { [weak self] in
            guard let self else {
                completion(NSError(domain: "org.gpclientopen.ios", code: -2))
                return
            }
            let opSem = DispatchSemaphore(value: 0)
            var finalErr: Error?
            NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, error in
                guard let self else {
                    finalErr = NSError(domain: "org.gpclientopen.ios", code: -2)
                    opSem.signal()
                    return
                }
                if isCancelled() {
                    finalErr = NSError(domain: "org.gpclientopen.ios", code: -3)
                    opSem.signal()
                    return
                }
                if let error = error {
                    finalErr = error
                    opSem.signal()
                    return
                }

                let manager = managers?.first(where: {
                    ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == Self.tunnelBundleId
                }) ?? NETunnelProviderManager()

                let proto = NETunnelProviderProtocol()
                proto.providerBundleIdentifier = Self.tunnelBundleId
                proto.serverAddress = "GPClient Open"
                proto.providerConfiguration = ["configJson": configJson]

                if let data = configJson.data(using: .utf8),
                   let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
                {
                    if let srv = obj["server"] as? String, !srv.isEmpty {
                        proto.serverAddress = srv
                    }
                    let killSwitch = (obj["killSwitch"] as? Bool) ?? false
                    let allowLan = (obj["allowLan"] as? Bool) ?? false
                    proto.includeAllNetworks = killSwitch
                    if #available(iOS 14.2, *) {
                        proto.excludeLocalNetworks = !killSwitch && allowLan
                    }
                }

                manager.protocolConfiguration = proto
                manager.localizedDescription = "GPClient Open VPN"
                manager.isEnabled = true

                manager.saveToPreferences { saveErr in
                    if isCancelled() {
                        finalErr = NSError(domain: "org.gpclientopen.ios", code: -3)
                        opSem.signal()
                        return
                    }
                    if let saveErr = saveErr {
                        finalErr = saveErr
                        opSem.signal()
                        return
                    }
                    manager.loadFromPreferences { loadErr in
                        if isCancelled() {
                            finalErr = NSError(domain: "org.gpclientopen.ios", code: -3)
                            opSem.signal()
                            return
                        }
                        if let loadErr = loadErr {
                            finalErr = loadErr
                            opSem.signal()
                            return
                        }
                        self.lock.lock()
                        self.activeManager = manager
                        self.lock.unlock()
                        if let gate = withStartGate {
                            finalErr = gate {
                                try manager.connection.startVPNTunnel()
                            }
                        } else if isCancelled() {
                            finalErr = NSError(domain: "org.gpclientopen.ios", code: -3)
                        } else {
                            do {
                                try manager.connection.startVPNTunnel()
                                finalErr = nil
                            } catch {
                                finalErr = error
                            }
                        }
                        opSem.signal()
                    }
                }
            }
            opSem.wait()
            completion(finalErr)
        }
    }

    public func stopTunnel(completion: @escaping (Bool) -> Void = { _ in }) {
        resolveManager { manager, error in
            if error != nil {
                completion(false)
                return
            }
            manager?.connection.stopVPNTunnel()
            completion(true)
        }
    }

    public func sendOtp(_ code: String, completion: @escaping (Bool) -> Void = { _ in }) {
        resolveManager { manager, _ in
            guard let session = manager?.connection as? NETunnelProviderSession,
                  let data = try? JSONSerialization.data(withJSONObject: ["action": "submitOtp", "code": code])
            else {
                completion(false)
                return
            }
            do {
                try session.sendProviderMessage(data) { response in
                    guard let response,
                          let obj = try? JSONSerialization.jsonObject(with: response) as? [String: Any],
                          (obj["ok"] as? Bool) == true
                    else {
                        completion(false)
                        return
                    }
                    completion(true)
                }
            } catch {
                completion(false)
            }
        }
    }
}

@_cdecl("gpclient_swift_start_tunnel")
public func gpclient_swift_start_tunnel(_ configJson: UnsafePointer<CChar>?) -> Int32 {
    // Prevent main-thread deadlock because NETunnelProviderManager delivers callbacks on DispatchQueue.main.
    guard !Thread.isMainThread else { return -4 }
    guard let ptr = configJson else { return -1 }
    let json = String(cString: ptr)
    let sem = DispatchSemaphore(value: 0)
    let stateLock = NSLock()
    var code: Int32 = -2
    var timedOut = false
    IosVpnManager.shared.startTunnel(
        configJson: json,
        isCancelled: {
            stateLock.lock()
            let cancelled = timedOut
            stateLock.unlock()
            return cancelled
        },
        withStartGate: { startAction in
            stateLock.lock()
            defer { stateLock.unlock() }
            if timedOut {
                return NSError(domain: "org.gpclientopen.ios", code: -3)
            }
            do {
                try startAction()
                return nil
            } catch {
                return error
            }
        }
    ) { err in
        stateLock.lock()
        if !timedOut {
            code = (err == nil) ? 0 : -2
        }
        stateLock.unlock()
        sem.signal()
    }
    if sem.wait(timeout: .now() + .seconds(20)) == .timedOut {
        stateLock.lock()
        timedOut = true
        stateLock.unlock()
        return -3
    }
    stateLock.lock()
    defer { stateLock.unlock() }
    return code
}

@_cdecl("gpclient_swift_stop_tunnel")
public func gpclient_swift_stop_tunnel() -> Int32 {
    if Thread.isMainThread {
        IosVpnManager.shared.stopTunnel()
        return 0
    }
    let sem = DispatchSemaphore(value: 0)
    let stateLock = NSLock()
    var ok = false
    IosVpnManager.shared.stopTunnel { success in
        stateLock.lock()
        ok = success
        stateLock.unlock()
        sem.signal()
    }
    if sem.wait(timeout: .now() + .seconds(10)) == .timedOut {
        return -3
    }
    stateLock.lock()
    defer { stateLock.unlock() }
    return ok ? 0 : -2
}

@_cdecl("gpclient_swift_submit_otp")
public func gpclient_swift_submit_otp(_ code: UnsafePointer<CChar>?) -> Int32 {
    // Prevent main-thread deadlock; Rust invokes submit_sms_code on spawn_blocking.
    guard !Thread.isMainThread else { return -4 }
    guard let ptr = code else { return -1 }
    let otp = String(cString: ptr)
    let sem = DispatchSemaphore(value: 0)
    let stateLock = NSLock()
    var ok = false
    IosVpnManager.shared.sendOtp(otp) { success in
        stateLock.lock()
        ok = success
        stateLock.unlock()
        sem.signal()
    }
    if sem.wait(timeout: .now() + .seconds(10)) == .timedOut {
        return -3
    }
    stateLock.lock()
    defer { stateLock.unlock() }
    return ok ? 0 : -2
}
