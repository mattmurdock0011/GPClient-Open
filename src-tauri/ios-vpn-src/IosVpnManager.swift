import Foundation
import NetworkExtension

/// Host-app controller for GPClient Open's iOS `NETunnelProviderManager`.
/// Exposes `@_cdecl` symbols called by Rust (`ios_ffi.rs`).
public final class IosVpnManager {
    public static let shared = IosVpnManager()
    private static let tunnelBundleId = "org.gpclientopen.desktop.PacketTunnel"

    private var activeManager: NETunnelProviderManager?

    private init() {}

    public func startTunnel(configJson: String, completion: @escaping (Error?) -> Void) {
        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, error in
            guard let self = self else { return }
            if let error = error {
                completion(error)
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
                if let killSwitch = obj["killSwitch"] as? Bool {
                    proto.includeAllNetworks = killSwitch
                }
            }

            manager.protocolConfiguration = proto
            manager.localizedDescription = "GPClient Open VPN"
            manager.isEnabled = true

            manager.saveToPreferences { saveErr in
                if let saveErr = saveErr {
                    completion(saveErr)
                    return
                }
                manager.loadFromPreferences { loadErr in
                    if let loadErr = loadErr {
                        completion(loadErr)
                        return
                    }
                    self.activeManager = manager
                    do {
                        try manager.connection.startVPNTunnel()
                        completion(nil)
                    } catch {
                        completion(error)
                    }
                }
            }
        }
    }

    public func stopTunnel() {
        activeManager?.connection.stopVPNTunnel()
    }

    public func sendOtp(_ code: String) {
        guard let session = activeManager?.connection as? NETunnelProviderSession,
              let data = try? JSONSerialization.data(withJSONObject: ["action": "submitOtp", "code": code])
        else { return }
        try? session.sendProviderMessage(data) { _ in }
    }
}

@_cdecl("gpclient_swift_start_tunnel")
public func gpclient_swift_start_tunnel(_ configJson: UnsafePointer<CChar>?) -> Int32 {
    guard let ptr = configJson else { return -1 }
    let json = String(cString: ptr)
    let sem = DispatchSemaphore(value: 0)
    var code: Int32 = 0
    IosVpnManager.shared.startTunnel(configJson: json) { err in
        if err != nil { code = -2 }
        sem.signal()
    }
    _ = sem.wait(timeout: .now() + .seconds(15))
    return code
}

@_cdecl("gpclient_swift_stop_tunnel")
public func gpclient_swift_stop_tunnel() -> Int32 {
    IosVpnManager.shared.stopTunnel()
    return 0
}

@_cdecl("gpclient_swift_submit_otp")
public func gpclient_swift_submit_otp(_ code: UnsafePointer<CChar>?) -> Int32 {
    guard let ptr = code else { return -1 }
    IosVpnManager.shared.sendOtp(String(cString: ptr))
    return 0
}
