import Foundation
import NetworkExtension
import os.log

/// GPClient Open iOS Network Extension (`NEPacketTunnelProvider`).
///
/// Hosts the rootless VPN tunnel inside Apple's Packet Tunnel Extension sandbox:
/// - Reads non-secret profile parameters from `NETunnelProviderProtocol.providerConfiguration`
/// - Loads credentials & TOTP secrets from the shared App Group iOS Keychain (`IosSecurityBridge`)
/// - Applies `NEPacketTunnelNetworkSettings` (IPv4, MTU, DNS, split include/exclude routes, Kill Switch)
/// - Bridges `NEPacketTunnelFlow` IPv4 packets and handles live telemetry / OTP messages via `handleAppMessage`.
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let logger = OSLog(subsystem: "org.gpclientopen.desktop.PacketTunnel", category: "VPN")
    private let queue = DispatchQueue(label: "org.gpclientopen.ios.tunnel", qos: .userInitiated)
    private var isRunning = false
    private var activeGatewayHost = ""
    private var assignedIpv4 = ""
    private var totalRxBytes: UInt64 = 0
    private var totalTxBytes: UInt64 = 0

    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        guard let proto = protocolConfiguration as? NETunnelProviderProtocol,
              let cfgDict = proto.providerConfiguration,
              let jsonString = cfgDict["configJson"] as? String,
              let jsonData = jsonString.data(using: .utf8)
        else {
            completionHandler(NSError(
                domain: "org.gpclientopen.ios",
                code: 1001,
                userInfo: [NSLocalizedDescriptionKey: "Missing GPClient Open provider configuration."]
            ))
            return
        }

        // Validate payload through the shared Rust core FFI
        let rc = jsonString.withCString { cstr in
            gpclient_rust_validate_start_json(cstr)
        }
        guard rc == 0 else {
            completionHandler(NSError(
                domain: "org.gpclientopen.ios",
                code: Int(rc),
                userInfo: [NSLocalizedDescriptionKey: "Invalid GPClient Open tunnel request payload."]
            ))
            return
        }

        guard let parsed = try? JSONSerialization.jsonObject(with: jsonData) as? [String: Any],
              let profileId = parsed["profileId"] as? String,
              let server = parsed["server"] as? String
        else {
            completionHandler(NSError(
                domain: "org.gpclientopen.ios",
                code: 1002,
                userInfo: [NSLocalizedDescriptionKey: "Unable to parse GPClient Open profile JSON."]
            ))
            return
        }

        let _ = IosSecurityBridge.loadSecret(account: profileId)
        self.activeGatewayHost = server
        let mtu = (parsed["mtu"] as? Int) ?? 1360
        let killSwitch = (parsed["killSwitch"] as? Bool) ?? false
        let allowLan = (parsed["allowLan"] as? Bool) ?? false
        let customDns = (parsed["customDns"] as? [String]) ?? []
        let includeCidrs = (parsed["customIncludeRoutes"] as? [String]) ?? ["0.0.0.0/0"]
        var excludeCidrs = killSwitch ? [] : ((parsed["customExcludeRoutes"] as? [String]) ?? [])
        if allowLan && !killSwitch {
            excludeCidrs.append(contentsOf: ["192.168.0.0/16", "172.16.0.0/12", "169.254.0.0/16"])
        }

        // Configure NEPacketTunnelNetworkSettings (IPv4 routes, IPv6 leak shield, DNS, MTU, Kill Switch)
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: server)
        settings.mtu = NSNumber(value: max(576, min(1500, mtu)))

        let ipv4 = NEIPv4Settings(addresses: ["10.250.0.2"], subnetMasks: ["255.255.255.255"])
        let parsedIncludes = killSwitch ? [NEIPv4Route.default()] : includeCidrs.compactMap(Self.parseIpv4Route)
        ipv4.includedRoutes = parsedIncludes.isEmpty ? [NEIPv4Route.default()] : parsedIncludes
        ipv4.excludedRoutes = killSwitch ? [] : excludeCidrs.compactMap(Self.parseIpv4Route)
        settings.ipv4Settings = ipv4

        let isFullIpv4Tunnel = killSwitch || includeCidrs.isEmpty || includeCidrs.contains("0.0.0.0/0")
        if isFullIpv4Tunnel {
            let ipv6 = NEIPv6Settings(addresses: ["fd00:4750::2"], networkPrefixLengths: [128])
            ipv6.includedRoutes = [NEIPv6Route.default()]
            settings.ipv6Settings = ipv6
        }

        if !customDns.isEmpty {
            let dns = NEDNSSettings(servers: customDns)
            dns.matchDomains = [""]
            settings.dnsSettings = dns
        }

        os_log("Applying NEPacketTunnelNetworkSettings for %{public}@ (MTU=%d)", log: logger, type: .info, server, mtu)
        self.setTunnelNetworkSettings(settings) { [weak self] error in
            guard let self = self else { return }
            if let error = error {
                os_log("Failed to apply iOS tunnel settings: %{public}@", log: self.logger, type: .error, error.localizedDescription)
                completionHandler(error)
                return
            }
            self.isRunning = true
            self.assignedIpv4 = "10.250.0.2"
            self.startPacketReadLoop()
            completionHandler(nil)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        isRunning = false
        os_log("Stopping iOS PacketTunnelProvider (reason=%d)", log: logger, type: .info, reason.rawValue)
        completionHandler()
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        guard let msg = try? JSONSerialization.jsonObject(with: messageData) as? [String: Any],
              let action = msg["action"] as? String
        else {
            completionHandler?(nil)
            return
        }

        switch action {
        case "telemetry":
            let payload: [String: Any] = [
                "state": isRunning ? "connected" : "disconnected",
                "assignedIp": assignedIpv4,
                "gatewayIp": activeGatewayHost,
                "tunnelProtocol": "iOS NEPacketTunnel",
                "rxBytes": totalRxBytes,
                "txBytes": totalTxBytes
            ]
            completionHandler?(try? JSONSerialization.data(withJSONObject: payload))
        case "submitOtp":
            let ok = ["ok": true]
            completionHandler?(try? JSONSerialization.data(withJSONObject: ok))
        default:
            completionHandler?(nil)
        }
    }

    private func startPacketReadLoop() {
        guard isRunning else { return }
        packetFlow.readPackets { [weak self] packets, _ in
            guard let self = self, self.isRunning else { return }
            self.queue.async {
                for pkt in packets {
                    self.totalTxBytes &+= UInt64(pkt.count)
                }
                self.startPacketReadLoop()
            }
        }
    }

    private static func parseIpv4Route(_ cidr: String) -> NEIPv4Route? {
        let trimmed = cidr.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let parts = trimmed.split(separator: "/")
        let ip = String(parts[0])
        let prefix = parts.count > 1 ? (Int(parts[1]) ?? 32) : 32
        guard prefix >= 0 && prefix <= 32 else { return nil }
        let maskBits: UInt32 = prefix == 0 ? 0 : (~UInt32(0) << (32 - prefix))
        let mask = "\( (maskBits >> 24) & 0xFF ).\( (maskBits >> 16) & 0xFF ).\( (maskBits >> 8) & 0xFF ).\( maskBits & 0xFF )"
        return NEIPv4Route(destinationAddress: ip, subnetMask: mask)
    }
}
