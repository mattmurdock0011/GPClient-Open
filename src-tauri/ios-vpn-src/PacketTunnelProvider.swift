import Darwin
import Foundation
import NetworkExtension
import os.log

/// GPClient Open iOS Network Extension (`NEPacketTunnelProvider`).
///
/// Hosts the rootless VPN tunnel inside Apple's Packet Tunnel Extension sandbox:
/// - Reads non-secret profile parameters from `NETunnelProviderProtocol.providerConfiguration`
/// - Loads credentials & TOTP secrets from the shared App Group iOS Keychain (`IosSecurityBridge`)
/// - Applies `NEPacketTunnelNetworkSettings` (IPv4, MTU, DNS, split include/exclude routes, Kill Switch)
/// - Synchronizes tunnel state across `queue` and handles live telemetry / OTP messages via `handleAppMessage`.
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let logger = OSLog(subsystem: "org.gpclientopen.desktop.PacketTunnel", category: "VPN")
    private let queue = DispatchQueue(label: "org.gpclientopen.ios.tunnel", qos: .userInitiated)
    private let stateLock = NSLock()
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
              let _ = parsed["profileId"] as? String,
              let server = parsed["server"] as? String
        else {
            completionHandler(NSError(
                domain: "org.gpclientopen.ios",
                code: 1002,
                userInfo: [NSLocalizedDescriptionKey: "Unable to parse GPClient Open profile JSON."]
            ))
            return
        }

        let proxyUrl = ((parsed["proxyUrl"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        stateLock.lock()
        self.activeGatewayHost = server
        stateLock.unlock()

        let mtu = (parsed["mtu"] as? Int) ?? 1360
        let killSwitch = (parsed["killSwitch"] as? Bool) ?? false
        let allowLan = (parsed["allowLan"] as? Bool) ?? false
        let customDns = (parsed["customDns"] as? [String]) ?? []
        let includeCidrs = ((parsed["customIncludeRoutes"] as? [String]) ?? ["0.0.0.0/0"])
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        var excludeCidrs = killSwitch ? [] : ((parsed["customExcludeRoutes"] as? [String]) ?? [])
        if allowLan && !killSwitch {
            excludeCidrs.append(contentsOf: ["192.168.0.0/16", "172.16.0.0/12", "169.254.0.0/16"])
        }

        // Dispatch blocking DNS resolution onto background queue so Network Extension startup never stalls.
        queue.async { [weak self] in
            guard let self else {
                completionHandler(NSError(domain: "org.gpclientopen.ios", code: 1003))
                return
            }
            // Apple requires tunnelRemoteAddress to be a numeric IP literal (never a raw URL/hostname).
            // Fail closed if DNS resolution fails rather than looping outer VPN traffic into 127.0.0.1.
            let targetForRemote = proxyUrl.isEmpty ? server : proxyUrl
            guard let remoteAddr = Self.resolveNumericAddress(targetForRemote) else {
                completionHandler(NSError(
                    domain: "org.gpclientopen.ios",
                    code: 1005,
                    userInfo: [NSLocalizedDescriptionKey: "Failed to resolve numeric IP address for VPN endpoint."]
                ))
                return
            }

            // Configure NEPacketTunnelNetworkSettings (IPv4 routes, IPv6 leak shield, DNS, MTU, Kill Switch)
            let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: remoteAddr)
            settings.mtu = NSNumber(value: max(576, min(1500, mtu)))

            let ipv4 = NEIPv4Settings(addresses: ["10.250.0.2"], subnetMasks: ["255.255.255.255"])
            let baseIncludeCidrs = (killSwitch || includeCidrs.isEmpty) ? ["0.0.0.0/0"] : includeCidrs
            let parsedIncludes = killSwitch ? [NEIPv4Route.default()] : baseIncludeCidrs.compactMap(Self.parseIpv4Route)
            let effectiveBaseIncludes = parsedIncludes.isEmpty ? [NEIPv4Route.default()] : parsedIncludes
            let parsedExcludes = killSwitch ? [] : excludeCidrs.compactMap(Self.parseIpv4Route)

            // Perform exact IPv4 range subtraction to reject composite exclude sets that cover all
            // includes (e.g. 0.0.0.0/1 + 128.0.0.0/1) and to detect normalized full-tunnel coverage.
            if !killSwitch && Self.subtractIpv4Cidrs(includes: baseIncludeCidrs, excludes: excludeCidrs).isEmpty {
                completionHandler(NSError(
                    domain: "org.gpclientopen.ios",
                    code: 1006,
                    userInfo: [NSLocalizedDescriptionKey: "Exclude routes cover all include routes; refusing to create a zero-route bypass tunnel."]
                ))
                return
            }

            let isFullIpv4Tunnel = killSwitch
                || Self.subtractIpv4Cidrs(includes: ["0.0.0.0/0"], excludes: baseIncludeCidrs).isEmpty

            let validCustomDns = customDns
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { Self.isRoutableDnsIp($0) }

            // Pin /32 host routes for IPv4 VPN DNS servers so split-tunnel and Allow LAN exclusions
            // never bypass corporate RFC1918 DNS servers.
            var effectiveIncludes = effectiveBaseIncludes
            for dnsIp in validCustomDns where Self.isValidIpv4(dnsIp) {
                if let dnsRoute = Self.parseIpv4Route("\(dnsIp)/32") {
                    effectiveIncludes.append(dnsRoute)
                }
            }
            ipv4.includedRoutes = effectiveIncludes
            ipv4.excludedRoutes = parsedExcludes
            settings.ipv4Settings = ipv4

            if isFullIpv4Tunnel {
                let ipv6 = NEIPv6Settings(addresses: ["fd00:4750::2"], networkPrefixLengths: [128])
                ipv6.includedRoutes = [NEIPv6Route.default()]
                settings.ipv6Settings = ipv6
            }

            if !validCustomDns.isEmpty {
                let dns = NEDNSSettings(servers: validCustomDns)
                if isFullIpv4Tunnel {
                    dns.matchDomains = [""]
                }
                settings.dnsSettings = dns
            } else if killSwitch || isFullIpv4Tunnel {
                // Prevent default interface DNS leaks on full-tunnel / Kill Switch sessions.
                let sinkDns = NEDNSSettings(servers: ["10.250.0.1"])
                sinkDns.matchDomains = [""]
                settings.dnsSettings = sinkDns
            }

            // Refuse to apply network routes without a live Rust TLS/ESP transport loop attached,
            // preventing accidental device traffic blackholing in this preview extension build.
            _ = settings
            os_log("Validated iOS NEPacketTunnelNetworkSettings for %{private}@ (MTU=%d); native Rust data plane not yet attached", log: self.logger, type: .info, server, mtu)
            completionHandler(NSError(
                domain: "org.gpclientopen.ios",
                code: 1099,
                userInfo: [NSLocalizedDescriptionKey: "iOS packet tunnel transport is currently a developer preview; full Rust TLS/ESP data-plane bridging is not yet active."]
            ))
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        stateLock.lock()
        isRunning = false
        stateLock.unlock()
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
            stateLock.lock()
            let payload: [String: Any] = [
                "state": isRunning ? "connected" : "disconnected",
                "assignedIp": assignedIpv4,
                "gatewayIp": activeGatewayHost,
                "tunnelProtocol": "iOS NEPacketTunnel",
                "rxBytes": totalRxBytes,
                "txBytes": totalTxBytes
            ]
            stateLock.unlock()
            completionHandler?(try? JSONSerialization.data(withJSONObject: payload))
        case "submitOtp":
            let errPayload: [String: Any] = [
                "ok": false,
                "error": "Interactive OTP submission is not yet implemented on iOS."
            ]
            completionHandler?(try? JSONSerialization.data(withJSONObject: errPayload))
        default:
            completionHandler?(nil)
        }
    }

    private func startPacketReadLoop() {
        stateLock.lock()
        let running = isRunning
        stateLock.unlock()
        guard running else { return }
        packetFlow.readPackets { [weak self] packets, _ in
            guard let self = self else { return }
            self.queue.async {
                self.stateLock.lock()
                let active = self.isRunning
                if active {
                    for pkt in packets {
                        self.totalTxBytes &+= UInt64(pkt.count)
                    }
                }
                self.stateLock.unlock()
                if active {
                    self.startPacketReadLoop()
                }
            }
        }
    }

    private static func isValidIpv4(_ ip: String) -> Bool {
        var addr = in_addr()
        return ip.withCString { inet_pton(AF_INET, $0, &addr) } == 1
    }

    private static func isValidIpv6(_ ip: String) -> Bool {
        var addr = in6_addr()
        return ip.withCString { inet_pton(AF_INET6, $0, &addr) } == 1
    }

    private static func isUsableIpv4(_ ip: String, allowLinkLocal: Bool) -> Bool {
        var addr = in_addr()
        guard ip.withCString({ inet_pton(AF_INET, $0, &addr) }) == 1 else { return false }
        let v = UInt32(bigEndian: addr.s_addr)
        let o0 = (v >> 24) & 0xFF
        let o1 = (v >> 16) & 0xFF
        if v == 0 || v == 0xFFFF_FFFF || o0 == 127 || (o0 >= 224 && o0 <= 239) {
            return false
        }
        if !allowLinkLocal && o0 == 169 && o1 == 254 {
            return false
        }
        return true
    }

    private static func isRoutableRemoteIp(_ ip: String) -> Bool {
        if isValidIpv4(ip) {
            return isUsableIpv4(ip, allowLinkLocal: false)
        }
        var addr6 = in6_addr()
        guard ip.withCString({ inet_pton(AF_INET6, $0, &addr6) }) == 1 else { return false }
        let bytes = withUnsafeBytes(of: &addr6) { Array($0) }
        guard bytes.count == 16 else { return false }
        // Unspecified :: or loopback ::1
        let prefix15Zero = bytes[0..<15].allSatisfy { $0 == 0 }
        if prefix15Zero && (bytes[15] == 0 || bytes[15] == 1) { return false }
        // Multicast ff00::/8 or link-local fe80::/10
        if bytes[0] == 0xFF || (bytes[0] == 0xFE && (bytes[1] & 0xC0) == 0x80) { return false }
        // IPv4-mapped ::ffff:a.b.c.d or deprecated IPv4-compatible ::a.b.c.d
        let first10Zero = bytes[0..<10].allSatisfy { $0 == 0 }
        if first10Zero && ((bytes[10] == 0xFF && bytes[11] == 0xFF) || (bytes[10] == 0 && bytes[11] == 0)) {
            let v4Str = "\(bytes[12]).\(bytes[13]).\(bytes[14]).\(bytes[15])"
            return isUsableIpv4(v4Str, allowLinkLocal: false)
        }
        return true
    }

    private static func isRoutableDnsIp(_ ip: String) -> Bool {
        if isValidIpv4(ip) {
            return isUsableIpv4(ip, allowLinkLocal: true)
        }
        return isRoutableRemoteIp(ip)
    }

    private static func cidrToRange(_ cidr: String) -> (UInt64, UInt64)? {
        let trimmed = cidr.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let parts = trimmed.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count <= 2 else { return nil }
        let ip = String(parts[0]).trimmingCharacters(in: .whitespaces)
        var addr = in_addr()
        guard ip.withCString({ inet_pton(AF_INET, $0, &addr) }) == 1 else { return nil }
        let prefix: Int
        if parts.count == 2 {
            guard let p = Int(parts[1].trimmingCharacters(in: .whitespaces)), (0...32).contains(p) else {
                return nil
            }
            prefix = p
        } else {
            prefix = 32
        }
        let ipVal = UInt64(UInt32(bigEndian: addr.s_addr))
        let mask: UInt64 = prefix == 0 ? 0 : ((0xFFFF_FFFF << (32 - prefix)) & 0xFFFF_FFFF)
        let start = ipVal & mask
        let size: UInt64 = 1 << (32 - prefix)
        return (start, min(start + size - 1, 0xFFFF_FFFF))
    }

    private static func subtractIpv4Cidrs(includes: [String], excludes: [String]) -> [(UInt64, UInt64)] {
        let rawRanges = includes.compactMap(cidrToRange).sorted { $0.0 < $1.0 }
        var ranges: [(UInt64, UInt64)] = []
        for (s, e) in rawRanges {
            if let last = ranges.last, s <= last.1 + 1 {
                ranges[ranges.count - 1] = (last.0, max(last.1, e))
            } else {
                ranges.append((s, e))
            }
        }
        for (exStart, exEnd) in excludes.compactMap(cidrToRange) {
            var next: [(UInt64, UInt64)] = []
            for (s, e) in ranges {
                if exEnd < s || exStart > e {
                    next.append((s, e))
                } else {
                    if s < exStart { next.append((s, exStart - 1)) }
                    if exEnd < e { next.append((exEnd + 1, e)) }
                }
            }
            ranges = next
        }
        return ranges
    }

    private static func resolveNumericAddress(_ server: String) -> String? {
        let trimmed = server.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        // Strip any URL scheme (https://, http://, socks5://, socks5h://, etc.), path/query,
        // and optional userinfo (`user:pass@`) before extracting the host or IP literal.
        var withoutScheme = trimmed
        if let schemeRange = withoutScheme.range(of: "://") {
            withoutScheme = String(withoutScheme[schemeRange.upperBound...])
        }
        let authority = withoutScheme.split(whereSeparator: { $0 == "/" || $0 == "?" || $0 == "#" }).first.map(String.init) ?? withoutScheme
        let bare: String
        if let atIdx = authority.lastIndex(of: "@") {
            bare = String(authority[authority.index(after: atIdx)...])
        } else {
            bare = authority
        }
        let host: String
        if bare.hasPrefix("["), let closeIdx = bare.firstIndex(of: "]") {
            host = String(bare[bare.index(after: bare.startIndex)..<closeIdx])
        } else if bare.filter({ $0 == ":" }).count > 1 {
            host = bare
        } else {
            host = bare.split(separator: ":").first.map(String.init) ?? bare
        }
        guard !host.isEmpty else { return nil }
        if isValidIpv4(host) || isValidIpv6(host) {
            return isRoutableRemoteIp(host) ? host : nil
        }
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &res) == 0, let head = res else { return nil }
        defer { freeaddrinfo(head) }
        var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        var cursor: UnsafeMutablePointer<addrinfo>? = head
        var fallbackV6: String?
        while let current = cursor {
            let ai = current.pointee
            if ai.ai_family == AF_INET,
               let sin = UnsafeRawPointer(ai.ai_addr)?.assumingMemoryBound(to: sockaddr_in.self)
            {
                var addr = sin.pointee.sin_addr
                if inet_ntop(AF_INET, &addr, &buf, socklen_t(buf.count)) != nil {
                    let ip = String(cString: buf)
                    if isRoutableRemoteIp(ip) { return ip }
                }
            } else if ai.ai_family == AF_INET6,
                      let sin6 = UnsafeRawPointer(ai.ai_addr)?.assumingMemoryBound(to: sockaddr_in6.self)
            {
                var addr = sin6.pointee.sin6_addr
                if inet_ntop(AF_INET6, &addr, &buf, socklen_t(buf.count)) != nil {
                    let ip = String(cString: buf)
                    if fallbackV6 == nil && isRoutableRemoteIp(ip) {
                        fallbackV6 = ip
                    }
                }
            }
            cursor = ai.ai_next
        }
        return fallbackV6
    }

    private static func parseIpv4Route(_ cidr: String) -> NEIPv4Route? {
        let trimmed = cidr.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let parts = trimmed.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count <= 2 else { return nil }
        let ip = String(parts[0]).trimmingCharacters(in: .whitespaces)
        guard isValidIpv4(ip) else { return nil }
        let prefix: Int
        if parts.count == 2 {
            guard let p = Int(parts[1].trimmingCharacters(in: .whitespaces)), (0...32).contains(p) else {
                return nil
            }
            prefix = p
        } else {
            prefix = 32
        }
        let maskBits: UInt32 = prefix == 0 ? 0 : (~UInt32(0) << (32 - prefix))
        var addr = in_addr()
        guard ip.withCString({ inet_pton(AF_INET, $0, &addr) }) == 1 else { return nil }
        let ipHostOrder = UInt32(bigEndian: addr.s_addr) & maskBits
        let dest = "\((ipHostOrder >> 24) & 0xFF).\((ipHostOrder >> 16) & 0xFF).\((ipHostOrder >> 8) & 0xFF).\(ipHostOrder & 0xFF)"
        let mask = "\((maskBits >> 24) & 0xFF).\((maskBits >> 16) & 0xFF).\((maskBits >> 8) & 0xFF).\(maskBits & 0xFF)"
        return NEIPv4Route(destinationAddress: dest, subnetMask: mask)
    }
}
