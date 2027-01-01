import Darwin
import Foundation
import LocalAuthentication
import Security

/// Hardware-backed iOS Keychain & Biometric (Face ID / Touch ID) vault shared between
/// the main GPClient Open iOS app and `PacketTunnelProvider` via App Group Keychain Sharing.
public enum IosSecurityBridge {
    private static let serviceName = "org.gpclientopen.ios.vault"
    private static let accessGroupSuffix = "group.org.gpclientopen.ios"
    private static let biometricLock = NSLock()
    private static let accessGroupLock = NSLock()
    private static var cachedAccessGroup: String?
    private static var accessGroupResolved = false

    public static func acquireBiometricLock() -> Bool {
        biometricLock.try()
    }

    public static func releaseBiometricLock() {
        biometricLock.unlock()
    }

    /// Resolves `<TeamID>.group.org.gpclientopen.ios` at runtime:
    /// 1) Checks Info.plist `TeamIdentifierPrefix` / `AppIdentifierPrefix` if expanded by Xcode.
    /// 2) Probes Apple's Keychain access group via a temporary generic password item to read the
    ///    actual code-signed Team ID prefix (works identically in Main App and PacketTunnelExtension
    ///    even when Xcode does not expand `$(AppIdentifierPrefix)` in Info.plist).
    /// Fails closed (`nil`) if no valid Team ID prefix can be resolved.
    private static func resolvedAccessGroup() -> String? {
        accessGroupLock.lock()
        if accessGroupResolved {
            let cached = cachedAccessGroup
            accessGroupLock.unlock()
            return cached
        }
        accessGroupLock.unlock()

        let resolved = resolveFromInfoPlist() ?? resolveViaKeychainProbe()

        accessGroupLock.lock()
        cachedAccessGroup = resolved
        accessGroupResolved = true
        accessGroupLock.unlock()
        return resolved
    }

    private static func resolveFromInfoPlist() -> String? {
        for key in ["TeamIdentifierPrefix", "AppIdentifierPrefix"] {
            if let rawPrefix = Bundle.main.object(forInfoDictionaryKey: key) as? String {
                let trimmed = rawPrefix.trimmingCharacters(in: .whitespacesAndNewlines)
                let clean = trimmed.hasSuffix(".") ? String(trimmed.dropLast()) : trimmed
                if !clean.isEmpty
                    && !clean.contains("$(")
                    && clean.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber) })
                {
                    return "\(clean).\(accessGroupSuffix)"
                }
            }
        }
        return nil
    }

    private static func resolveViaKeychainProbe() -> String? {
        let probeService = "org.gpclientopen.ios.prefix-probe"
        let probeAccount = "prefix-probe-\(UUID().uuidString)"
        let deleteQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: probeService,
            kSecAttrAccount as String: probeAccount
        ]
        var addQuery = deleteQuery
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        addQuery[kSecValueData as String] = Data([0x01])
        addQuery[kSecReturnAttributes as String] = kCFBooleanTrue as Any

        var result: AnyObject?
        let status = SecItemAdd(addQuery as CFDictionary, &result)
        defer { SecItemDelete(deleteQuery as CFDictionary) }

        if status != errSecSuccess {
            var fetchQuery = deleteQuery
            fetchQuery[kSecReturnAttributes as String] = kCFBooleanTrue as Any
            fetchQuery[kSecMatchLimit as String] = kSecMatchLimitOne
            guard SecItemCopyMatching(fetchQuery as CFDictionary, &result) == errSecSuccess else {
                return nil
            }
        }
        guard let attrs = result as? [String: Any],
              let fullGroup = attrs[kSecAttrAccessGroup as String] as? String,
              let dotIdx = fullGroup.firstIndex(of: ".")
        else {
            return nil
        }
        let prefix = String(fullGroup[..<dotIdx]).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !prefix.isEmpty,
              prefix.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber) })
        else {
            return nil
        }
        return "\(prefix).\(accessGroupSuffix)"
    }

    private static func baseQuery(account: String) -> [String: Any]? {
        guard let group = resolvedAccessGroup() else {
            return nil
        }
        return [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: serviceName,
            kSecAttrAccount as String: account,
            kSecAttrAccessGroup as String: group
        ]
    }

    private static func wipeMutableData(_ buf: NSMutableData) {
        if buf.length > 0 {
            _ = memset_s(buf.mutableBytes, buf.length, 0, buf.length)
        }
    }

    @discardableResult
    public static func saveSecret(account: String, secret: String) -> Bool {
        guard let match = baseQuery(account: account) else { return false }
        var utf8 = Array(secret.utf8)
        let mutableBuf = NSMutableData(bytes: utf8, length: utf8.count)
        defer {
            utf8.withUnsafeMutableBytes { raw in
                if let base = raw.baseAddress, raw.count > 0 {
                    _ = memset_s(base, raw.count, 0, raw.count)
                }
            }
            wipeMutableData(mutableBuf)
        }

        let updateAttrs: [String: Any] = [
            kSecValueData as String: mutableBuf,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]
        let updateStatus = SecItemUpdate(match as CFDictionary, updateAttrs as CFDictionary)
        if updateStatus == errSecSuccess {
            return true
        }
        if updateStatus != errSecItemNotFound {
            return false
        }

        var addQuery = match
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        addQuery[kSecValueData as String] = mutableBuf
        return SecItemAdd(addQuery as CFDictionary, nil) == errSecSuccess
    }

    public static func loadSecret(account: String) -> String? {
        guard var query = baseQuery(account: account) else { return nil }
        query[kSecReturnData as String] = kCFBooleanTrue as Any
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: AnyObject?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let nsData = result as? NSData
        else {
            return nil
        }
        // Copy into a uniquely owned NSMutableData so Darwin memset_s wipes in place without CoW.
        let copyBuf = NSMutableData(data: nsData as Data)
        result = nil
        defer { wipeMutableData(copyBuf) }
        return String(data: copyBuf as Data, encoding: .utf8)
    }

    @discardableResult
    public static func deleteSecret(account: String) -> Bool {
        guard let query = baseQuery(account: account) else { return false }
        let status = SecItemDelete(query as CFDictionary)
        return status == errSecSuccess || status == errSecItemNotFound
    }

    public static func isBiometricAvailable() -> Bool {
        let ctx = LAContext()
        var err: NSError?
        return ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &err)
    }

    public static func authenticateBiometric(reason: String, completion: @escaping (Bool) -> Void) {
        let ctx = LAContext()
        ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { ok, _ in
            DispatchQueue.main.async {
                completion(ok)
            }
        }
    }
}

// MARK: - C-ABI Keychain & Biometric hooks exported to Rust (`storage.rs` / `ios_ffi.rs`)

@_cdecl("gpclient_swift_keychain_set")
public func gpclient_swift_keychain_set(
    _ accountPtr: UnsafePointer<CChar>?,
    _ secretPtr: UnsafePointer<CChar>?
) -> Int32 {
    guard let accountPtr, let secretPtr else { return -1 }
    let account = String(cString: accountPtr)
    let secret = String(cString: secretPtr)
    return IosSecurityBridge.saveSecret(account: account, secret: secret) ? 0 : -2
}

@_cdecl("gpclient_swift_keychain_get")
public func gpclient_swift_keychain_get(_ accountPtr: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    guard let accountPtr else { return nil }
    let account = String(cString: accountPtr)
    guard let value = IosSecurityBridge.loadSecret(account: account) else { return nil }
    return strdup(value)
}

@_cdecl("gpclient_swift_keychain_delete")
public func gpclient_swift_keychain_delete(_ accountPtr: UnsafePointer<CChar>?) -> Int32 {
    guard let accountPtr else { return -1 }
    let account = String(cString: accountPtr)
    return IosSecurityBridge.deleteSecret(account: account) ? 0 : -2
}

@_cdecl("gpclient_swift_biometric_available")
public func gpclient_swift_biometric_available() -> Int32 {
    return IosSecurityBridge.isBiometricAvailable() ? 1 : 0
}

@_cdecl("gpclient_swift_authenticate_biometric")
public func gpclient_swift_authenticate_biometric(_ reasonPtr: UnsafePointer<CChar>?) -> Int32 {
    if Thread.isMainThread {
        return 0
    }
    guard IosSecurityBridge.acquireBiometricLock() else {
        return 0
    }
    defer { IosSecurityBridge.releaseBiometricLock() }
    let rawReason = reasonPtr.map { String(cString: $0).trimmingCharacters(in: .whitespacesAndNewlines) } ?? ""
    let reason = rawReason.isEmpty ? "Verify your identity." : rawReason
    let sem = DispatchSemaphore(value: 0)
    let lock = NSLock()
    var granted = false
    let ctx = LAContext()
    ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { ok, _ in
        lock.lock()
        granted = ok
        lock.unlock()
        sem.signal()
    }
    if sem.wait(timeout: .now() + .seconds(60)) == .timedOut {
        ctx.invalidate()
        return 0
    }
    lock.lock()
    defer { lock.unlock() }
    return granted ? 1 : 0
}

@_cdecl("gpclient_swift_free_string")
public func gpclient_swift_free_string(_ ptr: UnsafeMutablePointer<CChar>?) {
    if let ptr {
        let len = strlen(ptr)
        if len > 0 {
            _ = memset_s(ptr, len, 0, len)
        }
        free(ptr)
    }
}
