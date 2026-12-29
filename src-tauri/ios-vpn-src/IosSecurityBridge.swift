import Darwin
import Foundation
import LocalAuthentication
import Security

/// Hardware-backed iOS Keychain & Biometric (Face ID / Touch ID) vault shared between
/// the main GPClient Open iOS app and `PacketTunnelProvider` via App Group Keychain Sharing.
public enum IosSecurityBridge {
    private static let serviceName = "org.gpclientopen.ios.vault"
    private static let accessGroupSuffix = "group.org.gpclientopen.ios"

    /// Resolves `$(AppIdentifierPrefix)group.org.gpclientopen.ios` from Info.plist at runtime
    /// so signed iOS devices do not fail with `errSecMissingEntitlement (-34018)`.
    private static func resolvedAccessGroup() -> String? {
        if let prefix = Bundle.main.object(forInfoDictionaryKey: "AppIdentifierPrefix") as? String,
           !prefix.isEmpty,
           !prefix.contains("$(")
        {
            return "\(prefix)\(accessGroupSuffix)"
        }
        return nil
    }

    private static func baseQuery(account: String) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: serviceName,
            kSecAttrAccount as String: account
        ]
        if let group = resolvedAccessGroup() {
            query[kSecAttrAccessGroup as String] = group
        }
        return query
    }

    @discardableResult
    public static func saveSecret(account: String, secret: String) -> Bool {
        guard var data = secret.data(using: .utf8) else { return false }
        defer {
            data.resetBytes(in: 0..<data.count)
        }

        let match = baseQuery(account: account)
        let updateAttrs: [String: Any] = [
            kSecValueData as String: data,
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
        addQuery[kSecValueData as String] = data
        return SecItemAdd(addQuery as CFDictionary, nil) == errSecSuccess
    }

    public static func loadSecret(account: String) -> String? {
        var query = baseQuery(account: account)
        query[kSecReturnData as String] = kCFBooleanTrue as Any
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: AnyObject?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              var data = result as? Data
        else {
            return nil
        }
        defer {
            data.resetBytes(in: 0..<data.count)
        }
        return String(data: data, encoding: .utf8)
    }

    @discardableResult
    public static func deleteSecret(account: String) -> Bool {
        let query = baseQuery(account: account)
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
    let reason = reasonPtr.map { String(cString: $0) } ?? "Verify your identity."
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
