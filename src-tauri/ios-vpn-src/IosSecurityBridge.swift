import Foundation
import LocalAuthentication
import Security

/// Hardware-backed iOS Keychain & Biometric (Face ID / Touch ID) vault shared between
/// the main GPClient Open iOS app and `PacketTunnelProvider` via App Group Keychain Sharing.
public enum IosSecurityBridge {
    private static let serviceName = "org.gpclientopen.ios.vault"
    private static let accessGroup = "group.org.gpclientopen.ios"

    @discardableResult
    public static func saveSecret(account: String, secret: String) -> Bool {
        guard let data = secret.data(using: .utf8) else { return false }
        deleteSecret(account: account)

        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: serviceName,
            kSecAttrAccount as String: account,
            kSecAttrAccessGroup as String: accessGroup,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            kSecValueData as String: data
        ]
        return SecItemAdd(query as CFDictionary, nil) == errSecSuccess
    }

    public static func loadSecret(account: String) -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: serviceName,
            kSecAttrAccount as String: account,
            kSecAttrAccessGroup as String: accessGroup,
            kSecReturnData as String: kCFBooleanTrue as Any,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var result: AnyObject?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let data = result as? Data
        else {
            return nil
        }
        return String(data: data, encoding: .utf8)
    }

    @discardableResult
    public static func deleteSecret(account: String) -> Bool {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: serviceName,
            kSecAttrAccount as String: account,
            kSecAttrAccessGroup as String: accessGroup
        ]
        let status = SecItemDelete(query as CFDictionary)
        return status == errSecSuccess || status == errSecItemNotFound
    }

    public static func isBiometricAvailable() -> Bool {
        let ctx = LAContext()
        var err: NSError?
        return ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err)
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

// MARK: - C-ABI Keychain hooks exported to Rust (`storage.rs` / `ios_ffi.rs`)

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

@_cdecl("gpclient_swift_free_string")
public func gpclient_swift_free_string(_ ptr: UnsafeMutablePointer<CChar>?) {
    if let ptr {
        let len = strlen(ptr)
        if len > 0 {
            memset(ptr, 0, len)
        }
        free(ptr)
    }
}
