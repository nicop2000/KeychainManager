import Foundation
import LocalAuthentication
import Security

/// Stores items on this device only, readable solely after a biometric match.
/// Enrolling a new face or finger makes the stored items unreadable for good.
///
/// Give it a service name of its own: listing or wiping the generic items of the same service
/// would otherwise run into items that need a match to be read.
public final class BiometricItemsManager: BiometricItemsManagerProtocol, Sendable {

    public let serviceName: String
    public let accessGroup: String?

    public init(serviceName: String, accessGroup: String? = nil) {
        self.serviceName = serviceName
        self.accessGroup = accessGroup
    }

    public func saveItem<T: Encodable>(item: T, key: String) throws {
        let data = try JSONEncoder().encode(item)
        var error: Unmanaged<CFError>?
        guard let accessControl = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .biometryCurrentSet, &error) else {
            error?.release()
            throw KeychainError.param
        }
        try deleteItem(key: key)
        var query = buildQueryDict(key: key)
        query[kSecAttrAccessControl as String] = accessControl
        query[kSecValueData as String] = data
        let result = SecItemAdd(query as CFDictionary, nil)
        if result != errSecSuccess {
            throw KeychainError.convert(result)
        }
    }

    public func hasItem(key: String) -> Bool {
        let context = LAContext()
        context.interactionNotAllowed = true
        var query = buildQueryDict(key: key)
        query[kSecUseAuthenticationContext as String] = context
        let result = SecItemCopyMatching(query as CFDictionary, nil)
        return result == errSecSuccess || result == errSecInteractionNotAllowed
    }

    public func fetchItem<T: Decodable>(key: String, reason: String) async throws -> T {
        try await fetchItem(key: key, reason: reason, context: LAContext())
    }

    /// Asks in the given context. On macOS, one that belongs to an `LAAuthenticationView` waits for the finger
    /// in that view and brings up no dialog. A context asks once: take a new one for every call.
    public func fetchItem<T: Decodable>(key: String, reason: String, context: LAContext) async throws -> T {
        // The match is checked here first and the same context then opens the item, so there is one prompt.
        // The keychain's own check is what protects the item on a device; the simulator does not enforce it.
        do {
            guard try await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) else {
                throw KeychainError.authFailed
            }
        } catch let error as LAError where [.userCancel, .appCancel, .systemCancel].contains(error.code) {
            throw KeychainError.userCanceled
        } catch is LAError {
            throw KeychainError.authFailed
        }
        var query = buildQueryDict(key: key)
        query[kSecReturnData as String] = true
        query[kSecUseAuthenticationContext as String] = context
        var item: CFTypeRef?
        let result = SecItemCopyMatching(query as CFDictionary, &item)
        if result != errSecSuccess {
            throw KeychainError.convert(result)
        }
        guard let data = item as? Data else {
            throw KeychainError.invalidData
        }
        return try JSONDecoder().decode(T.self, from: data)
    }

    public func deleteItem(key: String) throws {
        let result = SecItemDelete(buildQueryDict(key: key) as CFDictionary)
        if result != errSecSuccess && result != errSecItemNotFound {
            throw KeychainError.convert(result)
        }
    }

    private func buildQueryDict(key: String) -> KeychainDict {
        var query: KeychainDict = [
            kSecClass as String: ItemType.generic.rawValue,
            kSecAttrService as String: serviceName,
            kSecAttrAccount as String: key,
            kSecAttrSynchronizable as String: false,
            kSecUseDataProtectionKeychain as String: true,
        ]
        if let accessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
        }
        return query
    }
}
