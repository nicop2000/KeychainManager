import Foundation

/// Items that stay on this device and can only be read after a biometric match.
public protocol BiometricItemsManagerProtocol {
    var serviceName: String { get }
    var accessGroup: String? { get }

    /// Stores the item in place of any earlier one under the same key.
    func saveItem<T: Encodable>(item: T, key: String) throws

    /// Whether an item is stored under the key. Asks for no biometric match.
    func hasItem(key: String) -> Bool

    /// Asks for a biometric match and returns the item.
    /// - Parameter reason: The text the system shows with its prompt.
    func fetchItem<T: Decodable>(key: String, reason: String) async throws -> T

    func deleteItem(key: String) throws
}
