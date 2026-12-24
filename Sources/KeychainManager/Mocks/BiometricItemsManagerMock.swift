import Foundation

/// Keeps the items in memory and answers every request for a match with `matches`.
public final class BiometricItemsManagerMock: BiometricItemsManagerProtocol {
    public let serviceName: String
    public let accessGroup: String?
    public var matches = true
    private var items: [String: Data] = [:]

    public init(serviceName: String, accessGroup: String? = nil) {
        self.serviceName = serviceName
        self.accessGroup = accessGroup
    }

    public func saveItem<T: Encodable>(item: T, key: String) throws {
        items[key] = try JSONEncoder().encode(item)
    }

    public func hasItem(key: String) -> Bool {
        items[key] != nil
    }

    public func fetchItem<T: Decodable>(key: String, reason: String) async throws -> T {
        guard matches else { throw KeychainError.authFailed }
        guard let data = items[key] else { throw KeychainError.itemNotFound }
        return try JSONDecoder().decode(T.self, from: data)
    }

    public func deleteItem(key: String) throws {
        items[key] = nil
    }
}
