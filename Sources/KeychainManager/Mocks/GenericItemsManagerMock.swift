import Foundation
public class GenericItemsManagerMock: GenericItemsManagerProtocol {
    public let serviceName: String
    
    public let accessGroup: String?
    
    private var storedItems: [String: [Bool: Data]] = [:]

    public func saveItem<T>(item: T, key: String, accessLevel: KeychainItemAccessLevel, synchronize: Bool, updateWhenExists: Bool, attributes: ItemAttributes?) throws where T : Encodable {
        if storedItems[key]?[synchronize] != nil && !updateWhenExists {
            throw KeychainError.duplicateItem
        }
        storedItems[key, default: [:]][synchronize] = try JSONEncoder().encode(item)
    }

    public func fetchItem<T>(key: String, accessLevel: KeychainItemAccessLevel?, synchronize: Bool?, attributes: ItemAttributes?) throws -> T where T : Decodable {
        let copies = storedItems[key] ?? [:]
        let stored = synchronize.map { copies[$0] } ?? copies[true] ?? copies[false]
        guard let data = stored else {
            throw KeychainError.itemNotFound
        }
        return try JSONDecoder().decode(T.self, from: data)
    }

    public func updateItemData<T>(with item: T, key: String, accessLevel: KeychainItemAccessLevel, synchronize: Bool, attributes: ItemAttributes?) throws where T : Encodable {
        guard storedItems[key]?[synchronize] != nil else {
            throw KeychainError.itemNotFound
        }
        storedItems[key]?[synchronize] = try JSONEncoder().encode(item)
    }

    public func deleteItem(key: String, accessLevel: KeychainItemAccessLevel?, synchronize: Bool?, attributes: ItemAttributes?) throws {
        let copies = storedItems[key] ?? [:]
        let remaining = synchronize.map { flag in copies.filter { $0.key != flag } } ?? [:]
        guard remaining.count < copies.count else {
            throw KeychainError.itemNotFound
        }
        storedItems[key] = remaining.isEmpty ? nil : remaining
    }

    public func allKeys() -> Set<String> {
        Set(storedItems.keys)
    }

    public func deleteAllFromKeychain() throws {
        storedItems.removeAll()
    }

    init(serviceName: String, accessGroup: String?) {
        self.serviceName = serviceName
        self.accessGroup = accessGroup
    }
}
