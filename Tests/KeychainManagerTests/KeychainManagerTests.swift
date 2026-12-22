import XCTest
@testable import KeychainManager

final class KeychainManagerTests: XCTestCase {
    func testKeychainManagerProtocolExposesConfiguredValues() {
        let manager = KeychainManager(serviceName: "service", accessGroup: "group")
        assertKeychainManagerProtocolConformance(manager)
    }

    func testGenericItemsProtocolExposesConfiguredValues() {
        let manager = KeychainManager(serviceName: "service", accessGroup: "group")
        let genericItems: any GenericItemsManagerProtocol = manager.genericItems

        XCTAssertEqual(genericItems.serviceName, "service")
        XCTAssertEqual(genericItems.accessGroup, "group")
    }

    func testMockKeepsSyncedAndLocalCopiesApart() throws {
        let items = KeychainManagerMock(serviceName: "service", accessGroup: nil).genericItems
        try items.saveItem(item: "local", key: "key", accessLevel: .whenUnlocked, synchronize: false, updateWhenExists: true)
        try items.saveItem(item: "synced", key: "key", accessLevel: .whenUnlocked, synchronize: true, updateWhenExists: true)

        let local: String = try items.fetchItem(key: "key", accessLevel: nil, synchronize: false, attributes: nil)
        let synced: String = try items.fetchItem(key: "key", accessLevel: nil, synchronize: true, attributes: nil)
        XCTAssertEqual(local, "local")
        XCTAssertEqual(synced, "synced")
    }

    func testMockDeletesOnlyTheRequestedCopy() throws {
        let items = KeychainManagerMock(serviceName: "service", accessGroup: nil).genericItems
        try items.saveItem(item: "local", key: "key", accessLevel: .whenUnlocked, synchronize: false, updateWhenExists: true)
        try items.saveItem(item: "synced", key: "key", accessLevel: .whenUnlocked, synchronize: true, updateWhenExists: true)

        try items.deleteItem(key: "key", accessLevel: nil, synchronize: true, attributes: nil)

        let remaining: String = try items.fetchItem(key: "key", accessLevel: nil)
        XCTAssertEqual(remaining, "local")
        XCTAssertThrowsError(try items.deleteItem(key: "key", accessLevel: nil, synchronize: true, attributes: nil)) { error in
            XCTAssertEqual(error as? KeychainError, .itemNotFound)
        }
    }

    func testMockDeleteWithoutFlagRemovesEveryCopy() throws {
        let items = KeychainManagerMock(serviceName: "service", accessGroup: nil).genericItems
        try items.saveItem(item: "local", key: "key", accessLevel: .whenUnlocked, synchronize: false, updateWhenExists: true)
        try items.saveItem(item: "synced", key: "key", accessLevel: .whenUnlocked, synchronize: true, updateWhenExists: true)

        try items.deleteItem(key: "key", accessLevel: nil)

        XCTAssertTrue(items.allKeys().isEmpty)
    }

    private func assertKeychainManagerProtocolConformance<T: KeychainManagerProtocol>(_ manager: T) {
        XCTAssertEqual(manager.serviceName, "service")
        XCTAssertEqual(manager.accessGroup, "group")
    }
}
