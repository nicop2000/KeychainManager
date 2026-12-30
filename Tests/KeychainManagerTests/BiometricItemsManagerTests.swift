import XCTest
@testable import KeychainManager

final class BiometricItemsManagerTests: XCTestCase {
    func testMockReturnsWhatWasSavedLast() async throws {
        let items = BiometricItemsManagerMock(serviceName: "service")
        try items.saveItem(item: "first", key: "key")
        try items.saveItem(item: "second", key: "key")

        let fetched: String = try await items.fetchItem(key: "key", reason: "")
        XCTAssertEqual(fetched, "second")
        XCTAssertTrue(items.hasItem(key: "key"))
    }

    func testMockRefusesWithoutAMatch() async throws {
        let items = BiometricItemsManagerMock(serviceName: "service")
        try items.saveItem(item: "secret", key: "key")
        items.matches = false

        do {
            let _: String = try await items.fetchItem(key: "key", reason: "")
            XCTFail("fetched without a match")
        } catch {
            XCTAssertEqual(error as? KeychainError, .authFailed)
        }
    }

    func testMockForgetsDeletedItems() async throws {
        let items = BiometricItemsManagerMock(serviceName: "service")
        try items.saveItem(item: "secret", key: "key")
        try items.deleteItem(key: "key")

        XCTAssertFalse(items.hasItem(key: "key"))
        do {
            let _: String = try await items.fetchItem(key: "key", reason: "")
            XCTFail("fetched a deleted item")
        } catch {
            XCTAssertEqual(error as? KeychainError, .itemNotFound)
        }
    }

    func testNothingIsStoredUnderAnUnusedKey() throws {
        let items = BiometricItemsManager(serviceName: "BiometricItemsManagerTests")

        XCTAssertFalse(items.hasItem(key: "unused"))
        do {
            try items.deleteItem(key: "unused")
        } catch KeychainError.missingEntitlement {
            throw XCTSkip("The data protection keychain is open to signed apps only")
        }
    }
}

@MainActor
private final class MainActorOwner {
    let items = BiometricItemsManager(serviceName: "BiometricItemsManagerTests")

    func fetch() async throws -> String {
        try await items.fetchItem(key: "unused", reason: "")
    }
}
