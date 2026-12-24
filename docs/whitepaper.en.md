# KeychainManager: what the package does with your secrets

This paper is for Swift developers who are deciding whether to use KeychainManager, and for reviewers who want to know what happens to the values it receives. It describes the state of the code at commit `c69ae78`. Numbers in brackets refer to the sources at the end. Statements without a number come from reading the package's code or from tests named in the text.

## What the package is for

KeychainManager is a Swift wrapper around Apple's keychain functions `SecItemAdd`, `SecItemCopyMatching`, `SecItemUpdate` and `SecItemDelete`. It stores `Codable` values as generic password items and reads them back as typed values. It has under 1,000 lines including tests, no third-party dependencies and no network code of its own.

The package adds no encryption. It encodes a value as JSON and hands the bytes to the system. Protection comes from the system keychain, an encrypted database for small amounts of data [1], and from the access level you choose. On iOS, the system encrypts the value of an item with a separate key per item, and using that key requires the Secure Enclave [2].

The package does not manage cryptographic keys, certificates or internet passwords. `ItemType` has one case, `generic`, which maps to `kSecClassGenericPassword`.

## The model

An item is addressed by these properties:

| Property | Where you set it | Meaning |
|---|---|---|
| Service name | Initializer of the manager | Groups the items of one app or feature |
| Key | Each call | Stored as the account of the item |
| Access group | Initializer, optional | Names the group of apps that may read the item |
| Synchronization flag | Each call on generic items | Separates the iCloud copy from the local copy |

Apple defines the same four attributes as the composite primary key of a generic password item [3]. The access level is not part of that key. One key can therefore exist twice, once synced and once local, but not twice with different access levels.

Without an access group, the system puts a new item into the app's first access group. Searches, updates and deletions then cover all access groups of the app [4].

`KeychainManager` offers the generic items through `genericItems`. `BiometricItemsManager` is a separate class that you create yourself.

```swift
import KeychainManager

struct Session: Codable {
	let token: String
	let userID: Int
}

func example() throws {
	let keychain = KeychainManager(serviceName: "com.example.app")
	try keychain.genericItems.saveItem(
		item: Session(token: "abc", userID: 7),
		key: "session",
		accessLevel: .whenUnlockedThisDeviceOnly,
		synchronize: false
	)
	let session: Session = try keychain.genericItems.fetchItem(key: "session", synchronize: false)
	try keychain.genericItems.deleteItem(key: "session", synchronize: false)
	_ = session
}
```

Pass `accessLevel` and `synchronize` explicitly when you save. The defaults are `.whenUnlocked` and `true`, so a call without these arguments creates an item that is marked for iCloud Keychain. Apple's own default is the opposite: items do not sync unless the app asks for it [5].

## Access levels

`KeychainItemAccessLevel` has five cases. Each maps to one system constant.

| Case | Readable | Backup and new device |
|---|---|---|
| `afterFirstUnlock` | From the first unlock after a restart until the next restart | Moves to a new device with an encrypted backup [6] |
| `afterFirstUnlockThisDeviceOnly` | As above | Does not move to a new device [7] |
| `whenUnlocked` | While the device is unlocked | Moves to a new device with an encrypted backup [8] |
| `whenUnlockedThisDeviceOnly` | While the device is unlocked | Does not move to a new device [9] |
| `whenPasscodeSetThisDeviceOnly` | While the device is unlocked, and only if a passcode is set | Not backed up [2]. Deleted when the passcode is removed [10] |

A device without a passcode always counts as unlocked [11]. On such a device, `whenUnlocked` restricts nothing.

"This device only" does not mean that the item is missing from every backup. Except for the passcode level, the system protects these items in the backup with a key bound to the device [2]. They can return to the device that created the backup, but not to another one [11]. The comments in the package's source are shorter here and say that encrypted backups do not contain these items.

Synced items cannot use a level whose system constant ends in `ThisDeviceOnly` [12]. The package does not check this combination, and its default for `synchronize` is `true`. If you choose a device-only level, also pass `synchronize: false`.

## Synchronization through iCloud Keychain

Synced items are encrypted so that only devices in the user's circle of trust can decrypt them, and Apple cannot [5]. An update or a deletion of a synced item affects its copies on all devices [13].

| Call | `true` | `false` | `nil` | Default |
|---|---|---|---|---|
| `saveItem` | Writes the synced copy | Writes the local copy | Not possible | `true` |
| `updateItemData` | Changes the synced copy | Changes the local copy | Not possible | `true` |
| `fetchItem` | Reads the synced copy | Reads the local copy | Reads either copy | `nil` |
| `deleteItem` | Deletes the synced copy | Deletes the local copy | Deletes both copies | `nil` |

Saving with one flag leaves the other copy as it is. If both copies exist, `fetchItem` with `nil` returns the first match that the system finds [14]. The package defines no order, so pass the flag whenever both copies can exist.

### Saving over an existing item

If the item already exists and `updateWhenExists` is `true`, `saveItem` updates its value. The access level is part of that update's search. If the stored item has a different level, the update finds nothing. The package then deletes the item and adds it again with the new level.

These are separate steps. If the last one fails, the old value is gone. For a synced item, the deletion also applies to the other devices. With `updateWhenExists: false`, an existing item leads to `KeychainError.duplicateItem`.

`updateItemData` has no such fallback. It searches with the given level, `.whenUnlocked` by default, and throws `itemNotFound` if the item was stored with another one.

## Biometric items

`BiometricItemsManager` stores items with the access level `whenUnlockedThisDeviceOnly` and the flag `.biometryCurrentSet`. It never syncs them. The choice has these consequences:

- **Changed enrollment invalidates the item.** This happens when a finger is added or removed for Touch ID, or when the user enrolls again for Face ID [15]. Keep another way to obtain the value, because the package cannot restore it.
- **Each read asks for a match.** `fetchItem` creates a new `LAContext`, evaluates the biometric policy and passes the same context to the keychain. The keychain accepts a context that has already been authenticated without asking again [16].
- **There is no passcode fallback.** The policy covers biometrics only. If biometrics are unavailable, not enrolled or blocked after too many attempts, the evaluation fails [17].
- **The prompt comes before the lookup.** `fetchItem` asks for a match even if no item exists under the key. Call `hasItem` first.

```swift
func readRecoveryCode() async throws -> String? {
	let items = BiometricItemsManager(serviceName: "com.example.app.biometric")
	guard items.hasItem(key: "recovery-code") else { return nil }
	do {
		return try await items.fetchItem(key: "recovery-code", reason: "Show the recovery code")
	} catch KeychainError.userCanceled {
		return nil
	}
}
```

The app needs a Face ID usage description in its `Info.plist`. Without it, the system does not let the app use Face ID [18].

`hasItem` shows no prompt. It returns `true` if the system finds the item or reports that reading it would need interaction. That answer does not promise that the item is still readable.

`saveItem` deletes an earlier item under the same key before it adds the new one. If adding fails, the earlier value is lost.

Give biometric items their own service name. With the same service name, access group and key, a local generic item and a biometric item are the same entry for the keychain. Saving the biometric item then deletes the generic one.

According to a comment in the source, the iOS simulator does not enforce the keychain's own check. We found no Apple source for this and did not test it. Test biometric protection on a device.

## Errors

`KeychainError` translates the system's `OSStatus` codes into named cases. Unknown codes become `.unexpected(OSStatus)`, so the number is kept. Three points matter to callers:

- Encoding and decoding errors arrive unchanged as `EncodingError` and `DecodingError`. A value of the wrong type does not produce a `KeychainError`.
- `BiometricItemsManager.fetchItem` turns cancellation by the user, the app or the system into `userCanceled`. Every other `LAError` becomes `authFailed`. A lockout, missing enrollment and a tap on the fallback button look the same.
- `GenericItemsManager.deleteItem` throws `itemNotFound` if nothing was there. `BiometricItemsManager.deleteItem` does not.

## Testing with the mocks

The package's library contains `KeychainManagerMock`, `GenericItemsManagerMock` and `BiometricItemsManagerMock`. They keep JSON data in memory. You get the generic mock through `KeychainManagerMock`, because its own initializer is internal.

```swift
import KeychainManager
import XCTest

final class SessionTests: XCTestCase {
	func testStoresTheToken() throws {
		let items = KeychainManagerMock(serviceName: "test", accessGroup: nil).genericItems
		try items.saveItem(
			item: "abc", key: "token", accessLevel: .whenUnlocked,
			synchronize: false, updateWhenExists: true
		)
		let token: String = try items.fetchItem(key: "token", accessLevel: nil)
		XCTAssertEqual(token, "abc")
	}
}
```

The mocks are simpler than the keychain. The generic mock ignores access levels, so an update with the wrong level succeeds. With `nil`, it prefers the synced copy, which the real class does not promise. For the biometric mock, `matches = false` makes every read throw `authFailed`. It cannot imitate cancellation or changed enrollment.

The package's nine tests cover the mocks and simple properties. One of them asks the real keychain for an unused key. No test writes to the real keychain.

## Platforms and concurrency

`Package.swift` names iOS 15 and macOS 11 as minimum versions and uses tools version 6.0. The compiler builds the package in Swift 6 language mode.

The three manager classes are not marked `Sendable`. The package has no locks and makes no statement about parallel use, and its multi-step save is not atomic. The mocks change a dictionary without synchronization.

This affects biometric items in particular. If a `@MainActor` class stores a `BiometricItemsManager` as a property and awaits `fetchItem`, Swift 6 mode rejects the call with "sending 'self.items' risks causing data races". We reproduced this with Swift 6.4.4. Creating the manager inside the method compiles.

All generic operations are synchronous. The system functions block the calling thread and can stall the user interface if called from the main thread [14][19].

### Native macOS apps

macOS has a file-based keychain and a data protection keychain. For local items, `SecItem` calls use the file-based one unless the app sets `kSecUseDataProtectionKeychain` [20]. The package does not set this key. For local items in a native Mac app, this means:

- The access level and the access group have no effect [4][12].
- Biometric protection needs the data protection keychain [20], which `BiometricItemsManager` does not request. We did not test how it behaves on a Mac. Do not rely on it there without a test of your own.
- `allKeys()` does not list local items. On macOS 27.0.1 the system rejected the query for them with `errSecParam`, and the method skips failed queries.

Mac Catalyst apps and iOS apps on a Mac always use the data protection keychain [20].

## Limits and risks

**Plain JSON.** Whoever can read the item can read the value. The package does not erase the encoded bytes from memory after use.

**A wipe has a defined scope.** `wipeKeychain()` deletes generic password items of the service name, both synced and local. It covers the given access group, or all groups of the app if none is set. Deleting synced items also removes them from the user's other devices [13]. Items under a different service name remain, including biometric items stored as recommended above. `BiometricItemsManager` has no method that deletes everything.

**A failed wipe is silent.** `wipeKeychain()` and `deleteAllFromKeychain()` are marked `throws`, but they ignore the result of the deletion. If you must be sure, read the affected keys afterwards.

**Listing is not reliable proof.** `allKeys()` returns an empty set both when there are no items and when all queries fail. It also requests the values of all items at once, a combination that Apple's documentation rules out for password items [14]. We did not measure the result on an iOS device.

**Attributes include the secret.** `getAttributesFor(key:)` returns a dictionary that also contains the stored value. Do not log it.

**Custom attributes are search terms.** Entries in `attributes` can replace the service name, key or access group of a query. In `updateItemData` they only narrow the search and are not written.

## When the package fits

The package suits iOS apps that store small `Codable` values such as tokens and settings and want to choose between synced and local storage per call. Set both the access level and the synchronization flag in every save. It is a poor fit if you need keys in the Secure Enclave, certificates, detailed biometric errors or a confirmed wipe. For local items in native Mac apps, the missing data protection setting is a reason to wait or to change the package first.

## Sources

All pages were opened on 24 December 2026.

1. Keychain services. Apple, Apple Developer Documentation. <https://developer.apple.com/documentation/security/keychain-services>
2. Keychain data protection. Apple, Apple Platform Security. <https://support.apple.com/guide/security/keychain-data-protection-secb0694df1a/web>
3. `kSecClassGenericPassword`. Apple, Apple Developer Documentation. <https://developer.apple.com/documentation/security/ksecclassgenericpassword>
4. `kSecAttrAccessGroup`. Apple, Apple Developer Documentation. <https://developer.apple.com/documentation/security/ksecattraccessgroup>
5. Secure keychain syncing. Apple, Apple Platform Security. <https://support.apple.com/guide/security/secure-keychain-syncing-sec0a319b35f/web>
6. `kSecAttrAccessibleAfterFirstUnlock`. Apple, Apple Developer Documentation. <https://developer.apple.com/documentation/security/ksecattraccessibleafterfirstunlock>
7. `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`. Apple, Apple Developer Documentation. <https://developer.apple.com/documentation/security/ksecattraccessibleafterfirstunlockthisdeviceonly>
8. `kSecAttrAccessibleWhenUnlocked`. Apple, Apple Developer Documentation. <https://developer.apple.com/documentation/security/ksecattraccessiblewhenunlocked>
9. `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`. Apple, Apple Developer Documentation. <https://developer.apple.com/documentation/security/ksecattraccessiblewhenunlockedthisdeviceonly>
10. `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly`. Apple, Apple Developer Documentation. <https://developer.apple.com/documentation/security/ksecattraccessiblewhenpasscodesetthisdeviceonly>
11. Restricting keychain item accessibility. Apple, Apple Developer Documentation. <https://developer.apple.com/documentation/security/restricting-keychain-item-accessibility>
12. `kSecAttrAccessible`. Apple, Apple Developer Documentation. <https://developer.apple.com/documentation/security/ksecattraccessible>
13. `kSecAttrSynchronizable`. Apple, Apple Developer Documentation. <https://developer.apple.com/documentation/security/ksecattrsynchronizable>
14. `SecItemCopyMatching(_:_:)`. Apple, Apple Developer Documentation. <https://developer.apple.com/documentation/security/secitemcopymatching(_:_:)>
15. `biometryCurrentSet`. Apple, Apple Developer Documentation. <https://developer.apple.com/documentation/security/secaccesscontrolcreateflags/biometrycurrentset>
16. `kSecUseAuthenticationContext`. Apple, Apple Developer Documentation. <https://developer.apple.com/documentation/security/ksecuseauthenticationcontext>
17. `LAPolicy.deviceOwnerAuthenticationWithBiometrics`. Apple, Apple Developer Documentation. <https://developer.apple.com/documentation/localauthentication/lapolicy/deviceownerauthenticationwithbiometrics>
18. Accessing Keychain Items with Face ID or Touch ID. Apple, Apple Developer Documentation. <https://developer.apple.com/documentation/localauthentication/accessing-keychain-items-with-face-id-or-touch-id>
19. `SecItemDelete(_:)`. Apple, Apple Developer Documentation. <https://developer.apple.com/documentation/security/secitemdelete(_:)>
20. TN3137: On Mac keychain APIs and implementations. Apple, Apple Developer Documentation, Technotes. <https://developer.apple.com/documentation/technotes/tn3137-on-mac-keychains>
