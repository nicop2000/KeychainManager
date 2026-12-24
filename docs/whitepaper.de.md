# KeychainManager: Was das Paket mit deinen Geheimnissen macht

Dieses Papier richtet sich an Swift-Entwickler, die über den Einsatz von KeychainManager entscheiden, und an Prüfer, die wissen wollen, was mit den übergebenen Werten geschieht. Es beschreibt den Code beim Commit `c69ae78`. Zahlen in Klammern verweisen auf die Quellen am Ende. Aussagen ohne Zahl stammen aus dem Code des Pakets oder aus Tests, die im Text genannt sind.

## Wofür das Paket da ist

KeychainManager ist eine Swift-Hülle um Apples Schlüsselbundfunktionen `SecItemAdd`, `SecItemCopyMatching`, `SecItemUpdate` und `SecItemDelete`. Das Paket speichert `Codable`-Werte als generische Passwörter und liefert sie typisiert zurück. Es umfasst mit Tests weniger als 1.000 Zeilen, hat keine fremden Abhängigkeiten und enthält keinen eigenen Netzwerkcode.

Eine eigene Verschlüsselung gibt es nicht. Das Paket kodiert einen Wert als JSON und übergibt die Bytes dem System. Den Schutz liefern der Schlüsselbund des Systems, eine verschlüsselte Datenbank für kleine Datenmengen [1], und die gewählte Zugriffsstufe. Unter iOS verschlüsselt das System den Wert jedes Eintrags mit einem eigenen Schlüssel, dessen Verwendung die Secure Enclave voraussetzt [2].

Kryptografische Schlüssel, Zertifikate und Internetpasswörter verwaltet das Paket nicht. `ItemType` kennt nur den Fall `generic`, der für `kSecClassGenericPassword` steht.

## Das Modell

Diese Eigenschaften bestimmen, welcher Eintrag gemeint ist:

| Eigenschaft | Wo du sie angibst | Bedeutung |
|---|---|---|
| Dienstname (`serviceName`) | Initializer des Managers | Fasst die Einträge einer App oder Funktion zusammen |
| Schlüssel (`key`) | Jeder Aufruf | Wird als Account des Eintrags gespeichert |
| Zugriffsgruppe (`accessGroup`) | Initializer, optional | Benennt die Gruppe von Apps, die den Eintrag lesen dürfen |
| Sync-Angabe (`synchronize`) | Jeder Aufruf bei generischen Einträgen | Trennt die iCloud-Kopie von der lokalen Kopie |

Bei Apple bilden dieselben vier Attribute den zusammengesetzten Primärschlüssel eines generischen Passworts [3]. Die Zugriffsstufe gehört nicht dazu. Ein Schlüssel kann deshalb zweimal vorkommen, einmal synchronisiert und einmal lokal, aber nicht zweimal mit verschiedenen Zugriffsstufen.

Ohne Zugriffsgruppe legt das System neue Einträge in der ersten Zugriffsgruppe der App ab. Suchen, Ändern und Löschen erfassen dann alle Zugriffsgruppen der App [4].

Die generischen Einträge erreichst du über `genericItems` von `KeychainManager`. `BiometricItemsManager` ist eine eigene Klasse, die du selbst erzeugst.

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

Gib `accessLevel` und `synchronize` beim Speichern immer an. Die Standardwerte sind `.whenUnlocked` und `true`. Ein Aufruf ohne diese Argumente markiert den Eintrag also für den iCloud-Schlüsselbund. Apples eigener Standard ist umgekehrt: Einträge werden nur synchronisiert, wenn die App das verlangt [5].

## Zugriffsstufen

`KeychainItemAccessLevel` hat fünf Fälle. Jeder entspricht einer Systemkonstante.

| Fall | Lesbar | Backup und neues Gerät |
|---|---|---|
| `afterFirstUnlock` | Vom ersten Entsperren nach einem Neustart bis zum nächsten Neustart | Zieht mit einem verschlüsselten Backup auf ein neues Gerät um [6] |
| `afterFirstUnlockThisDeviceOnly` | Wie oben | Zieht nicht auf ein neues Gerät um [7] |
| `whenUnlocked` | Solange das Gerät entsperrt ist | Zieht mit einem verschlüsselten Backup auf ein neues Gerät um [8] |
| `whenUnlockedThisDeviceOnly` | Solange das Gerät entsperrt ist | Zieht nicht auf ein neues Gerät um [9] |
| `whenPasscodeSetThisDeviceOnly` | Solange das Gerät entsperrt ist und nur, wenn ein Gerätecode gesetzt ist | Kommt nicht ins Backup [2]. Wird gelöscht, wenn der Code entfernt wird [10] |

Ein Gerät ohne Code gilt immer als entsperrt [11]. Dort schränkt `whenUnlocked` nichts ein.

"This device only" heißt nicht, dass der Eintrag in jedem Backup fehlt. Abgesehen von der Stufe mit Gerätecode schützt das System diese Einträge im Backup mit einem gerätegebundenen Schlüssel [2]. Sie lassen sich auf dem Gerät wiederherstellen, von dem das Backup stammt, aber auf keinem anderen [11]. Die Kommentare im Quelltext des Pakets sind hier knapper und sagen, verschlüsselte Backups enthielten diese Einträge nicht.

Synchronisierte Einträge dürfen keine Stufe verwenden, deren Systemkonstante auf `ThisDeviceOnly` endet [12]. Das Paket prüft diese Kombination nicht, und `synchronize` steht standardmäßig auf `true`. Wenn du eine gerätegebundene Stufe wählst, gib auch `synchronize: false` an.

## Synchronisierung über den iCloud-Schlüsselbund

Synchronisierte Einträge sind so verschlüsselt, dass nur Geräte im Vertrauenskreis des Nutzers sie entschlüsseln können, Apple aber nicht [5]. Wer einen synchronisierten Eintrag ändert oder löscht, ändert oder löscht ihn auf allen Geräten [13].

| Aufruf | `true` | `false` | `nil` | Standard |
|---|---|---|---|---|
| `saveItem` | Schreibt die synchronisierte Kopie | Schreibt die lokale Kopie | Nicht möglich | `true` |
| `updateItemData` | Ändert die synchronisierte Kopie | Ändert die lokale Kopie | Nicht möglich | `true` |
| `fetchItem` | Liest die synchronisierte Kopie | Liest die lokale Kopie | Liest eine der beiden | `nil` |
| `deleteItem` | Löscht die synchronisierte Kopie | Löscht die lokale Kopie | Löscht beide | `nil` |

Beim Speichern bleibt die jeweils andere Kopie unverändert. Gibt es beide, liefert `fetchItem` mit `nil` den ersten Treffer des Systems [14]. Eine Reihenfolge legt das Paket nicht fest. Gib den Wert deshalb an, sobald beide Kopien vorkommen können.

### Einen vorhandenen Eintrag überschreiben

Ist der Eintrag schon da und `updateWhenExists` gleich `true`, ändert `saveItem` seinen Wert. Die Suche nach dem Eintrag schließt dabei die Zugriffsstufe ein. Wurde er mit einer anderen Stufe gespeichert, findet die Änderung nichts. Das Paket löscht ihn dann und legt ihn mit der neuen Stufe wieder an.

Das sind getrennte Schritte. Scheitert der letzte, ist der alte Wert verloren. Bei einem synchronisierten Eintrag gilt das Löschen auch für die anderen Geräte. Mit `updateWhenExists: false` führt ein vorhandener Eintrag zu `KeychainError.duplicateItem`.

`updateItemData` hat diesen Ausweg nicht. Die Methode sucht mit der angegebenen Stufe, ohne Angabe mit `.whenUnlocked`, und wirft `itemNotFound`, wenn der Eintrag eine andere hat.

## Biometrische Einträge

`BiometricItemsManager` speichert Einträge mit der Stufe `whenUnlockedThisDeviceOnly` und dem Flag `.biometryCurrentSet`. Synchronisiert werden sie nie. Daraus folgt:

- **Neu registrierte Biometrie macht den Eintrag ungültig.** Das geschieht, wenn für Touch ID ein Finger hinzukommt oder wegfällt oder wenn der Nutzer Face ID neu einrichtet [15]. Halte einen zweiten Weg zum Wert bereit, denn das Paket kann ihn nicht wiederherstellen.
- **Jedes Lesen verlangt eine Prüfung.** `fetchItem` erzeugt einen neuen `LAContext`, lässt die Biometrie prüfen und gibt denselben Kontext an den Schlüsselbund weiter. Einen bereits bestätigten Kontext akzeptiert der Schlüsselbund ohne weitere Abfrage [16].
- **Der Gerätecode ist kein Ersatz.** Die Richtlinie umfasst nur Biometrie. Ist sie nicht verfügbar, nicht eingerichtet oder nach zu vielen Versuchen gesperrt, schlägt die Prüfung fehl [17].
- **Die Abfrage kommt vor der Suche.** `fetchItem` fragt auch dann nach Gesicht oder Finger, wenn unter dem Schlüssel nichts gespeichert ist. Rufe vorher `hasItem` auf.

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

Die App braucht in ihrer `Info.plist` eine Begründung für Face ID. Ohne sie lässt das System die Nutzung von Face ID nicht zu [18].

`hasItem` zeigt keine Abfrage. Die Methode liefert `true`, wenn das System den Eintrag findet oder meldet, dass zum Lesen eine Interaktion nötig wäre. Ob der Eintrag noch lesbar ist, sagt sie nicht.

`saveItem` löscht einen früheren Eintrag unter demselben Schlüssel, bevor der neue angelegt wird. Scheitert das Anlegen, ist der frühere Wert verloren.

Verwende für biometrische Einträge einen eigenen Dienstnamen. Bei gleichem Dienstnamen, gleicher Zugriffsgruppe und gleichem Schlüssel sind ein lokaler generischer und ein biometrischer Eintrag für den Schlüsselbund derselbe. Wer den biometrischen speichert, löscht dann den generischen.

Laut einem Kommentar im Quelltext setzt der iOS-Simulator die Prüfung durch den Schlüsselbund nicht durch. Eine Quelle von Apple dafür haben wir nicht gefunden, und getestet haben wir es nicht. Prüfe den biometrischen Schutz auf einem Gerät.

## Fehler

`KeychainError` übersetzt die `OSStatus`-Codes des Systems in benannte Fälle. Unbekannte Codes werden zu `.unexpected(OSStatus)`, die Zahl bleibt also erhalten. Drei Punkte sind für Aufrufer wichtig:

- Fehler beim Kodieren und Dekodieren kommen unverändert als `EncodingError` und `DecodingError` an. Ein Wert vom falschen Typ erzeugt keinen `KeychainError`.
- `BiometricItemsManager.fetchItem` macht aus einem Abbruch durch Nutzer, App oder System `userCanceled`. Jeder andere `LAError` wird zu `authFailed`. Eine Sperre, fehlende Biometrie und ein Tipp auf die Ausweichtaste sind nicht zu unterscheiden.
- `GenericItemsManager.deleteItem` wirft `itemNotFound`, wenn nichts da war. `BiometricItemsManager.deleteItem` tut das nicht.

## Testen mit den Mocks

Die Bibliothek enthält `KeychainManagerMock`, `GenericItemsManagerMock` und `BiometricItemsManagerMock`. Sie halten JSON-Daten im Arbeitsspeicher. Den generischen Mock bekommst du über `KeychainManagerMock`, denn sein eigener Initializer ist intern.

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

Die Mocks sind einfacher als der Schlüsselbund. Der generische Mock ignoriert Zugriffsstufen, eine Änderung mit falscher Stufe gelingt dort also. Bei `nil` bevorzugt er die synchronisierte Kopie, was die echte Klasse nicht zusagt. Beim biometrischen Mock sorgt `matches = false` dafür, dass jedes Lesen `authFailed` wirft. Einen Abbruch oder neu registrierte Biometrie kann er nicht nachstellen.

Die neun Tests des Pakets decken die Mocks und einfache Eigenschaften ab. Einer davon fragt den echten Schlüsselbund nach einem unbenutzten Schlüssel. Kein Test schreibt in den echten Schlüsselbund.

## Plattformen und Nebenläufigkeit

`Package.swift` nennt iOS 15 und macOS 11 als Mindestversionen und verwendet die Tools-Version 6.0. Der Compiler übersetzt das Paket im Sprachmodus Swift 6.

Die drei Manager-Klassen sind nicht als `Sendable` markiert. Das Paket hat keine Sperren und sagt nichts über parallele Nutzung, und das mehrstufige Speichern ist nicht atomar. Die Mocks ändern ein Dictionary ohne Synchronisierung.

Das betrifft vor allem biometrische Einträge. Hält eine `@MainActor`-Klasse einen `BiometricItemsManager` als Eigenschaft und wartet auf `fetchItem`, lehnt der Swift-6-Modus den Aufruf ab. Die Meldung lautet "sending 'self.items' risks causing data races". Wir haben das mit Swift 6.4.4 nachgestellt. Erzeugst du den Manager in der Methode selbst, lässt sich der Code übersetzen.

Alle Operationen auf generischen Einträgen sind synchron. Die Systemfunktionen blockieren den aufrufenden Thread und können die Oberfläche anhalten, wenn du sie im Hauptthread aufrufst [14][19].

### Native Mac-Apps

macOS hat einen dateibasierten Schlüsselbund und den Data-Protection-Schlüsselbund. Für lokale Einträge verwenden `SecItem`-Aufrufe den dateibasierten, solange die App nicht `kSecUseDataProtectionKeychain` setzt [20]. Das Paket setzt diesen Schlüssel nicht. Für lokale Einträge in einer nativen Mac-App bedeutet das:

- Zugriffsstufe und Zugriffsgruppe haben keine Wirkung [4][12].
- Biometrischer Schutz braucht den Data-Protection-Schlüsselbund [20], den `BiometricItemsManager` nicht anfordert. Wie sich die Klasse auf einem Mac verhält, haben wir nicht getestet. Verlasse dich dort nicht ohne eigenen Test auf sie.
- `allKeys()` führt lokale Einträge nicht auf. Unter macOS 27.0.1 wies das System die Abfrage dafür mit `errSecParam` ab, und die Methode übergeht gescheiterte Abfragen.

Mac-Catalyst-Apps und iOS-Apps auf dem Mac verwenden immer den Data-Protection-Schlüsselbund [20].

## Grenzen und Risiken

**Klartext-JSON.** Wer den Eintrag lesen kann, kann den Wert lesen. Das Paket löscht die kodierten Bytes nach Gebrauch nicht gezielt aus dem Speicher.

**Das Leeren hat einen festen Umfang.** `wipeKeychain()` löscht generische Passwörter des Dienstnamens, synchronisierte wie lokale. Erfasst wird die angegebene Zugriffsgruppe oder, ohne Angabe, jede Gruppe der App. Synchronisierte Einträge verschwinden damit auch von den anderen Geräten des Nutzers [13]. Einträge unter einem anderen Dienstnamen bleiben, auch biometrische, die wie oben empfohlen gespeichert sind. `BiometricItemsManager` hat keine Methode, die alles löscht.

**Gescheitertes Leeren bleibt unbemerkt.** `wipeKeychain()` und `deleteAllFromKeychain()` sind mit `throws` markiert, ignorieren aber das Ergebnis des Löschens. Wenn du sicher sein musst, lies die betroffenen Schlüssel danach noch einmal.

**Die Auflistung ist kein Beweis.** `allKeys()` liefert eine leere Menge, wenn es keine Einträge gibt, aber auch, wenn alle Abfragen scheitern. Die Methode fordert außerdem die Werte aller Einträge auf einmal an. Diese Kombination schließt Apples Dokumentation für Passwörter aus [14]. Auf einem iOS-Gerät haben wir das Ergebnis nicht gemessen.

**Attribute enthalten das Geheimnis.** `getAttributesFor(key:)` liefert ein Dictionary, in dem auch der gespeicherte Wert steht. Schreibe es nicht ins Log.

**Eigene Attribute sind Suchbegriffe.** Angaben in `attributes` können Dienstname, Schlüssel oder Zugriffsgruppe einer Abfrage ersetzen. Bei `updateItemData` grenzen sie nur die Suche ein und werden nicht geschrieben.

## Wann das Paket passt

Das Paket eignet sich für iOS-Apps, die kleine `Codable`-Werte wie Tokens und Einstellungen speichern und je Aufruf zwischen synchronisierter und lokaler Ablage wählen wollen. Gib bei jedem Speichern Zugriffsstufe und Sync-Angabe an. Es passt schlecht, wenn du Schlüssel in der Secure Enclave, Zertifikate, genaue Biometriefehler oder ein bestätigtes Leeren brauchst. Für lokale Einträge in nativen Mac-Apps spricht die fehlende Data-Protection-Einstellung dafür, abzuwarten oder das Paket zuerst anzupassen.

## Quellen

Alle Seiten wurden am 24. Dezember 2026 geöffnet.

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
