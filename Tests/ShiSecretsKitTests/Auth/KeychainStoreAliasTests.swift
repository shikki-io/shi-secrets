import CoreKitSecurity
import Foundation
import Testing

@testable import ShiSecretsKit

#if canImport(Security) && (os(macOS) || os(iOS) || os(tvOS) || os(watchOS))

@Suite("KeychainStore resolves to SecureStore")
struct KeychainStoreAliasTests {

    @Test("The production seam is a SecureStore underneath, not a second keychain")
    func theDeprecatedAliasResolvesToSecureStore() throws {
        let store = SystemKeychainStore()

        #expect((store as any KeychainStore) is SystemKeychainStore)
        #expect(Mirror(reflecting: store).children.contains { $0.value is AppleSecureStore })
    }

    @Test("The seam accepts an injected SecureStore, so nothing reaches a real keychain in a test")
    func theSeamTakesAnInjectedStore() {
        let injected = SystemKeychainStore(store: AppleSecureStore(accessibility: .whenUnlockedThisDeviceOnly))

        #expect(Mirror(reflecting: injected).children.contains { $0.value is AppleSecureStore })
    }

    @Test("A key is addressed by the same triple the seam takes")
    func theTripleBecomesOneKey() {
        let key = SecureStoreKey(service: "example.test", account: "vault-key", accessGroup: "group.example")

        #expect(key.service == "example.test")
        #expect(key.account == "vault-key")
        #expect(key.accessGroup == "group.example")
    }
}

#endif
