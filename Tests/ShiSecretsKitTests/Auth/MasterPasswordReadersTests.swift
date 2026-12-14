import Foundation
import Security
import Testing
@testable import ShiSecretsKit

@Suite("Master password unattended policy")
struct MasterPasswordReadersTests {

    @Test("the item is readable after first unlock, device-bound, so it works with the screen locked")
    func accessibilityIsAfterFirstUnlockThisDeviceOnly() {
        let attributes = SecItemMasterPasswordStore().writeAttributes
        #expect(attributes[kSecAttrAccessible] as? String == kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String)
    }

    @Test("the item is never the when-unlocked class, which fails while the Mac is locked")
    func notWhenUnlocked() {
        let attributes = SecItemMasterPasswordStore().writeAttributes
        #expect(attributes[kSecAttrAccessible] as? String != kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String)
    }

    @Test("readers lists only binaries that exist")
    func readersSkipMissingBinaries() {
        #expect(MasterPasswordReaders.paths(home: "/nonexistent-home-for-test").isEmpty)
    }

    @Test("the readers are the broker and hanko, by installed name")
    func readerNames() {
        #expect(MasterPasswordReaders.brokerBinary == "shikki-secrets-brokerd")
        #expect(MasterPasswordReaders.hankoBinary == "hanko")
    }
}
