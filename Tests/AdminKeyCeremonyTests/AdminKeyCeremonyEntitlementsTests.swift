// kagami-scope: AdminKeyCeremonyTests

import CoreKitTestSupport
import Foundation
import Testing

/// The static shape of the ceremony's entitlements and codesign script.
/// Does not run codesign, which needs a Developer ID certificate.
@Suite("AdminKeyCeremonyTests")
struct AdminKeyCeremonyTests {

    private struct Entitlements: Decodable {
        let keychainAccessGroups: [String]

        enum CodingKeys: String, CodingKey {
            case keychainAccessGroups = "keychain-access-groups"
        }
    }

    private let packageRoot = TestPackagePaths.packageRoot()

    @Test("the entitlements are an XML plist granting the admin keychain group")
    func entitlements() throws {
        let url = packageRoot.appending(components: "Sources", "AdminKeyCeremony", "AdminKeyCeremony.entitlements")
        var format = PropertyListSerialization.PropertyListFormat.binary
        let entitlements = try PropertyListDecoder().decode(Entitlements.self, from: Data(contentsOf: url), format: &format)

        #expect(format == .xml)
        #expect(entitlements.keychainAccessGroups.contains { $0.contains("shikki.admin") })
    }

    @Test("the codesign script exists and its owner can run it")
    func codesignScript() throws {
        let script = packageRoot.appending(components: "scripts", "codesign-admin-key-ceremony.sh")
        let attributes = try FileManager.default.attributesOfItem(atPath: script.path)
        let permissions = try #require(attributes[.posixPermissions] as? Int)

        #expect(permissions & 0o100 != 0)
    }
}
