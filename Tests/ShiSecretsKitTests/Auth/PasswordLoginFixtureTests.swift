import Foundation
@testable import ShiSecretsKit
import Testing

/// A vault made outside this code: Python's hashlib/hmac for the derivations and
/// OpenSSL for AES-CBC, at the 600 000 PBKDF2 iterations a real account uses.
/// A fixture produced by the code under test would agree with it even when wrong.
///
///   pw     = "correct horse battery staple"
///   email  = "Fixture@Example.COM "           (salt: stripped, lowercased)
///   master = pbkdf2_hmac(sha256, pw, salt, 600000, 32)
///   hash   = b64(pbkdf2_hmac(sha256, master, pw, 1, 32))
///   userKey = bytes(0..63), wrapped under HKDF-Expand(master, "enc" / "mac")
@Suite("Password login against an independently built vault")
struct PasswordLoginFixtureTests {

    private let password = "correct horse battery staple" // shi-doctor: secret-scan exempt — test fixture
    private let email = "Fixture@Example.COM "
    private let parameters = VaultKDFParameters(kdf: .pbkdf2SHA256, iterations: 600_000)
    private let protectedKey = "2.AAECAwQFBgcICQoLDA0ODw==|zXkvGdX1ZYyvebCs6WYRau8xwoW4s58zixvyAgcxILs2eUD5RujvvUljg4+REi9Mw57fs9zv/zAtWZhYlZ05/oZZzhvRtclQclm3IChABgM=|J14xG5v7q8NTsANkpkfWwiIjdG58YarLw389arGSs9M="
    private let itemName = "2.EBESExQVFhcYGRobHB0eHw==|HltTmePXu1nhhIzsanJCII5csvNoSZoTTYXdDPtFshE=|80lVL2Ck6d5kWfh7B5Vu2AP/trmHLYSKU3GS2CtOMHw="

    @Test("the login hash matches the independent one")
    func loginHash() throws {
        let master = try BitwardenCrypto.masterKey(
            masterPassword: password, email: email, kdf: parameters.kdf, iterations: parameters.iterations
        )
        #expect(try BitwardenCrypto.loginHash(masterKey: master, masterPassword: password)
            == "AsI3hb6U1ccxKX8NBCA0VnbIDd2U7eCXjdt0ZckqKeQ=")
    }

    @Test("the account key unwraps and an item decrypts to its known text")
    func unwrapAndDecrypt() throws {
        let keys = try VaultUnlock.deriveSessionKeys(
            masterPassword: password, email: email, parameters: parameters, protectedKey: protectedKey
        )
        #expect(try BitwardenCrypto.decrypt(try EncString.parse(itemName), using: keys) == "fixture-item-name")
    }
}
