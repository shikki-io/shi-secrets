import CoreKit
import Foundation

/// The vault account email and master password kept in the Keychain so an
/// unattended daemon can unlock without a typed password.
///
/// The password never appears in `description` or logs.
public struct MasterPasswordEntry: Codable, Sendable, Equatable, CustomStringConvertible {
    public let email: String
    public let password: String

    public init(email: String, password: String) {
        self.email = email
        self.password = password
    }

    public var description: String { "MasterPasswordEntry(email: \(email), password: <redacted>)" }
}

public enum MasterPasswordStoreError: LocalizedError, Sendable, Equatable, CustomStringConvertible {
    case malformed
    case osError(status: Int32)
    case gateDenied(String)

    public var errorDescription: String? { description }

    public var description: String {
        switch self {
        case .malformed: return "master password item in the Keychain is malformed"
        case .osError(let status): return "Keychain error \(status) reading the master password"
        case .gateDenied(let reason): return "biometric gate refused: \(reason)"
        }
    }
}

/// Proof that the person at the Mac approved reading the master password.
///
/// The production gate is Touch ID. A refusal throws; the daemon then stays
/// locked and says why in `vault.status`.
public protocol BiometricGate: Sendable {
    func authenticate(reason: String) async throws(MasterPasswordStoreError)
}

/// Where the master password lives. Reads go through a `BiometricGate`.
public protocol MasterPasswordStore: Sendable {
    /// The stored entry, nil when none was saved. Throws when the gate refuses.
    func read() async throws(MasterPasswordStoreError) -> MasterPasswordEntry?
    func write(_ entry: MasterPasswordEntry) async throws(MasterPasswordStoreError)
    func delete() async
}

/// Test double and dry-run store. Holds the entry in memory only.
public actor InMemoryMasterPasswordStore: MasterPasswordStore {
    private var entry: MasterPasswordEntry?
    private let gate: (any BiometricGate)?
    public private(set) var readCount = 0

    public init(entry: MasterPasswordEntry? = nil, gate: (any BiometricGate)? = nil) {
        self.entry = entry
        self.gate = gate
    }

    public func read() async throws(MasterPasswordStoreError) -> MasterPasswordEntry? {
        readCount += 1
        if let gate { try await gate.authenticate(reason: "Unlock the shikki vault") }
        return entry
    }

    public func write(_ entry: MasterPasswordEntry) async throws(MasterPasswordStoreError) { self.entry = entry }
    public func delete() async { entry = nil }
}

#if canImport(Security) && (os(macOS) || os(iOS))
import Security

/// The master password in the login Keychain, readable with no prompt by the
/// binaries named when it was written.
///
/// - `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`: not backed up, not
///   synced, and readable once the Mac has been unlocked once after boot, also
///   while the screen is locked (the Mac as a server).
/// - A `SecAccess` lists the trusted applications (the broker, hanko). The
///   login Keychain then hands the item to them without the "allow access"
///   prompt, which would block an unattended broker, and asks for any other
///   binary. That ACL is the guard: the trust boundary is the logged-in
///   session plus the code identity of the reader, and no Touch ID is asked.
/// - Not the data-protection Keychain, so it needs no `keychain-access-groups`
///   entitlement and works for a signed daemon without a provisioning profile.
/// - An optional `BiometricGate` still runs before a read, for callers that
///   want a finger; the broker passes none.
public struct SecItemMasterPasswordStore: MasterPasswordStore {

    public static let service = KeychainVaultCredentials.service
    public static let account = "master-password"

    private let gate: (any BiometricGate)?
    private let trustedApplicationPaths: [String]

    public init(gate: (any BiometricGate)? = nil, trustedApplicationPaths: [String] = []) {
        self.gate = gate
        self.trustedApplicationPaths = trustedApplicationPaths
    }

    private var baseQuery: [CFString: Any] {
        [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: Self.service,
            kSecAttrAccount: Self.account,
        ]
    }

    /// The attributes a new item is written with.
    var writeAttributes: [CFString: Any] {
        [
            kSecAttrAccessible: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            kSecAttrLabel: "shikki vault master password",
        ]
    }

    public func read() async throws(MasterPasswordStoreError) -> MasterPasswordEntry? {
        var query = baseQuery
        query[kSecReturnData] = true
        query[kSecMatchLimit] = kSecMatchLimitOne
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess:
            if let gate { try await gate.authenticate(reason: "Unlock the shikki vault") }
            guard let data = result as? Data,
                  let entry = try? JSONCodec.resolved().decode(MasterPasswordEntry.self, from: data)
            else { throw MasterPasswordStoreError.malformed }
            return entry
        case errSecItemNotFound:
            return nil
        default:
            throw MasterPasswordStoreError.osError(status: status)
        }
    }

    public func write(_ entry: MasterPasswordEntry) async throws(MasterPasswordStoreError) {
        let data: Data
        do {
            data = try JSONCodec.resolved().encode(entry)
        } catch {
            throw .malformed
        }
        SecItemDelete(baseQuery as CFDictionary)
        var query = baseQuery
        query[kSecValueData] = data
        for (key, value) in writeAttributes { query[key] = value }
        if !trustedApplicationPaths.isEmpty {
            query[kSecAttrAccess] = try trustedAccess()
        }
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else { throw MasterPasswordStoreError.osError(status: status) }
    }

    public func delete() async {
        SecItemDelete(baseQuery as CFDictionary)
    }

    /// `SecAccess` and `SecTrustedApplication` are the only way to name the
    /// readers of a login-Keychain item; Apple deprecated them without a
    /// file-Keychain replacement, so the warnings are contained here.
    @available(macOS, deprecated: 10.10)
    private func trustedAccess() throws(MasterPasswordStoreError) -> SecAccess {
        var applications: [SecTrustedApplication] = []
        for path in trustedApplicationPaths {
            var application: SecTrustedApplication?
            let status = SecTrustedApplicationCreateFromPath(path, &application)
            guard status == errSecSuccess, let application else {
                throw MasterPasswordStoreError.osError(status: status)
            }
            applications.append(application)
        }
        var access: SecAccess?
        let status = SecAccessCreate("shikki vault master password" as CFString, applications as CFArray, &access)
        guard status == errSecSuccess, let access else { throw MasterPasswordStoreError.osError(status: status) }
        return access
    }
}
#endif

#if canImport(LocalAuthentication)
import LocalAuthentication

/// Touch ID, with the account password as the fallback the OS offers.
public struct TouchIDGate: BiometricGate {
    public init() {}

    public func authenticate(reason: String) async throws(MasterPasswordStoreError) {
        let context = LAContext()
        var availability: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &availability) else {
            throw MasterPasswordStoreError.gateDenied(availability?.localizedDescription ?? "no authentication available")
        }
        let approved: Bool
        do {
            approved = try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
        } catch {
            throw .gateDenied(error.localizedDescription)
        }
        guard approved else { throw .gateDenied("not approved") }
    }
}
#endif

/// The binaries that read the master password without a prompt.
public enum MasterPasswordReaders {

    public static let brokerBinary = "shikki-secrets-brokerd"
    public static let hankoBinary = "hanko"

    /// Only binaries that exist: the Keychain refuses a trusted application it cannot open.
    public static func paths(home: String = BrokerHome.path()) -> [String] {
        [brokerBinary, hankoBinary]
            .map { SecretsPaths.installedBinary($0, home: home).path }
            .filter { FileManager.default.fileExists(atPath: $0) }
    }
}
