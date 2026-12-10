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

/// The master password in the login Keychain.
///
/// - `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`: readable only while the Mac
///   is unlocked, never backed up, never synced.
/// - Not the data-protection Keychain, so it needs no `keychain-access-groups`
///   entitlement and works for an unsigned daemon.
/// - Every read is preceded by a `BiometricGate` check. The gate is an app-level
///   Touch ID check, not an OS access-control flag, because a bare LaunchAgent
///   binary cannot create `biometryCurrentSet` items (errSecMissingEntitlement,
///   see KeychainVaultCredentials).
public struct SecItemMasterPasswordStore: MasterPasswordStore {

    public static let service = KeychainVaultCredentials.service
    public static let account = "master-password"

    private let gate: any BiometricGate

    public init(gate: any BiometricGate) {
        self.gate = gate
    }

    private var baseQuery: [CFString: Any] {
        [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: Self.service,
            kSecAttrAccount: Self.account,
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
            try await gate.authenticate(reason: "Unlock the shikki vault")
            guard let data = result as? Data,
                  let entry = try? JSONDecoder.secrets.decode(MasterPasswordEntry.self, from: data)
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
            data = try JSONEncoder.secrets.encode(entry)
        } catch {
            throw .malformed
        }
        SecItemDelete(baseQuery as CFDictionary)
        var query = baseQuery
        query[kSecValueData] = data
        query[kSecAttrAccessible] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        query[kSecAttrLabel] = "shikki vault master password"
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else { throw MasterPasswordStoreError.osError(status: status) }
    }

    public func delete() async {
        SecItemDelete(baseQuery as CFDictionary)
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
