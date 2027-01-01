import CoreKitSecurity
import Foundation

#if canImport(Security) && (os(macOS) || os(iOS) || os(tvOS) || os(watchOS))

/// The production ``KeychainStore``: CoreKit's ``AppleSecureStore`` behind this
/// kit's triple-argument seam.
///
/// The Security-framework calls live in CoreKit now. BR-02's accessibility
/// class is unchanged — `AppleSecureStore` defaults to
/// `whenUnlockedThisDeviceOnly`, which is the class this type used to request
/// on every write.
public struct SystemKeychainStore: KeychainStore {

    private let store: AppleSecureStore

    public init() {
        store = AppleSecureStore(accessibility: .whenUnlockedThisDeviceOnly)
    }

    /// - Parameter store: the backing store. Injected so a test can assert that
    ///   this seam resolves to a `SecureStore` without touching the real
    ///   keychain.
    public init(store: AppleSecureStore) {
        self.store = store
    }

    public func memoryOnlyReason(service: String, accessGroup: String?) -> String? {
        store.unavailableReason?.description
    }

    public func read(service: String, account: String, accessGroup: String?) throws -> Data? {
        do {
            return try store.read(Self.key(service, account, accessGroup))
        } catch {
            throw VaultKeyCustodyError.malformedData(expectedBytes: 64, gotBytes: 0)
        }
    }

    public func write(_ data: Data, service: String, account: String, accessGroup: String?) throws {
        do {
            try store.write(data, for: Self.key(service, account, accessGroup))
        } catch {
            throw VaultKeyCustodyError.dataProtectionUnavailable
        }
    }

    public func delete(service: String, account: String, accessGroup: String?) {
        try? store.delete(Self.key(service, account, accessGroup))
    }

    private static func key(_ service: String, _ account: String, _ accessGroup: String?) -> SecureStoreKey {
        SecureStoreKey(service: service, account: account, accessGroup: accessGroup)
    }
}

#endif
