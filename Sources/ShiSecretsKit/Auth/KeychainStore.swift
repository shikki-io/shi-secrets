import Foundation

/// KeychainStore — the seam between AppleKeychainCustody and the OS Keychain.
///
/// One protocol, two implementations, resolved through the DI container:
///   - `SystemKeychainStore` (production, Security framework) — registered by
///     `ShiSecretsModule` on Apple platforms.
///   - `InMemoryKeychainStore` (tests) — registered by the test, so a test can
///     never reach the real Keychain.
/// Superseded by CoreKit's `SecureStore`, which carries a `SecureStoreKey`
/// instead of a triple and reports why a platform has no backend. This seam
/// stays because the kit's DI, brokerd and custody all resolve it; the single
/// production conformer, ``SystemKeychainStore``, is a `SecureStore` underneath.
public protocol KeychainStore: Sendable {
    /// nil when the data-protection Keychain is usable; otherwise the reason
    /// custody must stay memory-only (typically a missing entitlement).
    func memoryOnlyReason(service: String, accessGroup: String?) -> String?

    /// The stored bytes, or nil when no item exists (or the entitlement is gone).
    /// Throws on unexpected Keychain errors.
    func read(service: String, account: String, accessGroup: String?) throws -> Data?

    /// Insert or replace the item.
    func write(_ data: Data, service: String, account: String, accessGroup: String?) throws

    /// Delete the item. Never throws: a missing item or entitlement is acceptable.
    func delete(service: String, account: String, accessGroup: String?)
}
