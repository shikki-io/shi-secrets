import CoreKit
import Foundation
@testable import ShiSecretsKit

/// Test implementation of the `KeychainStore` seam — a dictionary, never the
/// Security framework. Registered on a test's own `DIContainer`.
final class InMemoryKeychainStore: KeychainStore {

    private let items = LockedState<[String: Data]>([:])
    private let reason: String?

    init(memoryOnlyReason: String? = nil) {
        self.reason = memoryOnlyReason
    }

    private func key(_ service: String, _ account: String, _ group: String?) -> String {
        [service, account, group ?? ""].joined(separator: "\u{1F}")
    }

    func memoryOnlyReason(service: String, accessGroup: String?) -> String? { reason }

    func read(service: String, account: String, accessGroup: String?) throws -> Data? {
        let id = key(service, account, accessGroup)
        return items.withLock { $0[id] }
    }

    func write(_ data: Data, service: String, account: String, accessGroup: String?) throws {
        let id = key(service, account, accessGroup)
        items.withLock { $0[id] = data }
    }

    func delete(service: String, account: String, accessGroup: String?) {
        let id = key(service, account, accessGroup)
        items.withLock { $0[id] = nil }
    }
}
