import CoreKit
import Foundation
import ShiSecretsKit

/// The four operations a secrets backend has to offer for `hanko`.
public protocol HankoBackend: Sendable {
    func get(name: String) async throws -> String
    func set(name: String, value: String) async throws
    func list(filter: String?) async throws -> [VaultEntryRef]
    func delete(name: String) async throws
}

extension ProductionBrokerClient: HankoBackend {}

/// The verbs `hanko` offers. `shi secrets <verb>` means the same verb.
public enum HankoVerb: String, CaseIterable, Sendable {
    case get
    case set
    case list
    case delete
    case toEnv = "to-env"

    /// `secrets-to-env` is the older spelling of `to-env`.
    public init?(secretsSubVerb: String) {
        self.init(rawValue: secretsSubVerb == "secrets-to-env" ? HankoVerb.toEnv.rawValue : secretsSubVerb)
    }
}

/// The one interface behind `shi secrets`, `hanko` and `hanko-mcp`.
public struct Hanko: Sendable {

    private static let scheme = "shi-secret://"
    private let backend: any HankoBackend

    public init(backend: any HankoBackend) {
        self.backend = backend
    }

    /// Talks to the daemon listening on `socketPath`.
    public init(socketPath: String) {
        self.init(backend: ProductionBrokerClient(socket: SocketConnection(socketPath: socketPath)))
    }

    public func get(_ uri: ShiSecretURI) async throws -> String {
        try await backend.get(name: uri.qualifiedKey)
    }

    public func set(_ uri: ShiSecretURI, value: String) async throws {
        try await backend.set(name: uri.qualifiedKey, value: value)
    }

    public func delete(_ uri: ShiSecretURI) async throws {
        try await backend.delete(name: uri.qualifiedKey)
    }

    /// Whether the vault holds an entry with exactly this name. Reads the listing, never a value.
    public func exists(_ uri: ShiSecretURI) async throws -> Bool {
        try await backend.list(filter: uri.qualifiedKey).contains { $0.name == uri.qualifiedKey }
    }

    /// Secret URIs, never values.
    public func list(namespace: String?) async throws -> [String] {
        let filter = namespace.map { [$0, "*"].joined(separator: PathVocabulary.wireSeparator) }
        return try await backend.list(filter: filter).map { Self.scheme + $0.name }
    }
}
