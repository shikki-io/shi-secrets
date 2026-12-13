import Foundation

/// The stages of opening a vault with a typed password, in order.
public enum UnlockStep: String, Sendable {
    case prelogin
    case login
    case unwrapAccountKey = "unwrap-account-key"
    case readVault = "read-vault"
    case rehearse
}

/// A failure that says which stage it happened in. `reason` never carries a
/// password, key, hash, token or item name.
public struct UnlockStepError: Error, Sendable, Equatable, CustomStringConvertible {
    public let step: UnlockStep
    public let reason: String

    public init(step: UnlockStep, reason: String) {
        self.step = step
        self.reason = reason
    }

    public var description: String { "step \(step.rawValue) failed: \(reason)" }
}
