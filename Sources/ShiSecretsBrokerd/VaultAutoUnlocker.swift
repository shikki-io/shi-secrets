// kagami-scope: ShiSecretsBrokerdTests
import Foundation
import ShiSecretsKit

/// Unlocks the vault from the Keychain master password when the key could not
/// be restored from custody, so one Touch ID (or none) replaces typing.
///
/// Runs at daemon start after the custody restore, and again on screen unlock
/// when the restore left the vault locked. It never retries in a loop: a gate
/// refusal leaves the vault locked with the reason in `vault.status`.
public actor VaultAutoUnlocker {

    public enum Outcome: Sendable, Equatable {
        case alreadyUnlocked
        case unlocked
        case noStoredPassword
        case gateDenied(String)
        case failed(String)

        public var logLine: String {
            switch self {
            case .alreadyUnlocked: return "auto-unlock: already unlocked"
            case .unlocked: return "auto-unlock: unlocked from the Keychain master password"
            case .noStoredPassword:
                return "auto-unlock: no master password stored (run `shi secrets setup master-password`)"
            case .gateDenied(let why): return "auto-unlock: refused, \(why)"
            case .failed(let why): return "auto-unlock: failed, \(why)"
            }
        }
    }

    private let store: any MasterPasswordStore
    private let bw: any BWClient

    public init(store: any MasterPasswordStore, bw: any BWClient) {
        self.store = store
        self.bw = bw
    }

    @discardableResult
    public func unlockIfLocked() async -> Outcome {
        if await bw.isVaultUnlocked { return .alreadyUnlocked }
        let entry: MasterPasswordEntry?
        do {
            entry = try await store.read()
        } catch let error as MasterPasswordStoreError {
            if case .gateDenied(let why) = error { return .gateDenied(why) }
            return .failed(error.description)
        } catch {
            return .failed("\(error)")
        }
        guard let entry else { return .noStoredPassword }
        do {
            try await bw.unlock(masterPassword: entry.password, email: entry.email)
            return .unlocked
        } catch {
            return .failed("the stored master password did not unlock the vault")
        }
    }
}
