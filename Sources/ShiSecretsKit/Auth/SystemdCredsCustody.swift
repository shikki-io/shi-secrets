import Crypto
import Foundation

// MARK: - SystemdCredsRunner (test seam protocol)

/// Abstracts the `systemd-creds` subprocess so tests can inject a fake runner.
public protocol SystemdCredsRunner: Sendable {
    /// Encrypt (seal) the given plaintext bytes and return the sealed blob.
    /// - Parameter data: plaintext 64-byte vault key pair
    /// - Returns: opaque sealed blob
    /// - Throws: `VaultKeyCustodyError.tpmUnavailable(reason:)` when TPM2 is absent
    func encrypt(_ data: Data) async throws(VaultKeyCustodyError) -> Data

    /// Decrypt (unseal) the sealed blob and return the original plaintext.
    /// - Parameter blob: sealed blob produced by `encrypt`
    /// - Returns: original plaintext
    /// - Throws: `VaultKeyCustodyError.tpmUnavailable(reason:)` on TPM error
    func decrypt(_ blob: Data) async throws(VaultKeyCustodyError) -> Data
}

// MARK: - Linux implementation

#if os(Linux)
import ShellKit

/// Linux production runner: shells out to `systemd-creds`.
/// Requires: systemd ≥ 251, `systemd-creds` on PATH, TPM2 present.
public struct ProductionSystemdCredsRunner: SystemdCredsRunner, Sendable {

    private static let timeout: TimeInterval = 30
    private let executor: any ShellExecutorProtocol

    public init(executor: any ShellExecutorProtocol = TimedShellExecutor()) {
        self.executor = executor
    }

    /// PCR 0 and 7 bind the blob to the firmware and Secure Boot state, so a tampered boot cannot unseal it.
    public func encrypt(_ data: Data) async throws(VaultKeyCustodyError) -> Data {
        let blob = try await runProcess(
            arguments: [
                "systemd-creds", "encrypt",
                "--tpm2-device=auto",
                "--tpm2-pcrs=0+7",
                "-",
                "-",
            ],
            stdin: data
        )
        guard !blob.isEmpty else {
            throw VaultKeyCustodyError.tpmUnavailable(
                reason: "systemd-creds encrypt produced empty output"
            )
        }
        return blob
    }

    public func decrypt(_ blob: Data) async throws(VaultKeyCustodyError) -> Data {
        let blob = try await runProcess(
            arguments: [
                "systemd-creds", "decrypt",
                "-",
                "-",
            ],
            stdin: blob
        )
        guard !blob.isEmpty else {
            throw VaultKeyCustodyError.tpmUnavailable(
                reason: "systemd-creds decrypt produced empty output"
            )
        }
        return blob
    }

    // MARK: - Process runner

    /// One `systemd-creds` run through ShellKit (timeout, SIGTERM/SIGKILL
    /// escalation, concurrency cap) — never a raw `Process`.
    private func runProcess(arguments: [String], stdin: Data) async throws(VaultKeyCustodyError) -> Data {
        let result: ShellCommandResult
        do {
            result = try await executor.run(
                arguments, cwd: nil, env: nil, timeout: Self.timeout, stdin: stdin
            )
        } catch {
            throw VaultKeyCustodyError.tpmUnavailable(
                reason: "systemd-creds launch failed: \(error)"
            )
        }
        guard result.exitCode == 0 else {
            let reason = result.stderrString.trimmingCharacters(in: .whitespacesAndNewlines)
            throw VaultKeyCustodyError.tpmUnavailable(
                reason: reason.isEmpty ? "exit \(result.exitCode)" : reason
            )
        }
        return result.stdout
    }
}

/// Linux SystemdCredsCustody — seals and unseals the vault key pair via
/// `systemd-creds` + TPM2.
public struct SystemdCredsCustody: VaultKeyCustody, Sendable {

    /// Path where the sealed blob is written (alongside the custody path).
    private let blobPath: String
    /// Subprocess runner (production or injected test double).
    private let runner: any SystemdCredsRunner

    /// Production init. The state directory is injected by the caller (the
    /// broker's resolved layout) — the kit holds no home-directory literal.
    /// `credentialsDirectory` is systemd's `CREDENTIALS_DIRECTORY`, when set,
    /// and wins over the state directory.
    public init(stateDirectory: String, credentialsDirectory: String? = nil) {
        let base = credentialsDirectory ?? stateDirectory
        self.blobPath = URL(filePath: base).appending(component: "vault.cred").path
        self.runner   = ProductionSystemdCredsRunner()
    }

    /// Test-only init: inject a runner and an explicit blob path.
    public init(blobPath: String, runner: any SystemdCredsRunner) {
        self.blobPath = blobPath
        self.runner   = runner
    }

    // MARK: - VaultKeyCustody

    public nonisolated var custodyDescription: String {
        "systemd-creds (linux, tpm2, blob=\(blobPath))"
    }

    public func load() async throws(VaultKeyCustodyError) -> SymmetricKeyPair? {
        guard FileManager.default.fileExists(atPath: blobPath) else {
            return nil
        }
        guard let blob = try? Data(contentsOf: URL(fileURLWithPath: blobPath)) else {
            return nil
        }
        let plaintext = try await runner.decrypt(blob)
        return try deserializeVaultKeyPair(plaintext)
    }

    public func store(_ keys: SymmetricKeyPair) async throws(VaultKeyCustodyError) {
        let plaintext = serializeVaultKeyPair(keys)
        let blob = try await runner.encrypt(plaintext)
        let dir = URL(fileURLWithPath: blobPath).deletingLastPathComponent().path
        try VaultKeyCustodyError.mapping {
            try FileManager.default.createDirectory(
                atPath: dir, withIntermediateDirectories: true
            )
            try blob.write(to: URL(fileURLWithPath: blobPath), options: [.atomic])
            try FileManager.default.setAttributes(
                [.posixPermissions: NSNumber(value: Int16(0o600))],
                ofItemAtPath: blobPath
            )
        }
    }

    public func clear() async throws(VaultKeyCustodyError) {
        guard FileManager.default.fileExists(atPath: blobPath) else { return }
        try VaultKeyCustodyError.mapping { try FileManager.default.removeItem(atPath: blobPath) }
    }
}

#else

// MARK: - Non-Linux stub

/// On non-Linux platforms (macOS, iOS, …), systemd-creds is unavailable.
/// All operations throw `tpmUnavailable` so callers fall back to the
/// platform-appropriate custody (AppleKeychainCustody on macOS).
public struct SystemdCredsCustody: VaultKeyCustody, Sendable {

    public init() {}

    /// Test-only init (matches the Linux signature so tests compile on macOS).
    public init(blobPath: String, runner: any SystemdCredsRunner) {}

    public nonisolated var custodyDescription: String {
        "systemd-creds (unavailable on this platform)"
    }

    public func load() async throws(VaultKeyCustodyError) -> SymmetricKeyPair? {
        throw VaultKeyCustodyError.tpmUnavailable(
            reason: "systemd-creds is only available on Linux"
        )
    }

    public func store(_ keys: SymmetricKeyPair) async throws(VaultKeyCustodyError) {
        throw VaultKeyCustodyError.tpmUnavailable(
            reason: "systemd-creds is only available on Linux"
        )
    }

    public func clear() async throws(VaultKeyCustodyError) {
    }
}

#endif

// MARK: - Test helpers (all platforms)

/// Fake systemd-creds runner and CI.
/// Encrypts with a trivial in-memory XOR (not secure — test-only) to avoid
/// any OS dependency. The actual byte pattern is irrelevant; correctness is
/// that encrypt(decrypt(x)) == x AND that a missing TPM2 path is tested via
/// `noTPMRunner`.
public struct FakeSystemdCredsRunner: SystemdCredsRunner, Sendable {

    /// If non-nil, both encrypt() and decrypt() throw this error.
    public let forcedError: VaultKeyCustodyError?

    public init(forcedError: VaultKeyCustodyError? = nil) {
        self.forcedError = forcedError
    }

    public func encrypt(_ data: Data) async throws(VaultKeyCustodyError) -> Data {
        if let err = forcedError { throw err }
        var out = Data([0xFE])
        out.append(contentsOf: data.map { $0 ^ 0xFF })
        return out
    }

    public func decrypt(_ blob: Data) async throws(VaultKeyCustodyError) -> Data {
        if let err = forcedError { throw err }
        guard blob.first == 0xFE else {
            throw VaultKeyCustodyError.tpmUnavailable(reason: "fake: bad magic tag")
        }
        return Data(blob.dropFirst().map { $0 ^ 0xFF })
    }
}
