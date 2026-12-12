import Crypto
import Foundation
import CoreKitTestSupport
import Testing
@testable import ShiSecretsKit

// kagami-scope: ShiSecretsKitTests

/// SystemdCredsCustodyTests — unit tests for the W3 Linux custody conformer.
///
/// KAGAMI SCOPE: ShiSecretsKitTests
///
/// No real TPM2 or systemd. All tests inject FakeSystemdCredsRunner so no
/// subprocess is launched — safe in CI and on macOS (non-Linux stub is tested
/// via the error path).
///
/// Tests:
/// noTPMRefusesAndNamesTheReason.
///   bonus: roundTrip — store+load returns the original key pair.
///   bonus: clear — removes the blob file.
///   bonus: custodyDescription — names the platform.
///   bonus: loadMissing — returns nil when blob file is absent.
@Suite("SystemdCredsCustodyTests")
struct SystemdCredsCustodyTests {

    // MARK: - Helpers

    /// A SymmetricKeyPair fixture with deterministic key material.
    private func makeKeyPair() -> SymmetricKeyPair {
        SymmetricKeyPair(
            encKey: SymmetricKey(size: .bits256),
            macKey: SymmetricKey(size: .bits256)
        )
    }

    /// Test-path SSoT: CoreKitTestSupport's package-rooted scratch, never `/tmp`.
    private let scratch = TestScratch.forPackage()

    /// Scratch directory for blob files (under the package `.tests/` root).
    private func makeTmpDir() throws -> String {
        try scratch.makeScratchDir(scope: "systemd-creds").path
    }

    /// A SystemdCredsCustody backed by the fake runner (no subprocess).
    private func fakeCustody(dir: String, error: VaultKeyCustodyError? = nil) -> SystemdCredsCustody {
        let blobPath = URL(filePath: dir).appending(component: "vault.cred").path
        return SystemdCredsCustody(
            blobPath: blobPath,
            runner: FakeSystemdCredsRunner(forcedError: error)
        )
    }

    // MARK: - T-05: no TPM refuses with a named reason (BR-05)

    @Test(
        "T-05: SystemdCredsCustody throws tpmUnavailable(reason:) when TPM is absent",
        .tags(.vaultLock)
    )
    func test_T05_noTPMRefusesAndNamesTheReason() async throws {
        let tmpDir = try makeTmpDir()
        defer { try? scratch.removeScratchDir(URL(fileURLWithPath: tmpDir)) }

        #if os(Linux)
        let custody = fakeCustody(
            dir: tmpDir,
            error: VaultKeyCustodyError.tpmUnavailable(reason: "no tpm2 device found")
        )
        #else
        let custody = SystemdCredsCustody(
            blobPath: URL(filePath: tmpDir).appending(component: "vault.cred").path,
            runner: FakeSystemdCredsRunner(
                forcedError: VaultKeyCustodyError.tpmUnavailable(reason: "not linux")
            )
        )
        #endif

        await #expect(throws: VaultKeyCustodyError.self) {
            _ = try await custody.load()
        }

        let keys = makeKeyPair()
        await #expect(throws: VaultKeyCustodyError.self) {
            try await custody.store(keys)
        }

        do {
            _ = try await custody.load()
            Issue.record("expected tpmUnavailable throw from load()")
        } catch let err as VaultKeyCustodyError {
            switch err {
            case .tpmUnavailable(let reason):
                #expect(!reason.isEmpty, "BR-05: tpmUnavailable must carry a named reason")
            default:
                Issue.record("expected tpmUnavailable, got \(err)")
            }
        } catch {
            Issue.record("unexpected error type: \(error)")
        }

        await #expect(throws: Never.self) {
            try await custody.clear()
        }
    }

    // MARK: - Round-trip: store → load returns original key pair

    @Test("round-trip: store then load returns the original key pair")
    func test_roundTrip() async throws {
        let tmpDir = try makeTmpDir()
        defer { try? scratch.removeScratchDir(URL(fileURLWithPath: tmpDir)) }

        #if os(Linux)
        let custody = fakeCustody(dir: tmpDir)
        let original = makeKeyPair()
        try await custody.store(original)
        let loaded = try await custody.load()
        let enc = try #require(loaded, "load() must return the stored key pair")
        #expect(
            enc.encKey.withUnsafeBytes({ Data($0) }) ==
            original.encKey.withUnsafeBytes({ Data($0) }),
            "encKey must round-trip identically"
        )
        #expect(
            enc.macKey.withUnsafeBytes({ Data($0) }) ==
            original.macKey.withUnsafeBytes({ Data($0) }),
            "macKey must round-trip identically"
        )
        #else
        let custody = fakeCustody(dir: tmpDir)
        await #expect(throws: VaultKeyCustodyError.self) {
            try await custody.store(makeKeyPair())
        }
        #endif
    }

    // MARK: - clear removes the blob file

    @Test("clear() removes the blob file when present (Linux only)")
    func test_clear_removesBlobFile() async throws {
        #if os(Linux)
        let tmpDir = try makeTmpDir()
        defer { try? scratch.removeScratchDir(URL(fileURLWithPath: tmpDir)) }

        let custody = fakeCustody(dir: tmpDir)
        let blobPath = URL(filePath: tmpDir).appending(component: "vault.cred").path

        try await custody.store(makeKeyPair())
        #expect(FileManager.default.fileExists(atPath: blobPath), "blob must exist after store")

        try await custody.clear()
        #expect(!FileManager.default.fileExists(atPath: blobPath), "blob must be removed after clear")
        #else
        let tmpDir = try makeTmpDir()
        defer { try? scratch.removeScratchDir(URL(fileURLWithPath: tmpDir)) }
        let custody = fakeCustody(dir: tmpDir)
        await #expect(throws: Never.self) { try await custody.clear() }
        #endif
    }

    // MARK: - load returns nil when no blob exists

    @Test("load() returns nil when no blob file exists")
    func test_load_returnsNilWhenNoBlobFile() async throws {
        #if os(Linux)
        let tmpDir = try makeTmpDir()
        defer { try? scratch.removeScratchDir(URL(fileURLWithPath: tmpDir)) }
        let custody = fakeCustody(dir: tmpDir)
        let result = try await custody.load()
        #expect(result == nil, "load must return nil when no blob file is present")
        #else
        #endif
    }

    // MARK: - custodyDescription

    @Test("custodyDescription identifies the backend")
    func test_custodyDescription() throws {
        let tmpDir = try makeTmpDir()
        defer { try? scratch.removeScratchDir(URL(fileURLWithPath: tmpDir)) }
        let custody = fakeCustody(dir: tmpDir)
        let desc = custody.custodyDescription
        #if os(Linux)
        #expect(desc.contains("systemd-creds"), "description must mention systemd-creds on Linux")
        #expect(desc.contains("tpm2"), "description must mention tpm2 on Linux")
        #else
        #expect(desc.contains("systemd-creds"), "description must mention systemd-creds (unavailable msg)")
        #endif
    }
}
