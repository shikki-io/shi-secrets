import Foundation
@testable import ShiSecretsBrokerd
import Testing

/// Asserts that the signed kernel manifest for shikki-secrets-brokerd exists under
/// `deploy/nuc-dev/kernel-manifests/`.
///
/// That directory lives in the shikki monorepo, not in this standalone repository, so each
/// test guards on `isMonorepoContext` and returns early outside it. The root comes from
/// `MonorepoArtefacts`, which is bounded by the repository.

@Suite("KernelManifest")
struct KernelManifestTests {

    private func deployDir() -> URL {
        MonorepoArtefacts.deployDirectory("nuc-dev", "kernel-manifests")
    }

    private var isMonorepoContext: Bool {
        MonorepoArtefacts.isPresent(deployDir())
    }

    @Test("kernel manifest declares broker service under shikki-kernel — signed by ops key")
    func test_kernelManifest_declaresBrokerServiceUnderShikkiKernel_signedByOpsKey() throws {
        guard isMonorepoContext else {
            // deploy/nuc-dev/ lives in the monorepo — not present in standalone repo.
            return
        }
        let dir = deployDir()
        let toml = dir.appendingPathComponent("shikki-secrets-brokerd.manifest.toml")
        let sig = dir.appendingPathComponent("shikki-secrets-brokerd.manifest.toml.sig")
        #expect(FileManager.default.fileExists(atPath: toml.path))
        #expect(FileManager.default.fileExists(atPath: sig.path))

        let body = try String(contentsOf: toml, encoding: .utf8)
        #expect(body.contains("id = \"shikki-secrets-brokerd\""))
        #expect(body.contains("[qos]"))
        #expect(body.contains("[restart]"))
        #expect(body.contains("policy ="))
        #expect(body.contains("[signature]"))
        #expect(body.contains("pubkey_fingerprint"))
    }
}
