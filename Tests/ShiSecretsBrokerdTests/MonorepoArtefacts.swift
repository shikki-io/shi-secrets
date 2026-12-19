import Foundation

/// Where the shikki monorepo's `deploy/` artefacts live, when this suite runs inside it.
///
/// `KernelManifestTests` and `SystemdUnitTests` both assert on files that exist in the
/// monorepo and not in this standalone repository, so both need the same two answers: the
/// repository this test file belongs to, and whether the monorepo tree is present. One
/// definition per test target -- the integration target carries its own, because a target
/// cannot see another's sources without a shared support target, which a third consumer
/// would justify and two do not.
///
/// Resolution anchors on the `.git` entry rather than counting directories. A fixed number
/// of hops cannot be right in both layouts: the monorepo nests these files under
/// `packages/ShiSecrets/`, the standalone repo does not, so the five hops this replaces
/// landed two levels ABOVE the standalone repo and sampled whatever sat beside the checkout.
/// Measured on #97: run from `~/.shikki/tmp/<lane>/<worktree>` the climb reached
/// `~/.shikki/tmp`, found an unrelated `runbooks/` directory and turned five passing tests
/// red. Anchoring on `.git` cannot resolve outside the repository, and stays correct in the
/// monorepo, where the worktree root is what carries `deploy/`.
enum MonorepoArtefacts {

    /// A git worktree stores `.git` as a FILE, so presence is tested, not directory-ness.
    static let repositoryRoot: URL = {
        var candidate = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        while candidate.path != "/" {
            if FileManager.default.fileExists(atPath: candidate.appending(path: ".git").path) {
                return candidate
            }
            candidate = candidate.deletingLastPathComponent()
        }
        return URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
    }()

    static func deployDirectory(_ relative: String) -> URL {
        relative.split(separator: "/").reduce(repositoryRoot.appending(path: "deploy")) {
            $0.appending(path: String($1))
        }
    }

    static func isPresent(_ url: URL) -> Bool {
        FileManager.default.fileExists(atPath: url.path)
    }
}
