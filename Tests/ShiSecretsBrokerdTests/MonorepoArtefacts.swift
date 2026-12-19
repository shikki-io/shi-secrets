import CoreKitTestSupport
import Foundation

/// Where the shikki monorepo's `deploy/` artefacts live, when this suite runs inside it.
///
/// `KernelManifestTests` and `SystemdUnitTests` both assert on files that exist in the
/// monorepo and not in this standalone repository, so both need the same two answers: the
/// root those artefacts hang off, and whether the tree is present at all.
///
/// The root comes from `TestPackagePaths.packageRoot()`, CoreKit's test-path source of truth,
/// which walks up to the `Package.swift` that owns the file. The five-hop climb this replaces
/// was not bounded by anything: it fits the monorepo, where these files sit under
/// `packages/ShiSecrets/`, and overshoots the standalone repo by two, so it resolved to
/// whatever happened to sit beside the checkout. Measured on #97 -- run from
/// `~/.shikki/tmp/<lane>/<worktree>` the climb reached `~/.shikki/tmp`, found another lane's
/// `runbooks/` directory and turned five passing tests red.
///
/// In the monorepo the artefacts hang off the worktree root rather than off this package, so
/// one step is taken past `packages/` -- recognised by that directory's NAME, never by a hop
/// count, and taken only when it is actually there.
enum MonorepoArtefacts {

    private static let packagesDirName = "packages"
    private static let deployDirName = "deploy"

    static let artefactRoot: URL = {
        let packageRoot = TestPackagePaths.packageRoot()
        let parent = packageRoot.deletingLastPathComponent()
        return parent.lastPathComponent == packagesDirName ? parent.deletingLastPathComponent() : packageRoot
    }()

    /// Components, not a joined string: a separator literal is itself a hardcoded path.
    static func deployDirectory(_ components: String...) -> URL {
        components.reduce(artefactRoot.appending(path: deployDirName)) { $0.appending(path: $1) }
    }

    static func isPresent(_ url: URL) -> Bool {
        FileManager.default.fileExists(atPath: url.path)
    }
}
