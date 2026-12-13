import Foundation

/// Where `hankod` finds the daemon core it runs.
public enum HankoDaemon {

    /// The build product name, then the installed name.
    public static let coreNames = ["shi-secrets-brokerd", "shikki-secrets-brokerd"]

    /// The core binary sitting beside `hankod`, if any.
    public static func core(
        beside executable: URL,
        isExecutable: (String) -> Bool = { FileManager.default.isExecutableFile(atPath: $0) }
    ) -> URL? {
        let directory = executable.deletingLastPathComponent()
        return coreNames.map { directory.appending(component: $0) }.first { isExecutable($0.path) }
    }
}
