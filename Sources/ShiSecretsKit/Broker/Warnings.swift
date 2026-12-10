import Foundation

/// A failure the broker survives but must not hide: one line on stderr.
public enum BrokerWarning {
    public static func emit(_ message: String) {
        FileHandle.standardError.write(Data("shikki-secrets-brokerd: WARNING \(message)\n".utf8))
    }

    /// Runs `work`, reporting a failure as "`what`: error".
    public static func ifFails(_ what: String, _ work: () throws -> Void) {
        do { try work() } catch { emit("\(what): \(error)") }
    }
}
