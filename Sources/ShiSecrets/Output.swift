import Foundation

/// The one place the plugin writes to the terminal.
///
/// `result` is the command's answer on stdout (buffered), so `hanko get --value | ...` and
/// `--help` can be piped. `diagnostic` is a message about the run on stderr (unbuffered,
/// ordered with the process's other stderr), which keeps stdout clean for pipes.
enum Output {

    /// Writes `text` and a newline to stdout.
    static func result(_ text: String) {
        print(text)
    }

    /// Writes `text` exactly as given to stderr; include the newline.
    static func diagnostic(_ text: String) {
        fputs(text, stderr)
    }

    /// stdout when `succeeded`, stderr otherwise: one line for an outcome message.
    static func outcome(_ text: String, succeeded: Bool) {
        if succeeded { result(text) } else { diagnostic(text + "\n") }
    }
}
