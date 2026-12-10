// StopSignalTests: every stop request names its signal and its sender.

import Foundation
import Testing
@testable import ShiSecretsBrokerd

@Suite("StopSignal: the stop log names the sender")
struct StopSignalTests {

    @Test("a SIGTERM from launchd is named with the sender pid and program")
    func namesSender() {
        let line = StopSignal.describe(
            StopSignal.Record(signal: SIGTERM, senderPid: 1),
            processName: { _ in "/sbin/launchd" }
        )
        #expect(line.contains("SIGTERM"))
        #expect(line.contains("pid 1"))
        #expect(line.contains("/sbin/launchd"))
    }

    @Test("a sender that is already gone is reported as an unknown program, not dropped")
    func goneSender() {
        let line = StopSignal.describe(
            StopSignal.Record(signal: SIGINT, senderPid: 4242),
            processName: { _ in nil }
        )
        #expect(line.contains("SIGINT"))
        #expect(line.contains("pid 4242"))
        #expect(line.contains("unknown program"))
    }

    @Test("pid 0 means the kernel or the process itself")
    func kernelSender() {
        let line = StopSignal.describe(StopSignal.Record(signal: SIGTERM, senderPid: 0))
        #expect(line.contains("sender unknown"))
    }

    @Test("no recorded signal says the loop ended on its own")
    func noSignal() {
        #expect(StopSignal.describe(nil).contains("without a signal"))
    }

    @Test("the live resolver names this very process")
    func liveResolver() {
        let path = StopSignal.liveProcessName(getpid())
        #expect(path?.isEmpty == false)
    }
}
