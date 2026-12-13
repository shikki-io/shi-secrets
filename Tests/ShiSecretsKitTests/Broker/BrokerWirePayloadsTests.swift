import Foundation
import ShiSecretsKit
import Testing

/// The key names and date form an older client or broker already reads.
@Suite("Broker wire payloads")
struct BrokerWirePayloadsTests {

    @Test("vault.status keeps its snake_case rotation keys and ISO-8601 dates")
    func statusKeys() throws {
        let status = BrokerWire.Status(
            locked: false,
            reason: nil,
            backend: "keychain",
            rotation: BrokerWire.Rotation(RotationHeartbeat(
                scheduledJobs: 2, lastRun: Date(timeIntervalSince1970: 0), lastOk: true, lastError: nil
            ))
        )

        #expect(try JSONValue(encoding: status) == .object([
            "locked": .bool(false),
            "backend": .string("keychain"),
            "rotation": .object([
                "scheduled_jobs": .int(2),
                "last_run": .string("1970-01-01T00:00:00Z"),
                "last_ok": .bool(true),
            ]),
        ]))
    }

    @Test("an audit entry keeps secret_name and token_jti")
    func auditKeys() throws {
        let entry = BrokerWire.AuditEntry(
            ts: Date(timeIntervalSince1970: 0), secretName: "ci", allow: "deny", tokenJti: "j1", reason: nil
        )

        #expect(try JSONValue(encoding: entry) == .object([
            "ts": .string("1970-01-01T00:00:00Z"),
            "secret_name": .string("ci"),
            "allow": .string("deny"),
            "token_jti": .string("j1"),
        ]))
    }

    @Test("a status without a rotation object still decodes")
    func olderBroker() throws {
        let reply = JSONValue.object(["locked": .bool(true)])

        let status = try reply.decoded(as: BrokerWire.Status.self)

        #expect(status.locked)
        #expect(status.rotation == nil)
    }
}
