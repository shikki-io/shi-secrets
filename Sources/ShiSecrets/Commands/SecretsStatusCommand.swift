// SecretsStatusCommand — `shi secrets status [--json]`
//
// Reports broker daemon health + backend reachability + ACL state.
// TP-SSEC-10: reports daemon health + backend reachability.
//
// W3+W4 of features/shi-secrets-uri-scheme-and-plugin-extraction-2026-05-31.md.

import Foundation
import ShiSecretsClient
import ShiSecretsKit

/// `shi secrets status [--json]`
public struct SecretsStatusCommand {

    public let json: Bool

    public init(json: Bool = false) {
        self.json = json
    }

    public func run(brokerSocket: String) async throws -> Int32 {
        let client = ShiSecretsAPIClient(socket: brokerSocket)
        let socketReachable = await client.ping()
        let backendReachable = socketReachable ? (await client.backendHealthCheck()) : false

        var vault: VaultStatus?
        if socketReachable {
            let broker = ProductionBrokerClient(socket: SocketConnection(socketPath: brokerSocket))
            vault = try? await broker.vaultStatus()
        }
        let report = SecretsStatusReport(
            brokerSocket: brokerSocket,
            brokerReachable: socketReachable,
            backendReachable: backendReachable,
            locked: vault?.locked,
            lockReason: vault?.reason,
            custodyBackend: vault?.backend,
            sealed: SealedState.read(from: SealedState.defaultURL()),
            lastExit: LastExit.read(from: LastExit.defaultURL()),
            rotation: vault?.rotation
        )

        if json {
            print(try report.json())
        } else {
            for line in report.lines() { print(line) }
            if !socketReachable {
                fputs("Run `shi secrets brokerd start` to start the daemon.\n", stderr)
            }
        }
        return socketReachable ? 0 : 1
    }
}
