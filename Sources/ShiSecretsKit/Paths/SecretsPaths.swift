import CoreKit
import Foundation

/// The environment variables the vault lifecycle reads.
public enum SecretsEnvKey: String, EnvironmentKey {
    case home = "HOME"
    case agentToken = "SHIKKI_AGENT_TOKEN"
    case credentialsDirectory = "CREDENTIALS_DIRECTORY"
    case brokerSocket = "SHIKKI_BROKER_SOCKET"
    case testKeychain = "SHIKKI_TEST_KEYCHAIN"
    case e2eAgentsFile = "SHIKKI_E2E_AGENTS_FILE"
    case e2eRotationTickSeconds = "SHIKKI_E2E_ROTATION_TICK_SECONDS"
    case e2eStoredMasterEmail = "SHIKKI_E2E_STORED_MASTER_EMAIL"
    case e2eStoredMasterPassword = "SHIKKI_E2E_STORED_MASTER_PASSWORD" // shi-doctor: secret-scan exempt — an environment variable name
    case peerCheck = "SHI_SECRETS_PEER_CHECK"
    case e2eVaultURL = "SHIKKI_E2E_VAULT_URL"

    /// The value in the process environment, nil when unset or empty.
    public static func value(_ key: SecretsEnvKey) -> String? { TypedEnvironment.current()[key] }
}

/// The one place this package spells where its files live under the shikki home.
public enum SecretsPaths {

    // swiftlint:disable:next hardcoded_shikki_home
    public static let shikkiFolder = ".shikki"

    public static func shikki(home: String = BrokerHome.path()) -> URL {
        URL(filePath: home).appending(component: shikkiFolder)
    }

    /// Run-time state: sealed marker, last exit, job history.
    public static func run(_ file: String, home: String = BrokerHome.path()) -> URL {
        shikki(home: home).appending(components: "run", file)
    }

    public static func settings(home: String = BrokerHome.path()) -> URL {
        shikki(home: home).appending(components: "settings", "secrets-brokerd.toml")
    }

    public static func machineUUID(home: String = BrokerHome.path()) -> URL {
        shikki(home: home).appending(components: "config", "machine-uuid")
    }

    public static func statusCache(home: String = BrokerHome.path()) -> URL {
        shikki(home: home).appending(components: "cache", "secrets-brokerd", "cache.json")
    }

    public static func lastSync(home: String = BrokerHome.path()) -> URL {
        shikki(home: home).appending(components: "state", "secrets-brokerd-last-sync")
    }

    public static func credentials(home: String = BrokerHome.path()) -> URL {
        shikki(home: home).appending(component: "credentials")
    }

    public static func agents(home: String = BrokerHome.path()) -> URL {
        shikki(home: home).appending(component: "secrets-agents.json")
    }

    public static func vaultBackups(home: String = BrokerHome.path()) -> URL {
        shikki(home: home).appending(components: "backups", "secrets")
    }

    public static func installedBinary(_ name: String, home: String) -> URL {
        shikki(home: home).appending(components: "bin", name)
    }

    public static func launchAgents(home: String) -> URL {
        shikki(home: home).appending(component: "LaunchAgents")
    }
}
