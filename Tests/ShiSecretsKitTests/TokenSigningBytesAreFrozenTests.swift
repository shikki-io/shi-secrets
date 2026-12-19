import Crypto
import Foundation
import Testing

@testable import ShiSecretsKit

/// The bytes a ShikkiSBT signature is taken over, frozen against the encoder that produced them.
///
/// `TokenMinter.canonicalize` used to call a hand-built `JSONEncoder` this package configured
/// itself; it now names `JSONCodec.Flavour.numericDatesSorted`, which CoreKit 0.24.0 added for
/// exactly this shape. The two must agree byte for byte, because the signature is detached: a
/// single changed byte does not fail loudly, it silently invalidates every token already in
/// circulation and the broker rejects its own clients.
///
/// The goldens below were captured from the OLD encoder, before the call site moved, and are
/// pasted here as constants. That is the point — a test that re-derives the expected bytes from
/// the code under test proves only that the code agrees with itself.
@Suite("Token signing bytes are frozen")
struct TokenSigningBytesAreFrozenTests {

    /// Fixed claims. Every field is pinned, including the two dates, because the flavour's whole
    /// job is to encode them as Foundation's numeric offsets rather than ISO-8601 strings.
    private static var claims: ShikkiSBT.Claims {
        ShikkiSBT.Claims(
            sub: "agent://shi-secrets/lane",
            scope: "vault/read",
            op: .read,
            ttl: 300,
            jti: "01JFGX2YQ7K3M8N5P6R9S0T1V2",
            nbf: Date(timeIntervalSince1970: 1_766_000_000),
            diesAt: Date(timeIntervalSince1970: 1_766_000_300),
            llmTouched: false
        )
    }

    /// Captured from `FleetCodecGap.tokenSigning` at commit e6963b1, before it was deleted.
    private static let goldenCanonical = """
        {"dies_at":787693100,"jti":"01JFGX2YQ7K3M8N5P6R9S0T1V2","llm_touched":false,\
        "nbf":787692800,"op":"read","scope":"vault\\/read",\
        "sub":"agent:\\/\\/shi-secrets\\/lane","ttl":300}
        """

    @Test("the canonical bytes are the ones the old encoder produced")
    func theCanonicalBytesDidNotMove() throws {
        let produced = try TokenMinter.canonicalize(Self.claims)
        #expect(String(bytes: produced, encoding: .utf8) == Self.goldenCanonical)
    }

    /// Three properties of the shape, stated separately so a failure says which one moved.
    ///
    /// Keys are matched rather than split out: a value may itself contain `:` and `/`, so
    /// splitting the line finds pieces of values. A key is a quoted lower-snake word that
    /// opens the object or follows a comma.
    @Test("the shape is sorted keys, numeric dates and escaped slashes")
    func theShapeIsWhatTheSignatureAssumes() throws {
        let text = try #require(String(bytes: TokenMinter.canonicalize(Self.claims), encoding: .utf8))
        let keys = text.matches(of: /[{,]"([a-z_]+)":/).map { String($0.1) }
        #expect(keys == keys.sorted(), "sortedKeys is load-bearing: \(keys)")
        #expect(keys.count == 8, "expected all 8 claims, found \(keys)")
        #expect(text.contains("\"nbf\":787692800"), "a date became a string; the flavour is wrong")
        #expect(text.contains("vault\\/read"), "withoutEscapingSlashes changes the signed bytes")
    }

    /// A signature taken over the golden bytes BEFORE the change still verifies against the bytes
    /// the new call site produces. This is the property that matters to a client holding a token.
    @Test("a signature made before the change still verifies after it")
    func anOlderSignatureStillVerifies() throws {
        let key = try Curve25519.Signing.PrivateKey(rawRepresentation: Data(repeating: 0x42, count: 32))
        let signature = try #require(
            Data(base64Encoded: "Wz+2P79i443ztCyVvSlZ929pJxMZVPO0XJPEGoiN04jM41QezcAdo9CujTulZCE4U3JlsPiJmrR+k3BdEzJZCw==")
        )
        let produced = try TokenMinter.canonicalize(Self.claims)
        #expect(key.publicKey.isValidSignature(signature, for: produced))
    }
}
