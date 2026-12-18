import CoreKit
import Testing
import Foundation
@testable import ShiSecretsKit

/// A clock the test moves by hand.
private final class TestClock: Sendable {
    private let current: LockedState<Date>
    init(_ initial: Date) { current = LockedState(initial) }
    func now() -> Date { current.withLock { $0 } }
    func advance(to date: Date) { current.withLock { $0 = date } }
}

@Suite("InMemoryCache — TP-SSEC-06")
struct InMemoryCacheTests {

    // Helper: build a URI without going through the parser.
    private func uri(_ ns: String, _ key: String) throws(ShiSecretURI.ParseError) -> ShiSecretURI {
        // The parser is the only constructor — use it.
        try ShiSecretURI.parse("shi-secret://\(ns)/\(key)")
    }

    @Test("stores + retrieves before TTL expiry")
    func storesAndRetrievesBeforeTTL() async throws {
        let now = Date(timeIntervalSinceReferenceDate: 1000)
        let cache = InMemoryCache(ttl: 30, clock: { now })
        let key = try uri("obyw", "pb-admin")
        await cache.set(key, .init(plaintext: "hello"))

        let got = await cache.get(key)
        #expect(got?.plaintext == "hello")
    }

    @Test("returns nil + evicts after TTL expiry")
    func evictsAfterTTL() async throws {
        let clock = TestClock(Date(timeIntervalSinceReferenceDate: 1000))
        let cache = InMemoryCache(ttl: 30, clock: { clock.now() })
        let key = try uri("obyw", "pb-admin")
        await cache.set(key, .init(plaintext: "hello"))

        // Advance past TTL.
        clock.advance(to: Date(timeIntervalSinceReferenceDate: 1031))
        let got = await cache.get(key)
        #expect(got == nil)

        // After expired get(), the entry should be evicted from store.
        let count = await cache.count()
        #expect(count == 0)
    }

    @Test("invalidate removes entry")
    func invalidateRemovesEntry() async throws {
        let now = Date(timeIntervalSinceReferenceDate: 1000)
        let cache = InMemoryCache(ttl: 30, clock: { now })
        let key = try uri("obyw", "pb-admin")
        await cache.set(key, .init(plaintext: "hello"))

        await cache.invalidate(key)
        let got = await cache.get(key)
        #expect(got == nil)
    }

    @Test("evictExpired clears expired in bulk")
    func evictExpiredBulk() async throws {
        let clock = TestClock(Date(timeIntervalSinceReferenceDate: 1000))
        let cache = InMemoryCache(ttl: 30, clock: { clock.now() })
        await cache.set(try uri("obyw", "a"), .init(plaintext: "a"))
        await cache.set(try uri("obyw", "b"), .init(plaintext: "b"))
        let preCount = await cache.count()
        #expect(preCount == 2)

        clock.advance(to: Date(timeIntervalSinceReferenceDate: 1100))
        await cache.evictExpired()
        let postCount = await cache.count()
        #expect(postCount == 0)
    }

    @Test("BR-SSEC-03: in-memory only — no disk artifacts created")
    func noDiskResidency() async throws {
        let marker = "never-on-disk-\(UUID().uuidString)"
        let places = [FileManager.default.temporaryDirectory, URL(filePath: FileManager.default.currentDirectoryPath)]
        let before = try places.map { try Set(FileManager.default.contentsOfDirectory(atPath: $0.path)) }

        let cache = InMemoryCache(ttl: 30)
        for i in 0..<10 {
            await cache.set(try uri("obyw", "k\(i)"), .init(plaintext: "\(marker)-\(i)"))
        }

        for (place, old) in zip(places, before) {
            let new = try Set(FileManager.default.contentsOfDirectory(atPath: place.path)).subtracting(old)
            let leaked = new.filter { name in
                FileManager.default.contents(atPath: place.appending(component: name).path)?
                    .range(of: Data(marker.utf8)) != nil
            }
            #expect(leaked.isEmpty, "the cache wrote a cached value to disk")
        }
    }
}
