import Dispatch
import Foundation

private func identity(_ version: UInt8) throws -> ResolvedProcessIdentity {
    var bytes = Data(repeating: 0, count: SourceAppAuditToken.byteCount)
    bytes[bytes.count - 1] = version
    return ResolvedProcessIdentity(
        auditToken: try SourceAppAuditToken(bytes),
        processIdentifier: 42,
        processVersion: Int32(version),
        effectiveUserID: 501,
        auditUserID: 501,
        executablePath: "/usr/bin/example",
        codeSigning: .unsigned
    )
}

func testProcessIdentityCache(_ run: inout TestRun) {
    run.test("identity cache keeps full audit tokens separate and expires failures") {
        let cache = ProcessIdentityResolutionCache(capacity: 2)
        let first = try identity(1)
        let second = try identity(2)
        let failure = ProcessIdentityResolution.unavailable(.processNoLongerExists)
        cache.insert(first)
        let failed = cache.resolve(sourceAppAuditToken: second.auditToken.data, clock: { 0 }) { _ in failure }
        try expectEqual(failed, failure, "same PID with another audit token")
        let suppressed = cache.resolve(sourceAppAuditToken: second.auditToken.data, clock: { 1 }) { _ in
            .resolved(second)
        }
        try expectEqual(suppressed, failure, "failure backoff")
        let retried = cache.resolve(sourceAppAuditToken: second.auditToken.data, clock: { 2_000_000_000 }) { _ in
            .resolved(second)
        }
        try expectEqual(retried, .resolved(second), "retry after expiry")
        try expectEqual(cache.identity(for: first.auditToken), first, "unrelated identity")
        cache.trimForMemoryPressure(maximumIdentities: 0)
        try expectEqual(cache.identity(for: first.auditToken), nil, "trim first")
        try expectEqual(cache.identity(for: second.auditToken), nil, "trim second")
    }

    run.test("identity cache shares only a verified result still present after the wait") {
        let expected = try identity(1)
        let other = try identity(2)
        let token = expected.auditToken.data
        let failure = ProcessIdentityResolution.unavailable(.processNoLongerExists)
        for outcome in [ProcessIdentityResolution.resolved(expected), failure, .resolved(other)] {
            for evict in [false, true] {
                let cache = ProcessIdentityResolutionCache(capacity: 2)
                let started = DispatchSemaphore(value: 0)
                let release = DispatchSemaphore(value: 0)
                let done = DispatchGroup()
                DispatchQueue.global().async(group: done) {
                    _ = cache.resolve(sourceAppAuditToken: token, clock: { 0 }) { _ in
                        started.signal()
                        _ = release.wait(timeout: .now() + 5)
                        return outcome
                    }
                }
                defer { release.signal() }
                try expect(started.wait(timeout: .now() + 5) == .success, "first lookup started")
                var waited = false
                var retried = false
                let result = cache.resolve(
                    sourceAppAuditToken: token,
                    clock: { 0 },
                    waitForResult: { group in
                        release.signal()
                        waited = group.wait(timeout: .now() + 5) == .success
                        if evict { cache.trimForMemoryPressure(maximumIdentities: 0) }
                    }
                ) { _ in
                    retried = true
                    return .resolved(expected)
                }
                try expect(waited, "overlapping lookup was released")
                try expect(done.wait(timeout: .now() + 5) == .success, "first lookup finished")
                try expectEqual(retried, evict || outcome != .resolved(expected), "retry only if no valid identity")
                try expectEqual(result, .resolved(expected), "requested token")
                try expectEqual(cache.identity(for: other.auditToken), nil, "never cache a mismatched result")
                try expectEqual(cache.identity(for: expected.auditToken), expected, "successful retry wins")
                cache.trimForMemoryPressure(maximumIdentities: 0)
                var staleWait = false
                _ = cache.resolve(sourceAppAuditToken: token, clock: { 0 }, waitForResult: { _ in
                    staleWait = true
                }) { _ in .resolved(expected) }
                try expect(!staleWait, "completed lookup left no waiters")
            }
        }
    }

    run.test("stalled identity lookup cannot block another token or poison a later lookup") {
        let cache = ProcessIdentityResolutionCache(capacity: 2)
        let first = try identity(1)
        let second = try identity(2)
        let token = first.auditToken.data
        let started = DispatchSemaphore(value: 0)
        let release = DispatchSemaphore(value: 0)
        let done = DispatchGroup()
        DispatchQueue.global().async(group: done) {
            _ = cache.resolve(sourceAppAuditToken: token, clock: { 0 }) { _ in
                started.signal()
                _ = release.wait(timeout: .now() + 5)
                return .unavailable(.processNoLongerExists)
            }
        }
        defer { release.signal() }
        try expect(started.wait(timeout: .now() + 5) == .success, "stalled lookup started")
        var unrelatedWait = false
        let independent = cache.resolve(
            sourceAppAuditToken: second.auditToken.data,
            clock: { 0 },
            waitForResult: { _ in unrelatedWait = true }
        ) { _ in .resolved(second) }
        try expect(!unrelatedWait, "different tokens never share a wait")
        try expectEqual(independent, .resolved(second), "independent resolution")
        let retry = cache.resolve(sourceAppAuditToken: token, clock: { 0 }) { _ in .resolved(first) }
        try expectEqual(retry, .resolved(first), "timeout resolves independently")
        try expect(done.wait(timeout: .now()) == .timedOut, "stalled lookup is still outstanding")
        cache.trimForMemoryPressure(maximumIdentities: 0)
        release.signal()
        try expect(done.wait(timeout: .now() + 5) == .success, "late failure finished")
        var staleWait = false
        let fresh = cache.resolve(
            sourceAppAuditToken: token,
            clock: { 1 },
            waitForResult: { _ in staleWait = true }
        ) { _ in .resolved(first) }
        try expect(!staleWait, "no stale waiter after completion")
        try expectEqual(fresh, .resolved(first), "late failure cannot suppress new lookup")
    }
}
