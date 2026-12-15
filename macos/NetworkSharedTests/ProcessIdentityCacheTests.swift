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
}
