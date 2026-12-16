import os
import Foundation

/// A privacy-bounded description of the process that originated an App Routing flow.
///
/// Audit tokens, listener credentials, and designated requirements are deliberately
/// absent. Those values are useful while making a trusted decision inside the
/// Network Extension, but the activity channel does not need to export them.
public struct AppRoutingActivitySource: Codable, Hashable, Sendable {
    public let processIdentifier: Int32
    public let processStartTime: ProcessStartTime?
    public let userIdentifier: UInt32
    public let executablePath: String?
    public let bundleIdentifier: String?
    public let signingIdentifier: String?
    public let teamIdentifier: String?

    public init(
        processIdentifier: Int32,
        processStartTime: ProcessStartTime? = nil,
        userIdentifier: UInt32,
        executablePath: String? = nil,
        bundleIdentifier: String? = nil,
        signingIdentifier: String? = nil,
        teamIdentifier: String? = nil
    ) {
        self.processIdentifier = processIdentifier
        self.processStartTime = processStartTime
        self.userIdentifier = userIdentifier
        self.executablePath = executablePath
        self.bundleIdentifier = bundleIdentifier
        self.signingIdentifier = signingIdentifier
        self.teamIdentifier = teamIdentifier
    }
}

public struct AppRoutingActivityDestination: Codable, Hashable, Sendable {
    public let hostname: String?
    public let ipAddress: String?
    public let port: UInt16

    public init(
        hostname: String? = nil,
        ipAddress: String? = nil,
        port: UInt16
    ) {
        self.hostname = hostname
        self.ipAddress = ipAddress
        self.port = port
    }
}

public enum AppRoutingRelayState: String, CaseIterable, Codable, Hashable, Sendable {
    /// Rejected, normal Direct, built-in bypass, and fail-open decisions do not
    /// create a measurable relay. A Direct fallback inside an already-owned
    /// Mihomo flow uses the normal relay lifecycle states.
    case notApplicable
    case pending
    case connecting
    case ready
    case relaying
    case completed
    case failed
}

/// Identifies the Network Extension data plane that observed a flow.
///
/// This field was added after App Routing activity persistence shipped, so
/// consumers must continue to treat a missing value as ordinary App Routing.
public enum AppRoutingActivityCaptureOrigin: String, Codable, Hashable, Sendable {
    case appRouting
    case dnsProxy
}

/// The latest observable state for one flow handled by App Routing.
///
/// `decision` preserves the rule engine's original result. `configuredAction`
/// records what the matching rule requested, while `effectiveAction` records
/// what the provider actually did after availability checks and fallbacks. The
/// distinction prevents a requested Mihomo route that fell back to direct from
/// being presented as proxied traffic.
public struct AppRoutingActivity: Codable, Hashable, Sendable, Identifiable {
    public let flowIdentifier: UUID
    /// Groups per-destination UDP conversations that originated from the same
    /// application UDP flow. TCP activities and legacy UDP records leave this
    /// value nil.
    public let parentFlowIdentifier: UUID?
    /// The provider that observed this flow. Legacy records leave this nil and
    /// are interpreted as ordinary App Routing by consumers.
    public let captureOrigin: AppRoutingActivityCaptureOrigin?
    public var sequence: UInt64
    public let configurationRevision: UInt64
    public let startedAt: Date
    public var endedAt: Date?
    public let source: AppRoutingActivitySource
    public let destination: AppRoutingActivityDestination
    public let transportProtocol: TransportProtocol
    public let decision: FlowTrafficDecision
    public let configuredAction: CaptureAction
    public var effectiveAction: FlowTrafficDisposition
    public let matchedRuleIdentifier: String?
    public let cause: FlowTrafficDecisionReason
    public var relayState: AppRoutingRelayState
    public var relayError: String?
    public var relayNote: String?
    public var relayLocalPort: UInt16?
    /// `true` means the provider owns the payload relay and the byte counters
    /// are exact at its delivery boundaries. `nil` preserves the legacy and
    /// pass-through meaning where payload visibility is not established.
    public var payloadBytesAreMeasured: Bool?
    public var uploadBytes: UInt64
    public var downloadBytes: UInt64
    /// Datagram counters are populated for owned UDP conversations. They stay
    /// nil for TCP and legacy pass-through records so zero is never confused
    /// with "not observable".
    public var uploadDatagrams: UInt64?
    public var downloadDatagrams: UInt64?
    public var droppedDatagrams: UInt64?
    public var lastPayloadAt: Date?

    public var id: UUID { flowIdentifier }
    /// Normalized origin for presentation and attribution. Activity records
    /// written before capture origins were introduced are App Routing records.
    public var effectiveCaptureOrigin: AppRoutingActivityCaptureOrigin {
        captureOrigin ?? .appRouting
    }
    /// Whether the Network Extension still owns this flow and can continue
    /// reporting its lifecycle and payload counters.
    ///
    /// Ordinary Direct and fail-open decisions are handed back to macOS and
    /// are therefore terminal observations rather than live managed flows.
    public var isLiveManagedFlow: Bool {
        guard endedAt == nil else { return false }
        switch relayState {
        case .pending, .connecting, .ready, .relaying:
            return true
        case .notApplicable, .completed, .failed:
            return false
        }
    }
    /// Structured, privacy-bounded rule-decision evidence carried by the
    /// provider snapshot. Legacy activity records return nil.
    public var ruleEvidence: CaptureRuleDecisionEvidence? { decision.ruleEvidence }

    public init(
        flowIdentifier: UUID = UUID(),
        parentFlowIdentifier: UUID? = nil,
        captureOrigin: AppRoutingActivityCaptureOrigin? = .appRouting,
        sequence: UInt64 = 0,
        configurationRevision: UInt64,
        startedAt: Date,
        endedAt: Date? = nil,
        source: AppRoutingActivitySource,
        destination: AppRoutingActivityDestination,
        transportProtocol: TransportProtocol,
        decision: FlowTrafficDecision,
        configuredAction: CaptureAction,
        effectiveAction: FlowTrafficDisposition,
        relayState: AppRoutingRelayState,
        relayError: String? = nil,
        relayNote: String? = nil,
        relayLocalPort: UInt16? = nil,
        payloadBytesAreMeasured: Bool? = nil,
        uploadBytes: UInt64 = 0,
        downloadBytes: UInt64 = 0,
        uploadDatagrams: UInt64? = nil,
        downloadDatagrams: UInt64? = nil,
        droppedDatagrams: UInt64? = nil,
        lastPayloadAt: Date? = nil
    ) {
        self.flowIdentifier = flowIdentifier
        self.parentFlowIdentifier = parentFlowIdentifier
        self.captureOrigin = captureOrigin
        self.sequence = sequence
        self.configurationRevision = configurationRevision
        self.startedAt = startedAt
        self.endedAt = endedAt
        self.source = source
        self.destination = destination
        self.transportProtocol = transportProtocol
        self.decision = decision
        self.configuredAction = configuredAction
        self.effectiveAction = effectiveAction
        matchedRuleIdentifier = Self.matchedRuleIdentifier(in: decision.reason)
        cause = decision.reason
        self.relayState = relayState
        self.relayError = relayError
        self.relayNote = relayNote
        self.relayLocalPort = relayLocalPort
        self.payloadBytesAreMeasured = payloadBytesAreMeasured
        self.uploadBytes = uploadBytes
        self.downloadBytes = downloadBytes
        self.uploadDatagrams = uploadDatagrams
        self.downloadDatagrams = downloadDatagrams
        self.droppedDatagrams = droppedDatagrams
        self.lastPayloadAt = lastPayloadAt
    }

    private static func matchedRuleIdentifier(
        in reason: FlowTrafficDecisionReason
    ) -> String? {
        switch reason {
        case let .rule(cause):
            return matchedRuleIdentifier(in: cause)
        case let .mihomoUnavailable(rule, _):
            return matchedRuleIdentifier(in: rule)
        case .captureDisabled, .configurationUnavailable, .contextUnavailable:
            return nil
        }
    }

    private static func matchedRuleIdentifier(in cause: RuleDecisionCause) -> String? {
        guard case let .matchedRule(identifier) = cause else { return nil }
        return identifier
    }
}

/// A cursor page from an activity ring. Activities are ordered by their most
/// recent sequence. Repeated upserts for the same flow are coalesced to its
/// latest state.
public struct AppRoutingActivityBatch: Codable, Hashable, Sendable {
    public let activities: [AppRoutingActivity]
    public let nextCursor: UInt64
    public let droppedBeforeSequence: UInt64?
    public let hasMore: Bool

    public init(
        activities: [AppRoutingActivity],
        nextCursor: UInt64,
        droppedBeforeSequence: UInt64?,
        hasMore: Bool
    ) {
        self.activities = activities
        self.nextCursor = nextCursor
        self.droppedBeforeSequence = droppedBeforeSequence
        self.hasMore = hasMore
    }
}

/// Compact wire projection used by HostBridge's relay-port → process overlay,
/// avoiding serializing full `AppRoutingActivity` records on every poll tick.
public struct AppRoutingActivityPortEntry: Codable, Hashable, Sendable {
    public let sequence: UInt64
    public let relayLocalPort: UInt16
    public let process: String
    public let matcher: String
    public let relayState: AppRoutingRelayState

    public init(
        sequence: UInt64,
        relayLocalPort: UInt16,
        process: String,
        matcher: String,
        relayState: AppRoutingRelayState
    ) {
        self.sequence = sequence
        self.relayLocalPort = relayLocalPort
        self.process = process
        self.matcher = matcher
        self.relayState = relayState
    }
}

public struct AppRoutingActivityPortBatch: Codable, Hashable, Sendable {
    public let entries: [AppRoutingActivityPortEntry]
    public let nextCursor: UInt64
    public let droppedBeforeSequence: UInt64?
    public let hasMore: Bool

    public init(
        entries: [AppRoutingActivityPortEntry],
        nextCursor: UInt64,
        droppedBeforeSequence: UInt64?,
        hasMore: Bool
    ) {
        self.entries = entries
        self.nextCursor = nextCursor
        self.droppedBeforeSequence = droppedBeforeSequence
        self.hasMore = hasMore
    }
}

/// A lock-protected, active-flow-aware, last-update-ordered activity store.
///
/// Active and terminal flows have separate O(1) indexes. Terminal history is
/// evicted before an active flow, so a long-lived relay cannot disappear merely
/// because many short flows completed after it. `capacity` remains the normal
/// total record bound: history is trimmed to leave room for active flows. When
/// concurrent active flows alone exceed it, they are retained until they become
/// terminal, at which point the history bound is restored.
///
/// Upserting an existing flow assigns a new sequence and coalesces its previous
/// value. Cursor consumers receive only records changed after their cursor.
/// When history eviction creates a gap, `droppedBeforeSequence` tells the
/// consumer that a resynchronization may be required.
public final class BoundedAppRoutingActivityRing: @unchecked Sendable {
    public let capacity: Int

    private let lock = OSAllocatedUnfairLock()
    private var active: [UUID: LinkedRecord] = [:]
    private var oldestActiveIdentifier: UUID?
    private var newestActiveIdentifier: UUID?
    private var history: [UUID: LinkedRecord] = [:]
    private var oldestHistoryIdentifier: UUID?
    private var newestHistoryIdentifier: UUID?
    private var nextSequence: UInt64 = 1
    private var droppedBefore: UInt64?

    // Only accessed under lock. UUID links keep record lifetimes independent.
    private final class LinkedRecord {
        var activity: AppRoutingActivity
        var previous: UUID?
        var next: UUID?

        init(activity: AppRoutingActivity, previous: UUID?, next: UUID?) {
            self.activity = activity
            self.previous = previous
            self.next = next
        }
    }

    public init(capacity: Int) {
        self.capacity = max(0, capacity)
        active.reserveCapacity(self.capacity)
        history.reserveCapacity(self.capacity)
    }

    public var count: Int {
        withLock { active.count + history.count }
    }

    public var activeCount: Int {
        withLock { active.count }
    }

    /// Returns the current live-flow distribution using the least sensitive
    /// stable process label available to the provider.
    public func activeSourceCounts() -> [String: Int] {
        let sources = withLock { active.values.map(\.activity.source) }
        return sources.reduce(into: [:]) { counts, source in
            let label = source.bundleIdentifier
                ?? source.signingIdentifier
                ?? source.executablePath.map(Self.lastPathComponent)
                ?? "unknown"
            counts[label, default: 0] += 1
        }
    }

    private static func lastPathComponent(_ path: String) -> String {
        let utf8 = path.utf8
        var end = utf8.endIndex
        while end > utf8.startIndex {
            let prev = utf8.index(before: end)
            if utf8[prev] == 0x2F { end = prev } else { break }
        }
        if end == utf8.startIndex { return "/" }
        var start = end
        while start > utf8.startIndex {
            let prev = utf8.index(before: start)
            if utf8[prev] == 0x2F { break }
            start = prev
        }
        return String(path[start ..< end])
    }

    public var historyCount: Int {
        withLock { history.count }
    }

    public var latestSequence: UInt64 {
        withLock { nextSequence - 1 }
    }

    public var droppedBeforeSequence: UInt64? {
        withLock { droppedBefore }
    }

    /// Inserts a flow or replaces its previous state and returns the stored
    /// value with the ring-assigned sequence.
    @discardableResult
    public func upsert(_ activity: AppRoutingActivity) -> AppRoutingActivity {
        withLock {
            precondition(nextSequence < UInt64.max, "App Routing activity sequence exhausted")

            var stored = activity
            stored.sequence = nextSequence
            nextSequence += 1

            guard capacity > 0 else {
                markDropped(stored.sequence)
                return stored
            }

            let identifier = stored.flowIdentifier
            if stored.isLiveManagedFlow {
                if active[identifier] != nil {
                    moveActiveToNewest(identifier, updatedActivity: stored)
                } else {
                    removeHistory(identifier, markAsDropped: false)
                    appendActive(stored)
                }
            } else {
                removeActive(identifier)
                removeHistory(identifier, markAsDropped: false)
                appendHistory(stored)
            }
            trimHistoryToCapacity()
            return stored
        }
    }

    /// Atomically mutates an existing activity in place under a single lock,
    /// avoiding a separate `activity(for:)` copy + `upsert(_:)` round-trip.
    @discardableResult
    public func update(
        flowIdentifier: UUID,
        _ mutate: (inout AppRoutingActivity) -> Void
    ) -> AppRoutingActivity? {
        withLock {
            precondition(nextSequence < UInt64.max, "App Routing activity sequence exhausted")
            if let record = active[flowIdentifier] {
                let assignedSequence = nextSequence
                nextSequence += 1
                mutate(&record.activity)
                record.activity.sequence = assignedSequence
                let becameTerminal = !record.activity.isLiveManagedFlow
                let updatedCopy = record.activity

                guard capacity > 0 else {
                    removeActive(flowIdentifier)
                    markDropped(assignedSequence)
                    return updatedCopy
                }
                if becameTerminal {
                    removeActive(flowIdentifier)
                    appendHistory(updatedCopy)
                    trimHistoryToCapacity()
                } else if newestActiveIdentifier != flowIdentifier {
                    relinkActiveToNewest(flowIdentifier)
                }
                return updatedCopy
            }
            guard var current = history[flowIdentifier]?.activity else {
                return nil
            }
            mutate(&current)
            current.sequence = nextSequence
            nextSequence += 1
            guard capacity > 0 else {
                removeHistory(flowIdentifier, markAsDropped: false)
                markDropped(current.sequence)
                return current
            }
            removeHistory(flowIdentifier, markAsDropped: false)
            if current.isLiveManagedFlow {
                appendActive(current)
            } else {
                appendHistory(current)
            }
            trimHistoryToCapacity()
            return current
        }
    }

    public func activity(for flowIdentifier: UUID) -> AppRoutingActivity? {
        withLock {
            active[flowIdentifier]?.activity ?? history[flowIdentifier]?.activity
        }
    }

    /// Returns records whose most recent update is newer than `cursor`.
    /// Negative limits are treated as zero; limits above capacity are harmless.
    public func batch(after cursor: UInt64 = 0, limit: Int) -> AppRoutingActivityBatch {
        let page = page(after: cursor, limit: limit) { $0.activity }
        return AppRoutingActivityBatch(
            activities: page.rows,
            nextCursor: page.rows.last?.sequence ?? min(cursor, page.latest),
            droppedBeforeSequence: page.dropped,
            hasMore: page.hasMore
        )
    }

    private struct PortSnapshot {
        let sequence: UInt64
        let port: UInt16
        let source: AppRoutingActivitySource
        let relayState: AppRoutingRelayState
    }

    /// The last page advances past trailing records with no usable relay port.
    public func portBatch(after cursor: UInt64 = 0, limit: Int) -> AppRoutingActivityPortBatch {
        let page = page(after: cursor, limit: limit) { record -> PortSnapshot? in
            guard let port = record.activity.relayLocalPort, port > 0 else { return nil }
            return PortSnapshot(
                sequence: record.activity.sequence,
                port: port,
                source: record.activity.source,
                relayState: record.activity.relayState
            )
        }
        // Resolve process labels outside the lock shared with flow admission.
        return AppRoutingActivityPortBatch(
            entries: page.rows.map(Self.portEntry),
            nextCursor: page.hasMore ? (page.rows.last?.sequence ?? page.latest) : page.latest,
            droppedBeforeSequence: page.dropped,
            hasMore: page.hasMore
        )
    }

    private func page<Row>(
        after cursor: UInt64, limit: Int, project: (LinkedRecord) -> Row?
    ) -> (rows: [Row], latest: UInt64, dropped: UInt64?, hasMore: Bool) {
        withLock {
            let latest = nextSequence - 1
            guard cursor < latest else { return ([], latest, droppedBefore, false) }

            // Initial reads start at the head. Seek from the tail for incremental polls.
            func first(_ records: [UUID: LinkedRecord], oldest: UUID?, newest: UUID?) -> LinkedRecord? {
                if let oldest, let head = records[oldest], head.activity.sequence > cursor { return head }
                var result: LinkedRecord?
                var id = newest
                while let current = id, let record = records[current], record.activity.sequence > cursor {
                    result = record
                    id = record.previous
                }
                return result
            }

            var live = first(active, oldest: oldestActiveIdentifier, newest: newestActiveIdentifier)
            var past = first(history, oldest: oldestHistoryIdentifier, newest: newestHistoryIdentifier)
            let bound = min(max(0, limit), capacity)
            var rows: [Row] = []
            rows.reserveCapacity(min(bound, active.count + history.count, Int(clamping: latest - cursor)))
            // Merge in sequence order until one extra matching row proves there is another page.
            while true {
                let row: Row?
                if let record = live, record.activity.sequence < (past?.activity.sequence ?? .max) {
                    row = project(record)
                    live = record.next.flatMap { active[$0] }
                } else if let record = past {
                    row = project(record)
                    past = record.next.flatMap { history[$0] }
                } else {
                    break
                }
                guard let row else { continue }
                if rows.count == bound { return (rows, latest, droppedBefore, true) }
                rows.append(row)
            }
            return (rows, latest, droppedBefore, false)
        }
    }

    /// Trims terminal history down to `maximumEntries` and optionally compacts
    /// oversized dictionary backing storage after load spikes or memory pressure.
    public func trimHistory(maximumEntries: Int, compactBacking: Bool = false) {
        let cap = max(0, maximumEntries)
        withLock {
            while history.count > cap, let oldestHistoryIdentifier {
                removeHistory(oldestHistoryIdentifier, markAsDropped: true)
            }
            if compactBacking {
                if history.isEmpty {
                    history.removeAll(keepingCapacity: false)
                } else if history.capacity > max(64, history.count * 4) {
                    var compacted: [UUID: LinkedRecord] = [:]
                    compacted.reserveCapacity(history.count)
                    for (k, v) in history {
                        compacted[k] = v
                    }
                    history = compacted
                }
                if active.isEmpty {
                    active.removeAll(keepingCapacity: false)
                } else if active.capacity > max(64, active.count * 4) {
                    var compacted: [UUID: LinkedRecord] = [:]
                    compacted.reserveCapacity(active.count)
                    for (k, v) in active {
                        compacted[k] = v
                    }
                    active = compacted
                }
            }
        }
    }

    private static func portEntry(_ activity: PortSnapshot) -> AppRoutingActivityPortEntry {
        let source = activity.source
        let execName: String
        if let path = source.executablePath, !path.isEmpty {
            execName = lastPathComponent(path)
        } else {
            execName = ""
        }
        let process: String
        if !execName.isEmpty {
            process = execName
        } else if let bundle = source.bundleIdentifier, !bundle.isEmpty {
            process = bundle
        } else if let signing = source.signingIdentifier, !signing.isEmpty {
            process = signing
        } else {
            process = ""
        }
        let matcher: String
        if let bundle = source.bundleIdentifier, !bundle.isEmpty {
            matcher = bundle
        } else if !execName.isEmpty {
            matcher = execName
        } else if let signing = source.signingIdentifier, !signing.isEmpty {
            matcher = signing
        } else {
            matcher = ""
        }
        return AppRoutingActivityPortEntry(
            sequence: activity.sequence,
            relayLocalPort: activity.port,
            process: process,
            matcher: matcher,
            relayState: activity.relayState
        )
    }

    /// Clears retained records without reusing sequences. Existing cursors can
    /// therefore detect that records were discarded.
    public func removeAll() {
        withLock {
            if !active.isEmpty || !history.isEmpty {
                markDropped(nextSequence - 1)
            }
            active.removeAll(keepingCapacity: true)
            oldestActiveIdentifier = nil
            newestActiveIdentifier = nil
            removeAllHistory()
        }
    }

    /// Clears completed/direct history while preserving live relay records.
    /// This is the provider-facing clear operation: active flows remain
    /// observable and continue accepting counter/final-state updates.
    public func removeHistory() {
        withLock {
            if let newestHistoryIdentifier,
               let newest = history[newestHistoryIdentifier]?.activity {
                markDropped(newest.sequence)
            }
            removeAllHistory()
        }
    }

    private func appendActive(_ activity: AppRoutingActivity) {
        let identifier = activity.flowIdentifier
        active[identifier] = LinkedRecord(
            activity: activity,
            previous: newestActiveIdentifier,
            next: nil
        )
        if let newestActiveIdentifier {
            active[newestActiveIdentifier]?.next = identifier
        } else {
            oldestActiveIdentifier = identifier
        }
        newestActiveIdentifier = identifier
    }

    private func relinkActiveToNewest(_ identifier: UUID) {
        guard newestActiveIdentifier != identifier,
              let record = active[identifier] else { return }
        if let previous = record.previous {
            active[previous]?.next = record.next
        } else {
            oldestActiveIdentifier = record.next
        }
        if let next = record.next {
            active[next]?.previous = record.previous
        }
        let oldNewest = newestActiveIdentifier
        active[identifier]!.previous = oldNewest
        active[identifier]!.next = nil
        if let oldNewest {
            active[oldNewest]?.next = identifier
        } else {
            oldestActiveIdentifier = identifier
        }
        newestActiveIdentifier = identifier
    }

    private func moveActiveToNewest(_ identifier: UUID, updatedActivity: AppRoutingActivity) {
        guard active[identifier] != nil else {
            appendActive(updatedActivity)
            return
        }
        active[identifier]!.activity = updatedActivity
        relinkActiveToNewest(identifier)
    }

    private func removeActive(_ identifier: UUID) {
        guard let removed = active.removeValue(forKey: identifier) else { return }
        if let previous = removed.previous {
            active[previous]?.next = removed.next
        } else {
            oldestActiveIdentifier = removed.next
        }
        if let next = removed.next {
            active[next]?.previous = removed.previous
        } else {
            newestActiveIdentifier = removed.previous
        }
    }

    private func appendHistory(_ activity: AppRoutingActivity) {
        let identifier = activity.flowIdentifier
        history[identifier] = LinkedRecord(
            activity: activity,
            previous: newestHistoryIdentifier,
            next: nil
        )
        if let newestHistoryIdentifier {
            history[newestHistoryIdentifier]?.next = identifier
        } else {
            oldestHistoryIdentifier = identifier
        }
        newestHistoryIdentifier = identifier
    }

    private func removeHistory(_ identifier: UUID, markAsDropped: Bool) {
        guard let removed = history.removeValue(forKey: identifier) else { return }
        if let previous = removed.previous {
            history[previous]?.next = removed.next
        } else {
            oldestHistoryIdentifier = removed.next
        }
        if let next = removed.next {
            history[next]?.previous = removed.previous
        } else {
            newestHistoryIdentifier = removed.previous
        }
        if markAsDropped {
            markDropped(removed.activity.sequence)
        }
    }

    private func trimHistoryToCapacity() {
        while active.count + history.count > capacity,
              let oldestHistoryIdentifier {
            removeHistory(oldestHistoryIdentifier, markAsDropped: true)
        }
    }

    private func removeAllHistory() {
        history.removeAll(keepingCapacity: true)
        oldestHistoryIdentifier = nil
        newestHistoryIdentifier = nil
    }

    private func markDropped(_ sequence: UInt64) {
        droppedBefore = max(droppedBefore ?? 0, sequence)
    }

    private func withLock<T>(_ operation: () throws -> T) rethrows -> T {
        lock.lock()
        defer { lock.unlock() }
        return try operation()
    }
}

/// Pure state machine used by Network Extension relays to coalesce high-rate
/// byte-counter activity without delaying lifecycle or terminal states.
public struct AppRoutingRelayReportLimiter: Sendable {
    public enum Decision: Equatable, Sendable {
        case emit
        case schedule(afterNanoseconds: UInt64)
        case suppress
    }

    private var lastRelayingReportAt: UInt64?
    private var scheduledDeadline: UInt64?
    private var finished = false

    public static let defaultMinimumIntervalNanoseconds: UInt64 = 250_000_000

    public init() {}

    /// Lifecycle states emit immediately until the first terminal report. Relaying updates emit on the
    /// first sample, then at most once per `minimumIntervalNanoseconds`.
    public mutating func decision(
        for state: AppRoutingRelayState,
        nowNanoseconds: UInt64,
        minimumIntervalNanoseconds: UInt64 = defaultMinimumIntervalNanoseconds
    ) -> Decision {
        // A late open/send completion must not move history back into the active ring.
        guard !finished else { return .suppress }
        if state == .completed || state == .failed { finished = true }
        guard state == .relaying else {
            scheduledDeadline = nil
            return .emit
        }

        guard let lastRelayingReportAt else {
            recordRelayingReport(at: nowNanoseconds)
            return .emit
        }

        let interval = max(Self.defaultMinimumIntervalNanoseconds, minimumIntervalNanoseconds)
        let nextReport = lastRelayingReportAt.addingReportingOverflow(interval)
        let deadline = nextReport.overflow ? UInt64.max : nextReport.partialValue
        if nowNanoseconds >= deadline {
            recordRelayingReport(at: nowNanoseconds)
            return .emit
        }

        if scheduledDeadline == nil {
            let remaining = deadline - nowNanoseconds
            scheduledDeadline = deadline
            return .schedule(afterNanoseconds: remaining)
        }
        return .suppress
    }

    /// Flushes a previously scheduled trailing report.
    public mutating func shouldEmitScheduledReport(nowNanoseconds: UInt64) -> Bool {
        guard let scheduledDeadline,
              nowNanoseconds >= scheduledDeadline
        else { return false }
        recordRelayingReport(at: nowNanoseconds)
        return true
    }

    private mutating func recordRelayingReport(at nowNanoseconds: UInt64) {
        lastRelayingReportAt = nowNanoseconds
        scheduledDeadline = nil
    }
}
