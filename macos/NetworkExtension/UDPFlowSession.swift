import Foundation
import MyproxyNetworkShared
@preconcurrency import Network
@preconcurrency import NetworkExtension

enum UDPFlowSessionError: Error, LocalizedError, Sendable {
    case cancelled
    case idleTimedOut
    case flowOpenFailed(String)
    case flowReadFailed(String)
    case flowWriteFailed(String)
    case responseQueueFull(maximumDatagrams: Int, maximumBytes: Int)
    case tooManyConversations(limit: Int)
    case globalConversationLimit(limit: Int)
    case unsupportedDestination
    case rejected(String)
    case directConnectionFailed(String)
    case mihomoSetupFailed(String)
    case mihomoRelayFailed(String)
    case incompleteDatagram

    var errorDescription: String? {
        switch self {
        case .cancelled:
            "The UDP flow stopped because App Routing stopped, slept, or changed generation."
        case .idleTimedOut:
            "The UDP conversation exceeded its idle timeout."
        case let .flowOpenFailed(message):
            "The intercepted UDP flow could not be opened: \(message)"
        case let .flowReadFailed(message):
            "Reading the intercepted UDP flow failed: \(message)"
        case let .flowWriteFailed(message):
            "Writing the intercepted UDP flow failed: \(message)"
        case let .responseQueueFull(datagrams, bytes):
            "The UDP response queue reached its safety limit of \(datagrams) datagrams or \(bytes) bytes."
        case let .tooManyConversations(limit):
            "This UDP socket exceeded its safety limit of \(limit) independently routed destinations."
        case let .globalConversationLimit(limit):
            "App Routing reached its safety limit of \(limit) active UDP destinations."
        case .unsupportedDestination:
            "The UDP destination could not be represented safely."
        case let .rejected(message):
            message
        case let .directConnectionFailed(message):
            "The direct UDP connection failed: \(message)"
        case let .mihomoSetupFailed(message):
            "The local Mihomo SOCKS5 UDP association failed before payload forwarding: \(message)"
        case let .mihomoRelayFailed(message):
            "The Mihomo UDP relay failed: \(message)"
        case .incompleteDatagram:
            "An upstream UDP connection returned an incomplete datagram."
        }
    }
}

private enum UDPConversationFailureStage: Sendable {
    case setup
    case relaying
}

private protocol UDPConversation: AnyObject, Sendable {
    var id: UUID { get }
    var activityIdentifier: UUID { get }
    var endpoint: SOCKS5Endpoint { get }

    func start()
    func send(
        _ payload: Data,
        completion: @escaping @Sendable (Error?) -> Void
    )
    func responseDelivered(bytes: Int)
    func recordDropped()
    func resumeReceiving()
    func stop(error: Error?, reportTerminal: Bool)
}

/// One owned NE UDP flow. Rule evaluation and upstream state are scoped to a
/// per-destination conversation so an unconnected UDP socket cannot reuse its
/// first packet's IP/port decision for later destinations.
final class UDPFlowSession: @unchecked Sendable {
    let id: UUID

    private enum Limits {
        static let maximumConversations = 64
        static let sliceShrinkCapacityThreshold = 32
    }

    private final class ConversationRecord: @unchecked Sendable {
        let key: UDPConversationKey
        let plan: UDPFlowInterceptionPlan
        var conversation: (any UDPConversation)?
        var lastActivity: UInt64 = 0
        var rejection: String?
        var droppedDatagrams: UInt64 = 0
        var pendingPayloads: ArraySlice<Data?> = []
        var ready = false
        var sendInFlight = false
        var mihomoPayloadForwarded = false
        var admissionHeld = false
        var superseded = false
        var dnsTransactions = DNSTransactionTracker()

        init(key: UDPConversationKey, plan: UDPFlowInterceptionPlan) {
            self.key = key
            self.plan = plan
        }
    }

    private struct PendingResponse: Sendable {
        let id: UInt64
        let conversationIdentifier: UUID
        let datagram: UDPFlowDatagram
    }

    private let flow: NEAppProxyUDPFlow
    private let initialPlan: UDPFlowInterceptionPlan
    private let propagateSourceMetadata: Bool
    private let profile: UDPFlowSessionProfile
    private let stripeLease: LoopbackRelayQueuePool.StripeLease
    private var queue: DispatchQueue { stripeLease.queue }
    private let queryScope: @Sendable (Data) -> DNSQueryScope?
    private let conversationKey: @Sendable (SOCKS5Endpoint, DNSQueryScope?) -> UDPConversationKey
    private let planner: @Sendable (UDPConversationKey) -> UDPFlowInterceptionPlan
    private let activitySink: @Sendable (AppRoutingActivity) -> Void
    private let observerFactory:
        @Sendable (UUID) -> @Sendable (AppRoutingRelaySnapshot) -> Void
    private let conversationCapacityRejections: AppLog.RelayCounter
    private let acquireConversationAdmission: @Sendable () -> Bool
    private let releaseConversationAdmission: @Sendable () -> Void
    private let completion: @Sendable (UUID) -> Void

    private var records: [UDPConversationKey: ConversationRecord] = [:]
    private var recordKeyByConversationID: [UUID: UDPConversationKey] = [:]
    private var initialPlanAvailable = true
    private var outboundBudget: UDPRelayQueueBudget
    private var responseBudget: UDPRelayQueueBudget
    private var globalReservedBytes = 0
    private var pendingResponses: ArraySlice<PendingResponse?> = []
    private var nextResponseID: UInt64 = 1
    private var readInFlight = false
    private var writeInFlight = false
    private var opened = false
    private var finished = false
    private var idleCheckRegistered = false
    private var emptySince: UInt64?
    private var parentDroppedDatagrams: UInt64 = 0
    private var parentHadConversation = false

    init(
        id: UUID,
        flow: NEAppProxyUDPFlow,
        initialPlan: UDPFlowInterceptionPlan,
        propagateSourceMetadata: Bool = true,
        profile: UDPFlowSessionProfile = .general,
        queryScope: @escaping @Sendable (Data) -> DNSQueryScope?,
        conversationKey: @escaping @Sendable (SOCKS5Endpoint, DNSQueryScope?) -> UDPConversationKey,
        planner: @escaping @Sendable (UDPConversationKey) -> UDPFlowInterceptionPlan,
        activitySink: @escaping @Sendable (AppRoutingActivity) -> Void,
        observerFactory:
            @escaping @Sendable (UUID) -> @Sendable (AppRoutingRelaySnapshot) -> Void,
        conversationCapacityRejections: AppLog.RelayCounter,
        acquireConversationAdmission: @escaping @Sendable () -> Bool,
        releaseConversationAdmission: @escaping @Sendable () -> Void,
        completion: @escaping @Sendable (UUID) -> Void
    ) {
        self.id = id
        self.flow = flow
        self.initialPlan = initialPlan
        self.propagateSourceMetadata = propagateSourceMetadata
        self.profile = profile
        self.queryScope = queryScope
        self.conversationKey = conversationKey
        self.planner = planner
        self.activitySink = activitySink
        self.observerFactory = observerFactory
        self.conversationCapacityRejections = conversationCapacityRejections
        self.acquireConversationAdmission = acquireConversationAdmission
        self.releaseConversationAdmission = releaseConversationAdmission
        self.completion = completion
        stripeLease = LoopbackRelayQueuePool.shared.acquireLeastLoadedStripe()
        RelayDynamicScheduler.shared.udpSessionStarted()
        let schedule = RelayDynamicScheduler.shared.udpSchedule(profile: profile)
        outboundBudget = UDPRelayQueueBudget(
            maximumDatagrams: schedule.udpMaxOutboundDatagrams,
            maximumBytes: schedule.udpMaxOutboundBytes
        )
        responseBudget = UDPRelayQueueBudget(
            maximumDatagrams: schedule.udpMaxResponseDatagrams,
            maximumBytes: schedule.udpMaxResponseBytes
        )
    }

    func start() {
        queue.async { [self] in
            guard !finished else { return }
            publishInitialActivity()
            emptySince = DispatchTime.now().uptimeNanoseconds
            ensureIdleTimer()
            AppProxyFlowCompatibility.open(flow) { [weak self] error in
                guard let self else { return }
                self.queue.async {
                    guard !self.finished else { return }
                    if let error {
                        self.finish(error: UDPFlowSessionError.flowOpenFailed(
                            error.localizedDescription
                        ))
                        return
                    }
                    self.opened = true
                    self.emptySince = DispatchTime.now().uptimeNanoseconds
                    self.readFromFlowIfPossible()
                }
            }
        }
    }

    func cancel() {
        queue.async { [self] in
            finish(error: UDPFlowSessionError.cancelled)
        }
    }

    private func publishInitialActivity() {
        var activity = initialPlan.activity
        activity.endedAt = nil
        activity.relayState = .connecting
        activity.payloadBytesAreMeasured = true
        activity.uploadDatagrams = 0
        activity.downloadDatagrams = 0
        activity.droppedDatagrams = 0
        activitySink(activity)
    }

    private func reserveOutbound(bytes: Int) -> Bool {
        guard outboundBudget.canReserve(bytes: bytes),
              GlobalUDPByteBudget.shared.reserve(bytes: bytes)
        else { return false }
        guard outboundBudget.reserve(bytes: bytes) else {
            GlobalUDPByteBudget.shared.release(bytes: bytes)
            return false
        }
        globalReservedBytes += bytes
        return true
    }

    private func releaseOutbound(bytes: Int) {
        let clamped = max(0, bytes)
        outboundBudget.release(bytes: clamped)
        let toRelease = min(clamped, globalReservedBytes)
        if toRelease > 0 {
            globalReservedBytes -= toRelease
            GlobalUDPByteBudget.shared.release(bytes: toRelease)
        }
    }

    private enum ResponseReservation {
        case reserved
        case sessionFull
        case globalFull
    }

    private func reserveResponse(bytes: Int) -> ResponseReservation {
        guard responseBudget.canReserve(bytes: bytes) else {
            return .sessionFull
        }
        guard GlobalUDPByteBudget.shared.reserve(bytes: bytes) else {
            return .globalFull
        }
        guard responseBudget.reserve(bytes: bytes) else {
            GlobalUDPByteBudget.shared.release(bytes: bytes)
            return .sessionFull
        }
        globalReservedBytes += bytes
        return .reserved
    }

    private func releaseResponse(bytes: Int) {
        let clamped = max(0, bytes)
        responseBudget.release(bytes: clamped)
        let toRelease = min(clamped, globalReservedBytes)
        if toRelease > 0 {
            globalReservedBytes -= toRelease
            GlobalUDPByteBudget.shared.release(bytes: toRelease)
        }
    }

    private func readFromFlowIfPossible() {
        guard !finished, opened, !readInFlight else { return }
        guard outboundBudget.datagramCount
                < max(1, outboundBudget.maximumDatagrams * 3 / 4),
              outboundBudget.byteCount
                < max(1, outboundBudget.maximumBytes * 3 / 4) else { return }
        readInFlight = true
        UDPAppProxyFlowCompatibility.readSkippingUnsupported(
            from: flow
        ) { [weak self] datagrams, skipped, error in
            guard let self else { return }
            self.queue.async {
                guard !self.finished else { return }
                self.readInFlight = false
                if let error {
                    self.finish(error: UDPFlowSessionError.flowReadFailed(
                        error.localizedDescription
                    ))
                    return
                }
                guard let datagrams, !datagrams.isEmpty || skipped > 0 else {
                    self.finish(error: nil)
                    return
                }
                for _ in 0..<skipped {
                    self.recordSessionDrop()
                }
                for datagram in datagrams where !self.finished {
                    self.enqueue(datagram)
                }
                self.readFromFlowIfPossible()
            }
        }
    }

    /// A datagram this session cannot route is dropped on its own; the other
    /// destinations on the same socket keep relaying.
    private func enqueue(_ datagram: UDPFlowDatagram) {
        guard datagram.payload.count <= SOCKS5Limits.maximumUDPDatagramBytes,
              reserveOutbound(bytes: datagram.payload.count)
        else {
            recordSessionDrop()
            return
        }

        let record: ConversationRecord
        do {
            record = try conversationRecord(
                for: datagram.endpoint,
                queryScope: queryScope(datagram.payload)
            )
        } catch {
            releaseOutbound(bytes: datagram.payload.count)
            recordSessionDrop()
            return
        }
        if let rejection = record.rejection {
            releaseOutbound(bytes: datagram.payload.count)
            record.droppedDatagrams = Self.increment(record.droppedDatagrams)
            record.lastActivity = DispatchTime.now().uptimeNanoseconds
            publishRejection(record, reason: rejection)
            // A socket that only reaches rejected destinations ends as before,
            // so it does not hold a session slot until the idle timeout.
            if !records.values.contains(where: { $0.conversation != nil }) {
                finish(error: UDPFlowSessionError.rejected(rejection))
            }
            return
        }
        // Guard against a record removed during setup failure before returning.
        guard records[record.key] === record else {
            releaseOutbound(bytes: datagram.payload.count)
            recordSessionDrop()
            return
        }
        record.pendingPayloads.append(datagram.payload)
        drain(record)
    }

    /// Counts a drop that has no conversation of its own against the flow's
    /// parent activity.
    private func recordSessionDrop() {
        let parentIdentifier = initialPlan.activity.flowIdentifier
        if let owner = records.values.first(where: {
            $0.plan.activity.flowIdentifier == parentIdentifier
        }) {
            if let conversation = owner.conversation {
                conversation.recordDropped()
                return
            }
            if let rejection = owner.rejection {
                owner.droppedDatagrams = Self.increment(owner.droppedDatagrams)
                publishRejection(owner, reason: rejection)
                return
            }
        }
        // Once the parent's own conversation has reported, its activity holds
        // real state and bytes; a bare snapshot here would overwrite them.
        guard initialPlanAvailable, !parentHadConversation else { return }
        parentDroppedDatagrams = Self.increment(parentDroppedDatagrams)
        observerFactory(parentIdentifier)(
            AppRoutingRelaySnapshot(
                state: .connecting,
                uploadBytes: 0,
                downloadBytes: 0,
                error: nil,
                localPort: nil,
                droppedDatagrams: parentDroppedDatagrams
            )
        )
    }

    private static func increment(_ value: UInt64) -> UInt64 {
        value == .max ? .max : value + 1
    }

    private func conversationRecord(
        for destination: SOCKS5Endpoint,
        queryScope: DNSQueryScope?
    ) throws -> ConversationRecord {
        let key = conversationKey(destination, queryScope)
        let existing = records[key]
        if let existing, !existing.superseded { return existing }

        var transferredAdmission = false
        if profile == .dns {
            // A previous upstream can still own replies. Drain it before
            // closing its socket, including when switching back to a live one.
            for old in records.values where old.key.isObsoleteUpstream(for: key) {
                old.superseded = true
                guard isSettledForReplacement(old) else { continue }
                if existing == nil && !transferredAdmission {
                    // Keep the admission slot across the switch.
                    old.admissionHeld = false
                    transferredAdmission = true
                }
                remove(old, reportTerminal: true)
            }
        }
        if let existing {
            existing.superseded = false
            return existing
        }
        // Either limit can prevent a new DNS name from getting a socket.
        // Transfer a settled slot within this flow without raising either limit.
        let flowFull = records.count >= Limits.maximumConversations
        if !transferredAdmission, flowFull || !acquireConversationAdmission() {
            guard profile == .dns,
                  let oldest = records.values.lazy.filter(isSettledForReplacement)
                      .min(by: { $0.lastActivity < $1.lastActivity }) else {
                if flowFull {
                    throw UDPFlowSessionError.tooManyConversations(
                        limit: Limits.maximumConversations
                    )
                }
                let limit = UDPFlowSessionRegistry.maximumActiveConversations
                conversationCapacityRejections.record { rejected in
                    "conversation_capacity_rejected active=\(limit) limit=\(limit) rejected=\(rejected)"
                }
                throw UDPFlowSessionError.globalConversationLimit(limit: limit)
            }
            oldest.admissionHeld = false
            remove(oldest, reportTerminal: true)
        }

        let plan: UDPFlowInterceptionPlan
        if initialPlanAvailable,
           initialPlan.configurationRevision == key.revision,
           initialPlan.initialDestination == key.destination {
            initialPlanAvailable = false
            if key.canReuseInitialPlan(directDestination: initialPlan.directDestination) {
                plan = initialPlan
            } else {
                // The payload or live routing state refined the route, so the
                // activity published at start never gets a conversation of its own.
                observerFactory(initialPlan.activity.flowIdentifier)(
                    AppRoutingRelaySnapshot(
                        state: .completed,
                        uploadBytes: 0,
                        downloadBytes: 0,
                        error: nil,
                        localPort: nil
                    )
                )
                plan = planner(key)
            }
        } else {
            plan = planner(key)
        }

        let record = ConversationRecord(key: key, plan: plan)
        if plan.activity.flowIdentifier == initialPlan.activity.flowIdentifier {
            parentHadConversation = true
        }
        record.admissionHeld = true
        records[key] = record
        assert(records.count <= Limits.maximumConversations)
        emptySince = nil
        do {
            try configure(record)
            resetIdleTimeout(for: record)
            return record
        } catch {
            // configure published a connecting activity but no conversation owns it.
            observerFactory(plan.activity.flowIdentifier)(AppRoutingRelaySnapshot(
                state: .failed, uploadBytes: 0, downloadBytes: 0,
                error: error.localizedDescription, localPort: nil
            ))
            remove(record)
            throw error
        }
    }

    private func configure(_ record: ConversationRecord) throws {
        var activity = record.plan.activity
        activity.endedAt = nil
        activity.relayState = .connecting
        activity.payloadBytesAreMeasured = true
        activity.uploadDatagrams = 0
        activity.downloadDatagrams = 0
        activity.droppedDatagrams = 0
        activitySink(activity)

        switch record.plan.decision.disposition {
        case .direct:
            configureDirect(record, note: directFallbackNote(for: record.plan))
        case .failOpen:
            configureDirect(
                record,
                note: "The UDP flow was already owned when fail-open was requested; myproxy relayed this destination directly and measured it instead of silently losing the packet."
            )
        case .reject:
            holdRejection(
                record,
                reason: "A matching App Routing rule rejected this UDP destination."
            )
        case .mihomo:
            guard let proxy = record.plan.proxy else {
                switch record.plan.unavailableFallback {
                case .direct:
                    configureDirect(
                        record,
                        note: "The requested Mihomo UDP route had no route-specific listener, so this destination used the rule's Direct fallback."
                    )
                case .profileRules:
                    configureDirect(
                        record,
                        note: "The requested Mihomo UDP group listener was unavailable; this destination used the original path because profile-rules could not be selected here."
                    )
                case .reject:
                    holdRejection(
                        record,
                        reason: "The requested Mihomo UDP route was unavailable and this rule rejects fallback."
                    )
                }
                return
            }
            guard let mihomoDestination = record.plan.mihomoDestination else {
                throw UDPFlowSessionError.unsupportedDestination
            }
            let conversation = MihomoUDPConversation(
                queue: queue,
                setupDeadlines: .forStripe(stripeLease.stripeIndex),
                activityIdentifier: activity.flowIdentifier,
                endpoint: mihomoDestination,
                proxy: proxy,
                observer: observerFactory(activity.flowIdentifier),
                ready: conversationReady,
                response: conversationResponse,
                failure: conversationFailed
            )
            record.conversation = conversation
            recordKeyByConversationID[conversation.id] = record.key
            conversation.start()
        }
    }

    private func configureDirect(
        _ record: ConversationRecord,
        note: String?
    ) {
        let conversation = DirectUDPConversation(
            queue: queue,
            flow: flow,
            activityIdentifier: record.plan.activity.flowIdentifier,
            endpoint: record.plan.directDestination ?? record.key.destination,
            note: note,
            propagateSourceMetadata: propagateSourceMetadata,
            observer: observerFactory(record.plan.activity.flowIdentifier),
            ready: conversationReady,
            response: conversationResponse,
            failure: conversationFailed
        )
        record.conversation = conversation
        recordKeyByConversationID[conversation.id] = record.key
        conversation.start()
    }

    // Keep setup/failure lifecycle callbacks asynchronous so synchronous setup
    // completion or failure inside `conversation.start()` cannot re-enter
    // `enqueue()` before `conversationRecord()` returns. Per-datagram responses
    // and send completions remain inline on `self.queue`.
    private var conversationReady: @Sendable (UUID) -> Void {
        { [weak self] identifier in
            guard let self else { return }
            self.queue.async {
                guard !self.finished,
                      let record = self.record(forConversation: identifier) else { return }
                record.ready = true
                self.drain(record)
            }
        }
    }

    private var conversationResponse: @Sendable (UUID, UDPFlowDatagram) -> Void {
        { [weak self] identifier, datagram in
            guard let self, !self.finished,
                  let record = self.record(forConversation: identifier) else { return }
            let responseID = self.nextResponseID
            self.nextResponseID &+= 1
            self.enqueueResponse(
                PendingResponse(
                    id: responseID,
                    conversationIdentifier: identifier,
                    // A hostname may be used upstream so Mihomo can apply
                    // domain rules, but the app must still observe replies
                    // from the exact endpoint it originally addressed.
                    datagram: UDPFlowDatagram(
                        payload: datagram.payload,
                        endpoint: record.key.destination
                    )
                )
            )
        }
    }

    private var conversationFailed:
        @Sendable (UUID, Error, UDPConversationFailureStage) -> Void {
        { [weak self] identifier, error, stage in
            guard let self else { return }
            self.queue.async {
                guard !self.finished else { return }
                self.handleConversationFailure(
                    identifier: identifier,
                    error: error,
                    stage: stage
                )
            }
        }
    }

    private func drain(_ record: ConversationRecord) {
        guard !finished,
              record.ready,
              !record.sendInFlight,
              let conversation = record.conversation,
              let payload = record.pendingPayloads.first ?? nil else { return }
        record.sendInFlight = true
        if profile == .dns {
            record.dnsTransactions.recordQuery(payload)
        }
        conversation.send(payload) { [weak self, weak record, byteCount = payload.count] error in
            guard let self, !self.finished, let record,
                  self.records[record.key] === record else { return }
            record.sendInFlight = false
            if let error {
                self.remove(record, error: error, reportTerminal: true)
                return
            }
            if record.conversation is MihomoUDPConversation {
                record.mihomoPayloadForwarded = true
            }
            record.pendingPayloads[record.pendingPayloads.startIndex] = nil
            record.pendingPayloads.removeFirst()
            if record.pendingPayloads.isEmpty {
                let keep = record.pendingPayloads.capacity <= Limits.sliceShrinkCapacityThreshold
                record.pendingPayloads.removeAll(keepingCapacity: keep)
            }
            self.releaseOutbound(bytes: byteCount)
            self.resetIdleTimeout(for: record)
            self.drain(record)
            self.readFromFlowIfPossible()
        }
    }

    private func enqueueResponse(_ response: PendingResponse) {
        guard !finished else { return }
        switch reserveResponse(bytes: response.datagram.payload.count) {
        case .reserved:
            pendingResponses.append(response)
            writeNextResponseIfNeeded()
        case .globalFull:
            // Global budget exhaustion from other busy sessions drops only this
            // datagram instead of tearing down an unrelated UDP or DNS flow.
            dropOverflowResponse(for: response.conversationIdentifier)
        case .sessionFull:
            if profile == .dns {
                // Never tear down a shared mDNSResponder flow on a transient burst.
                dropOverflowResponse(for: response.conversationIdentifier)
            } else {
                finish(error: UDPFlowSessionError.responseQueueFull(
                    maximumDatagrams: responseBudget.maximumDatagrams,
                    maximumBytes: responseBudget.maximumBytes
                ))
            }
        }
    }

    private func dropOverflowResponse(for conversationIdentifier: UUID) {
        if let record = record(forConversation: conversationIdentifier) {
            record.conversation?.recordDropped()
            // Both DirectUDPConversation and MihomoUDPConversation pause
            // upstream reads after delivering each response until resumed.
            // Resuming asynchronously avoids both permanent conversation stalls
            // and deep synchronous recursion during a burst.
            queue.async { [weak self] in
                guard let self, !self.finished,
                      let current = self.record(forConversation: conversationIdentifier)
                else { return }
                current.conversation?.resumeReceiving()
            }
        } else {
            recordSessionDrop()
        }
    }

    private func writeNextResponseIfNeeded() {
        guard !finished, !writeInFlight else { return }
        var batch: [PendingResponse] = []
        batch.reserveCapacity(min(pendingResponses.count, 16))
        for item in pendingResponses {
            guard let response = item else { continue }
            batch.append(response)
            if batch.count >= 16 { break }
        }
        guard !batch.isEmpty else {
            if pendingResponses.isEmpty {
                let keep = pendingResponses.capacity <= Limits.sliceShrinkCapacityThreshold
                pendingResponses.removeAll(keepingCapacity: keep)
            }
            return
        }
        writeInFlight = true
        let datagrams = batch.map(\.datagram)
        // A late completion must not keep payloads alive after removal or cancellation.
        let batchIDs = batch.map(\.id)
        UDPAppProxyFlowCompatibility.writeBatch(datagrams, to: flow) { [weak self] error in
            guard let self else { return }
            self.queue.async {
                guard !self.finished else { return }
                self.writeInFlight = false
                if let error {
                    // Only fail the flow if at least one response in this batch
                    // is still pending (i.e. its conversation wasn't removed).
                    let anyStillPending = batchIDs.contains { id in
                        self.pendingResponses.contains { $0?.id == id }
                    }
                    if anyStillPending {
                        self.finish(error: UDPFlowSessionError.flowWriteFailed(
                            error.localizedDescription
                        ))
                        return
                    }
                    self.writeNextResponseIfNeeded()
                    return
                }
                var deliveredConversations: Set<UUID> = []
                for id in batchIDs {
                    if let response = self.pendingResponses.first ?? nil, response.id == id {
                        self.pendingResponses[self.pendingResponses.startIndex] = nil
                        self.pendingResponses.removeFirst()
                        self.releaseResponse(bytes: response.datagram.payload.count)
                        if let record = self.record(forConversation: response.conversationIdentifier),
                           let conversation = record.conversation {
                            conversation.responseDelivered(bytes: response.datagram.payload.count)
                            if self.profile == .dns {
                                record.dnsTransactions.recordDeliveredResponse(
                                    response.datagram.payload
                                )
                                if record.superseded, self.isSettledForReplacement(record) {
                                    self.remove(record, reportTerminal: true)
                                    continue
                                }
                            }
                            self.resetIdleTimeout(for: record)
                            deliveredConversations.insert(response.conversationIdentifier)
                        }
                    }
                }
                assert(batchIDs.allSatisfy { id in
                    !self.pendingResponses.contains { $0?.id == id }
                })
                if self.pendingResponses.isEmpty {
                    let keep = self.pendingResponses.capacity <= Limits.sliceShrinkCapacityThreshold
                    self.pendingResponses.removeAll(keepingCapacity: keep)
                }
                for conversationID in deliveredConversations {
                    if let record = self.record(forConversation: conversationID) {
                        record.conversation?.resumeReceiving()
                    }
                }
                self.writeNextResponseIfNeeded()
            }
        }
    }

    private func handleConversationFailure(
        identifier: UUID,
        error: Error,
        stage: UDPConversationFailureStage
    ) {
        guard let record = record(forConversation: identifier) else { return }
        if stage == .setup,
           record.conversation is MihomoUDPConversation,
           !record.mihomoPayloadForwarded,
           record.plan.unavailableFallback == .direct {
            record.conversation?.stop(error: nil, reportTerminal: false)
            recordKeyByConversationID.removeValue(forKey: identifier)
            record.conversation = nil
            record.ready = false
            record.sendInFlight = false
            configureDirect(
                record,
                note: "Mihomo SOCKS5 UDP setup failed before payload forwarding; this destination used the rule's Direct fallback. \(error.localizedDescription)"
            )
            resetIdleTimeout(for: record)
            return
        }
        remove(record, error: error, reportTerminal: true)
    }

    /// Keeps the rejected destination as a record without an upstream so later
    /// datagrams to it are counted as drops instead of being re-planned.
    private func holdRejection(_ record: ConversationRecord, reason: String) {
        record.rejection = reason
        if record.admissionHeld {
            record.admissionHeld = false
            releaseConversationAdmission()
        }
    }

    private func publishRejection(
        _ record: ConversationRecord,
        reason: String
    ) {
        observerFactory(record.plan.activity.flowIdentifier)(
            AppRoutingRelaySnapshot(
                state: .failed,
                uploadBytes: 0,
                downloadBytes: 0,
                error: reason,
                localPort: nil,
                effectiveAction: .reject,
                uploadDatagrams: 0,
                downloadDatagrams: 0,
                droppedDatagrams: record.droppedDatagrams,
                lastPayloadAt: Date()
            )
        )
    }

    private func record(forConversation identifier: UUID) -> ConversationRecord? {
        guard let key = recordKeyByConversationID[identifier] else { return nil }
        return records[key]
    }

    private func resetIdleTimeout(for record: ConversationRecord) {
        record.lastActivity = DispatchTime.now().uptimeNanoseconds
        ensureIdleTimer()
    }

    private func ensureIdleTimer() {
        guard !finished, !idleCheckRegistered else { return }
        idleCheckRegistered = true
        let sweepInterval: UInt64 = profile == .dns ? 2_000_000_000 : 5_000_000_000
        LoopbackRelayQueuePool.shared.registerIdleCheck(
            stripeIndex: stripeLease.stripeIndex,
            id: id,
            sweepIntervalNanoseconds: sweepInterval,
            lastActivity: { [weak self] in
                guard let self else { return 0 }
                // Returning 1 triggers `onTimeout` (our coalesced sweep) on every
                // stripe sweep tick so individual conversations & empty linger
                // follow live dynamic timeouts with zero per-session timers.
                return self.finished ? 0 : 1
            },
            timeoutNanoseconds: { 0 },
            onTimeout: { [weak self] in
                guard let self, !self.finished else { return }
                self.sweepIdle()
                // Re-register if still alive since stripe sweep removes expired ids.
                if !self.finished {
                    self.idleCheckRegistered = false
                    self.ensureIdleTimer()
                }
            }
        )
    }

    private func unregisterIdleTimer() {
        guard idleCheckRegistered else { return }
        idleCheckRegistered = false
        LoopbackRelayQueuePool.shared.unregisterIdleCheck(
            stripeIndex: stripeLease.stripeIndex,
            id: id
        )
    }

    /// Expires idle destinations, then ends the whole session once it has had
    /// no destination for the dynamic empty-linger interval so its admission
    /// slot returns promptly under load or pressure.
    private func sweepIdle() {
        guard !finished else { return }
        let schedule = RelayDynamicScheduler.shared.udpSchedule(profile: profile)
        let timeout = UInt64(max(1, schedule.udpIdleTimeoutSeconds)) * 1_000_000_000
        let linger = UInt64(max(1, schedule.udpEmptyLingerSeconds)) * 1_000_000_000
        let now = DispatchTime.now().uptimeNanoseconds
        if !records.isEmpty {
            var expired: [ConversationRecord] = []
            for record in records.values {
                let elapsed = now >= record.lastActivity ? now - record.lastActivity : 0
                if elapsed >= timeout {
                    expired.append(record)
                }
            }
            for record in expired {
                expire(record: record)
            }
        }
        guard !finished else { return }
        if records.isEmpty {
            let since = emptySince ?? now
            emptySince = since
            let elapsed = now >= since ? now - since : 0
            if !opened {
                if elapsed >= timeout { finish(error: UDPFlowSessionError.idleTimedOut) }
            } else if elapsed >= linger {
                finish(error: nil)
            }
        }
    }

    private func expire(record: ConversationRecord) {
        guard !finished,
              records[record.key] === record else { return }
        remove(
            record,
            error: UDPFlowSessionError.idleTimedOut,
            reportTerminal: true
        )
    }

    private func remove(
        _ record: ConversationRecord,
        error: Error? = nil,
        reportTerminal: Bool = false
    ) {
        if let conversation = record.conversation {
            let conversationIdentifier = conversation.id
            recordKeyByConversationID.removeValue(forKey: conversationIdentifier)
            pendingResponses.removeAll { response in
                guard let response,
                      response.conversationIdentifier == conversationIdentifier else {
                    return false
                }
                releaseResponse(bytes: response.datagram.payload.count)
                return true
            }
            conversation.stop(error: error, reportTerminal: reportTerminal)
        }
        record.conversation = nil
        record.ready = false
        record.sendInFlight = false
        for payload in record.pendingPayloads {
            if let payload {
                releaseOutbound(bytes: payload.count)
            }
        }
        record.pendingPayloads.removeAll(keepingCapacity: false)
        records.removeValue(forKey: record.key)
        if records.isEmpty {
            emptySince = DispatchTime.now().uptimeNanoseconds
        }
        if record.admissionHeld {
            record.admissionHeld = false
            releaseConversationAdmission()
        }
        readFromFlowIfPossible()
    }

    private func finish(error: Error?) {
        guard !finished else { return }
        finished = true
        unregisterIdleTimer()
        if globalReservedBytes > 0 {
            GlobalUDPByteBudget.shared.release(bytes: globalReservedBytes)
            globalReservedBytes = 0
        }
        let parentFlowIdentifier = initialPlan.activity.flowIdentifier
        let parentIsReportedByConversation = records.values.contains {
            $0.plan.activity.flowIdentifier == parentFlowIdentifier
        }
        for record in records.values {
            record.conversation?.stop(error: error, reportTerminal: true)
            if record.admissionHeld {
                record.admissionHeld = false
                releaseConversationAdmission()
            }
        }
        records.removeAll(keepingCapacity: false)
        recordKeyByConversationID.removeAll(keepingCapacity: false)
        pendingResponses.removeAll(keepingCapacity: false)
        stripeLease.release()
        RelayDynamicScheduler.shared.udpSessionFinished()
        // A consumed DNS plan already reported its terminal state, possibly
        // long enough ago to have left the reporter's deduplication window.
        if !parentIsReportedByConversation, profile != .dns || initialPlanAvailable {
            observerFactory(parentFlowIdentifier)(
                AppRoutingRelaySnapshot(
                    state: error == nil ? .completed : .failed,
                    uploadBytes: 0,
                    downloadBytes: 0,
                    error: error?.localizedDescription,
                    localPort: nil
                )
            )
        }
        if let error {
            flow.closeReadWithError(error)
            flow.closeWriteWithError(error)
        } else if opened {
            flow.closeReadWithError(nil)
            flow.closeWriteWithError(nil)
        }
        completion(id)
    }

    private func isSettledForReplacement(_ record: ConversationRecord) -> Bool {
        guard record.admissionHeld, !record.sendInFlight, record.pendingPayloads.isEmpty,
              record.dnsTransactions.isSettled,
              let direct = record.conversation as? DirectUDPConversation,
              direct.isReadyWithoutDrops else { return false }
        return !pendingResponses.contains { $0?.conversationIdentifier == direct.id }
    }

    private func directFallbackNote(for plan: UDPFlowInterceptionPlan) -> String? {
        guard case .mihomoUnavailable = plan.decision.reason else { return nil }
        return "Mihomo was unavailable when this destination was decided, so the rule's Direct fallback was used."
    }
}

/// A single destination on an owned UDP flow, connected directly while
/// explicitly bypassing system proxy settings.
private final class DirectUDPConversation: UDPConversation, @unchecked Sendable {
    let id = UUID()
    let activityIdentifier: UUID
    let endpoint: SOCKS5Endpoint

    private let queue: DispatchQueue
    private let flow: NEAppProxyUDPFlow
    private let note: String?
    private let propagateSourceMetadata: Bool
    private let reporter: AppRoutingRelayActivityReporter
    private let readyCallback: @Sendable (UUID) -> Void
    private let responseCallback: @Sendable (UUID, UDPFlowDatagram) -> Void
    private let failureCallback:
        @Sendable (UUID, Error, UDPConversationFailureStage) -> Void
    private var connection: NWConnection?
    private var loopbackSocket: LoopbackUDPSocket?
    private var ready = false
    private var receiveInFlight = false
    private var finished = false
    private var byteLedger = UDPRelayByteLedger()
    private var uploadDatagrams: UInt64 = 0
    private var downloadDatagrams: UInt64 = 0
    private var droppedDatagrams: UInt64 = 0
    private var localPort: UInt16?
    private var lastPayloadAt: Date?

    var isReadyWithoutDrops: Bool {
        !finished && ready && droppedDatagrams == 0
    }

    init(
        queue: DispatchQueue,
        flow: NEAppProxyUDPFlow,
        activityIdentifier: UUID,
        endpoint: SOCKS5Endpoint,
        note: String?,
        propagateSourceMetadata: Bool = true,
        observer: @escaping @Sendable (AppRoutingRelaySnapshot) -> Void,
        ready: @escaping @Sendable (UUID) -> Void,
        response: @escaping @Sendable (UUID, UDPFlowDatagram) -> Void,
        failure: @escaping @Sendable (UUID, Error, UDPConversationFailureStage) -> Void
    ) {
        self.queue = queue
        self.flow = flow
        self.activityIdentifier = activityIdentifier
        self.endpoint = endpoint
        self.note = note
        self.propagateSourceMetadata = propagateSourceMetadata
        readyCallback = ready
        responseCallback = response
        failureCallback = failure
        reporter = AppRoutingRelayActivityReporter(queue: queue, observer: observer)
    }

    func start() {
        do {
            guard endpoint.port > 0 else {
                throw UDPFlowSessionError.unsupportedDestination
            }
            if let address = endpoint.address.ipAddress, address.isLoopback {
                report(.connecting)
                let socket = LoopbackUDPSocket(
                    address: address,
                    port: endpoint.port,
                    queue: queue
                )
                let boundPort = try socket.start()
                loopbackSocket = socket
                ready = true
                localPort = boundPort
                report(.ready)
                readyCallback(id)
                receiveNext()
                return
            }
            guard let port = NWEndpoint.Port(rawValue: endpoint.port),
                  let host = endpoint.address.ipAddress?.presentation
                    ?? endpoint.address.domain else {
                throw UDPFlowSessionError.unsupportedDestination
            }
            report(.connecting)
            let parameters = NWParameters.udp
            parameters.preferNoProxies = true
            if propagateSourceMetadata, #available(macOS 15.0, *) {
                flow.setMetadata(on: parameters)
            }
            let connection = NWConnection(
                host: NWEndpoint.Host(host),
                port: port,
                using: parameters
            )
            self.connection = connection
            connection.stateUpdateHandler = { [weak self] state in
                guard let self else { return }
                self.handle(state)
            }
            connection.start(queue: queue)
        } catch {
            fail(error, stage: .setup)
        }
    }

    func send(
        _ payload: Data,
        completion: @escaping @Sendable (Error?) -> Void
    ) {
        guard !finished, ready else {
            completion(UDPFlowSessionError.directConnectionFailed("The connection is not ready."))
            return
        }
        if let loopbackSocket {
            loopbackSocket.send(payload) { [weak self] error in
                guard let self else { return }
                if let error {
                    let failure = UDPFlowSessionError.directConnectionFailed(
                        error.localizedDescription
                    )
                    completion(failure)
                    self.fail(failure, stage: .relaying)
                    return
                }
                self.byteLedger.recordUpstreamAccepted(payload.count)
                self.uploadDatagrams = Self.increment(self.uploadDatagrams)
                self.lastPayloadAt = Date()
                self.report(.relaying)
                completion(nil)
            }
            return
        }
        guard let connection else {
            completion(UDPFlowSessionError.directConnectionFailed("The connection is not ready."))
            return
        }
        connection.send(
            content: payload,
            contentContext: .defaultMessage,
            isComplete: true,
            completion: .contentProcessed { [weak self, byteCount = payload.count] error in
                guard let self else { return }
                if let error {
                    let failure = UDPFlowSessionError.directConnectionFailed(
                        error.localizedDescription
                    )
                    completion(failure)
                    self.fail(failure, stage: .relaying)
                    return
                }
                self.byteLedger.recordUpstreamAccepted(byteCount)
                self.uploadDatagrams = Self.increment(self.uploadDatagrams)
                self.lastPayloadAt = Date()
                self.report(.relaying)
                completion(nil)
            }
        )
    }

    func responseDelivered(bytes: Int) {
        guard !finished else { return }
        byteLedger.recordApplicationDelivered(bytes)
        downloadDatagrams = Self.increment(downloadDatagrams)
        lastPayloadAt = Date()
        report(.relaying)
    }

    func recordDropped() {
        guard !finished else { return }
        droppedDatagrams = Self.increment(droppedDatagrams)
        report(ready ? .relaying : .connecting)
    }

    func resumeReceiving() {
        receiveNext()
    }

    func stop(error: Error?, reportTerminal: Bool) {
        guard !finished else { return }
        finished = true
        connection?.stateUpdateHandler = nil
        connection?.cancel()
        connection = nil
        loopbackSocket?.cancel()
        loopbackSocket = nil
        if reportTerminal {
            report(error == nil ? .completed : .failed, error: error?.localizedDescription)
        }
    }

    private func handle(_ state: NWConnection.State) {
        guard !finished else { return }
        switch state {
        case .ready where !ready:
            ready = true
            localPort = Self.localPort(of: connection)
            report(.ready)
            readyCallback(id)
            receiveNext()
        case let .failed(error):
            fail(
                UDPFlowSessionError.directConnectionFailed(error.localizedDescription),
                stage: ready ? .relaying : .setup
            )
        case .cancelled:
            fail(
                UDPFlowSessionError.directConnectionFailed("The connection was cancelled."),
                stage: ready ? .relaying : .setup
            )
        default:
            break
        }
    }

    private func receiveNext() {
        guard !finished, ready, !receiveInFlight else { return }
        if let loopbackSocket {
            receiveInFlight = true
            loopbackSocket.receiveMessage { [weak self] data, error in
                guard let self else { return }
                self.receiveInFlight = false
                if let error {
                    self.fail(
                        UDPFlowSessionError.directConnectionFailed(error.localizedDescription),
                        stage: .relaying
                    )
                    return
                }
                guard let data else {
                    self.receiveNext()
                    return
                }
                self.byteLedger.recordUpstreamReceived(data.count)
                self.lastPayloadAt = Date()
                self.responseCallback(
                    self.id,
                    UDPFlowDatagram(payload: data, endpoint: self.endpoint)
                )
            }
            return
        }
        guard let connection else { return }
        receiveInFlight = true
        connection.receiveMessage { [weak self] data, _, isComplete, error in
            guard let self else { return }
            self.receiveInFlight = false
            if let error {
                self.fail(
                    UDPFlowSessionError.directConnectionFailed(error.localizedDescription),
                    stage: .relaying
                )
                return
            }
            guard isComplete else {
                self.fail(UDPFlowSessionError.incompleteDatagram, stage: .relaying)
                return
            }
            guard let data else {
                self.receiveNext()
                return
            }
            self.byteLedger.recordUpstreamReceived(data.count)
            self.lastPayloadAt = Date()
            self.responseCallback(
                self.id,
                UDPFlowDatagram(payload: data, endpoint: self.endpoint)
            )
        }
    }

    private func fail(_ error: Error, stage: UDPConversationFailureStage) {
        guard !finished else { return }
        failureCallback(id, error, stage)
    }

    private func report(_ state: AppRoutingRelayState, error: String? = nil) {
        reporter.report(AppRoutingRelaySnapshot(
            state: state,
            uploadBytes: byteLedger.uploadBytes,
            downloadBytes: byteLedger.downloadBytes,
            error: error,
            note: note,
            localPort: localPort,
            effectiveAction: .direct,
            uploadDatagrams: uploadDatagrams,
            downloadDatagrams: downloadDatagrams,
            droppedDatagrams: droppedDatagrams,
            lastPayloadAt: lastPayloadAt
        ))
    }

    private static func localPort(of connection: NWConnection?) -> UInt16? {
        guard case let .hostPort(_, port) = connection?.currentPath?.localEndpoint else {
            return nil
        }
        return port.rawValue
    }

    private static func increment(_ value: UInt64) -> UInt64 {
        value == .max ? .max : value + 1
    }
}

/// One SOCKS5 UDP association per destination. This prevents Mihomo's UDP NAT
/// mapping and route evidence from conflating several destinations that came
/// from the same application socket.
private final class MihomoUDPConversation: UDPConversation, @unchecked Sendable {
    let id = UUID()
    let activityIdentifier: UUID
    let endpoint: SOCKS5Endpoint

    private let queue: DispatchQueue
    private let setupDeadlines: TCPHandshakeDeadlines
    private let proxy: ProviderSOCKSConfiguration
    private let reporter: AppRoutingRelayActivityReporter
    private let readyCallback: @Sendable (UUID) -> Void
    private let responseCallback: @Sendable (UUID, UDPFlowDatagram) -> Void
    private let failureCallback:
        @Sendable (UUID, Error, UDPConversationFailureStage) -> Void
    private var controlConnection: LoopbackTCPSocket?
    private var udpConnection: LoopbackUDPSocket?
    private var methodDecoder = SOCKS5MethodSelectionDecoder()
    private var authenticationDecoder = SOCKS5UsernamePasswordResponseDecoder()
    private var commandDecoder = SOCKS5CommandReplyDecoder()
    private var handshakeStarted = false
    private var ready = false
    private var receiveInFlight = false
    private var finished = false
    private var byteLedger = UDPRelayByteLedger()
    private var uploadDatagrams: UInt64 = 0
    private var downloadDatagrams: UInt64 = 0
    private var droppedDatagrams: UInt64 = 0
    private var localPort: UInt16?
    private var lastPayloadAt: Date?

    init(
        queue: DispatchQueue,
        setupDeadlines: TCPHandshakeDeadlines,
        activityIdentifier: UUID,
        endpoint: SOCKS5Endpoint,
        proxy: ProviderSOCKSConfiguration,
        observer: @escaping @Sendable (AppRoutingRelaySnapshot) -> Void,
        ready: @escaping @Sendable (UUID) -> Void,
        response: @escaping @Sendable (UUID, UDPFlowDatagram) -> Void,
        failure: @escaping @Sendable (UUID, Error, UDPConversationFailureStage) -> Void
    ) {
        self.queue = queue
        self.setupDeadlines = setupDeadlines
        self.activityIdentifier = activityIdentifier
        self.endpoint = endpoint
        self.proxy = proxy
        readyCallback = ready
        responseCallback = response
        failureCallback = failure
        reporter = AppRoutingRelayActivityReporter(queue: queue, observer: observer)
    }

    func start() {
        guard !finished else { return }
        report(.connecting)
        let connection = LoopbackTCPSocket(
            address: proxy.loopbackAddress,
            port: proxy.port,
            queue: queue
        )
        controlConnection = connection
        setupDeadlines.schedule(id: id, on: queue) { [weak self] in
            self?.fail(
                UDPFlowSessionError.mihomoSetupFailed("The association timed out."),
                stage: .setup
            )
        }
        connection.start(
            onReady: { [weak self] _ in
                guard let self, !self.finished, !self.handshakeStarted else { return }
                self.handshakeStarted = true
                self.beginHandshake()
            },
            onFailure: { [weak self] error in
                guard let self, !self.finished else { return }
                self.fail(
                    self.ready
                        ? UDPFlowSessionError.mihomoRelayFailed(error.localizedDescription)
                        : UDPFlowSessionError.mihomoSetupFailed(error.localizedDescription),
                    stage: self.ready ? .relaying : .setup
                )
            }
        )
    }

    private static let udpAssociateRequestData: Data = {
        let unspecified = SOCKS5Endpoint(
            address: SOCKS5Address(ipAddress: try! IPAddress("0.0.0.0")),
            port: 0
        )
        let request = try! SOCKS5CommandRequest(
            command: .udpAssociate,
            endpoint: unspecified
        )
        return try! SOCKS5Codec.encodeCommandRequest(request)
    }()

    private var preencodedUDPHeader: Data?

    func send(
        _ payload: Data,
        completion: @escaping @Sendable (Error?) -> Void
    ) {
        guard !finished, ready, let udpConnection else {
            completion(UDPFlowSessionError.mihomoRelayFailed("The UDP relay is not ready."))
            return
        }
        do {
            let header: Data
            if let existing = preencodedUDPHeader {
                header = existing
            } else {
                let encoded = try SOCKS5Codec.encodeUDPHeader(destination: endpoint)
                preencodedUDPHeader = encoded
                header = encoded
            }
            guard header.count + payload.count <= SOCKS5Limits.maximumUDPDatagramBytes else {
                throw SOCKS5CodecError.inputTooLarge(
                    limit: SOCKS5Limits.maximumUDPDatagramBytes,
                    actual: header.count + payload.count
                )
            }
            udpConnection.send(header: header, payload: payload) { [weak self] error in
                guard let self else { return }
                if let error {
                    let failure = UDPFlowSessionError.mihomoRelayFailed(
                        error.localizedDescription
                    )
                    completion(failure)
                    self.fail(failure, stage: .relaying)
                    return
                }
                self.byteLedger.recordUpstreamAccepted(payload.count)
                self.uploadDatagrams = Self.increment(self.uploadDatagrams)
                self.lastPayloadAt = Date()
                self.report(.relaying)
                completion(nil)
            }
        } catch {
            completion(error)
            fail(error, stage: .relaying)
        }
    }

    func responseDelivered(bytes: Int) {
        guard !finished else { return }
        byteLedger.recordApplicationDelivered(bytes)
        downloadDatagrams = Self.increment(downloadDatagrams)
        lastPayloadAt = Date()
        report(.relaying)
    }

    func recordDropped() {
        guard !finished else { return }
        droppedDatagrams = Self.increment(droppedDatagrams)
        report(ready ? .relaying : .connecting)
    }

    func resumeReceiving() {
        receiveNext()
    }

    func stop(error: Error?, reportTerminal: Bool) {
        guard !finished else { return }
        finished = true
        setupDeadlines.cancel(id: id)
        controlConnection?.cancel()
        controlConnection = nil
        udpConnection?.cancel()
        udpConnection = nil
        if reportTerminal {
            report(error == nil ? .completed : .failed, error: error?.localizedDescription)
        }
    }

    private func beginHandshake() {
        do {
            let negotiator = SOCKS5ClientAuthenticationNegotiator(
                credentials: proxy.credentials
            )
            try sendControl(negotiator.greeting()) { [weak self] in
                self?.receiveMethodSelection(negotiator: negotiator)
            }
        } catch {
            fail(error, stage: .setup)
        }
    }

    private func receiveMethodSelection(
        negotiator: SOCKS5ClientAuthenticationNegotiator
    ) {
        receiveControlChunk { [weak self] data in
            guard let self else { return }
            do {
                guard let selection = try self.methodDecoder.append(data) else {
                    self.receiveMethodSelection(negotiator: negotiator)
                    return
                }
                switch try negotiator.handle(selection) {
                case .authenticated:
                    self.sendAssociateRequest()
                case let .sendUsernamePassword(request):
                    try self.sendControl(request) { [weak self] in
                        self?.receiveAuthenticationResponse()
                    }
                }
            } catch {
                self.fail(error, stage: .setup)
            }
        }
    }

    private func receiveAuthenticationResponse() {
        receiveControlChunk { [weak self] data in
            guard let self else { return }
            do {
                guard let response = try self.authenticationDecoder.append(data) else {
                    self.receiveAuthenticationResponse()
                    return
                }
                try response.requireSuccess()
                self.sendAssociateRequest()
            } catch {
                self.fail(error, stage: .setup)
            }
        }
    }

    private func sendAssociateRequest() {
        do {
            try sendControl(Self.udpAssociateRequestData) { [weak self] in
                self?.receiveAssociateResponse()
            }
        } catch {
            fail(error, stage: .setup)
        }
    }

    private func receiveAssociateResponse() {
        receiveControlChunk { [weak self] data in
            guard let self else { return }
            do {
                guard let response = try self.commandDecoder.append(data) else {
                    self.receiveAssociateResponse()
                    return
                }
                let bound = try response.requireSuccess()
                guard self.commandDecoder.remainingData.isEmpty else {
                    throw UDPFlowRelayError.unexpectedControlData
                }
                self.methodDecoder.reset()
                self.authenticationDecoder.reset()
                self.commandDecoder.reset()
                let relay = try self.normalizedRelayEndpoint(bound)
                try self.startUDPConnection(to: relay)
                self.monitorControlConnection()
            } catch {
                self.fail(error, stage: .setup)
            }
        }
    }

    private func normalizedRelayEndpoint(
        _ endpoint: SOCKS5Endpoint
    ) throws -> SOCKS5Endpoint {
        guard endpoint.port > 0 else { throw UDPFlowRelayError.invalidRelayEndpoint }
        guard endpoint.address.ipAddress?.isUnspecified == true else { return endpoint }
        if let address = try? IPAddress(proxy.host) {
            return SOCKS5Endpoint(
                address: SOCKS5Address(ipAddress: address),
                port: endpoint.port
            )
        }
        return SOCKS5Endpoint(
            address: try SOCKS5Address(domain: proxy.host),
            port: endpoint.port
        )
    }

    private func startUDPConnection(to endpoint: SOCKS5Endpoint) throws {
        guard !finished else { return }
        guard let address = endpoint.address.ipAddress,
              address.isLoopback,
              endpoint.port > 0 else {
            throw UDPFlowRelayError.invalidRelayEndpoint
        }
        let connection = LoopbackUDPSocket(
            address: address,
            port: endpoint.port,
            queue: queue
        )
        let boundPort = try connection.start()
        udpConnection = connection
        ready = true
        setupDeadlines.cancel(id: id)
        localPort = boundPort
        report(.ready)
        readyCallback(id)
        receiveNext()
    }

    private func sendControl(
        _ data: Data,
        then next: @escaping @Sendable () -> Void
    ) throws {
        guard let controlConnection else { throw UDPFlowRelayError.controlConnectionClosed }
        controlConnection.send(data) { [weak self] error in
            guard let self else { return }
            if let error {
                self.fail(
                    UDPFlowSessionError.mihomoSetupFailed(error.localizedDescription),
                    stage: .setup
                )
            } else if !self.finished {
                next()
            }
        }
    }

    private func receiveControlChunk(
        _ consume: @escaping @Sendable (Data) -> Void
    ) {
        guard let controlConnection else {
            fail(UDPFlowRelayError.controlConnectionClosed, stage: .setup)
            return
        }
        controlConnection.receive(maximumLength: 64 * 1_024) { [weak self] data, isComplete, error in
            guard let self else { return }
            if let error {
                self.fail(
                    UDPFlowSessionError.mihomoSetupFailed(error.localizedDescription),
                    stage: .setup
                )
            } else if let data, !data.isEmpty {
                consume(data)
            } else if isComplete {
                self.fail(UDPFlowRelayError.controlConnectionClosed, stage: .setup)
            } else {
                self.receiveControlChunk(consume)
            }
        }
    }

    private func monitorControlConnection() {
        guard !finished, let controlConnection else { return }
        controlConnection.receive(maximumLength: 1) { [weak self] data, isComplete, error in
            guard let self else { return }
            let stage: UDPConversationFailureStage = self.ready ? .relaying : .setup
            if let error {
                self.fail(
                    self.ready
                        ? UDPFlowSessionError.mihomoRelayFailed(error.localizedDescription)
                        : UDPFlowSessionError.mihomoSetupFailed(error.localizedDescription),
                    stage: stage
                )
            } else if let data, !data.isEmpty {
                self.fail(UDPFlowRelayError.unexpectedControlData, stage: stage)
            } else if isComplete {
                self.fail(UDPFlowRelayError.controlConnectionClosed, stage: stage)
            } else {
                self.monitorControlConnection()
            }
        }
    }

    private func receiveNext() {
        guard !finished, ready, !receiveInFlight, let udpConnection else { return }
        receiveInFlight = true
        udpConnection.receiveMessage { [weak self] data, error in
            guard let self else { return }
            self.receiveInFlight = false
            if let error {
                self.fail(
                    UDPFlowSessionError.mihomoRelayFailed(error.localizedDescription),
                    stage: .relaying
                )
                return
            }
            guard let data else {
                self.receiveNext()
                return
            }
            do {
                let decoded = try SOCKS5Codec.decodeUDPDatagram(data)
                self.byteLedger.recordUpstreamReceived(decoded.payload.count)
                self.lastPayloadAt = Date()
                self.responseCallback(
                    self.id,
                    UDPFlowDatagram(
                        payload: decoded.payload,
                        endpoint: decoded.destination
                    )
                )
            } catch {
                self.fail(error, stage: .relaying)
            }
        }
    }

    private func fail(_ error: Error, stage: UDPConversationFailureStage) {
        guard !finished else { return }
        failureCallback(id, error, stage)
    }

    private func report(_ state: AppRoutingRelayState, error: String? = nil) {
        reporter.report(AppRoutingRelaySnapshot(
            state: state,
            uploadBytes: byteLedger.uploadBytes,
            downloadBytes: byteLedger.downloadBytes,
            error: error,
            localPort: localPort,
            uploadDatagrams: uploadDatagrams,
            downloadDatagrams: downloadDatagrams,
            droppedDatagrams: droppedDatagrams,
            lastPayloadAt: lastPayloadAt
        ))
    }

    private static func increment(_ value: UInt64) -> UInt64 {
        value == .max ? .max : value + 1
    }
}

final class UDPFlowSessionRegistry: @unchecked Sendable {
    static let maximumActiveConversations = NetworkRelayLimits.maximumActiveUDPConversations
    private static let maximumActiveSessions = 256

    private let lock = NSLock()
    private var generation = UUID()
    private var sessions: [UUID: UDPFlowSession] = [:]
    private var activeConversations = 0
    private let sessionCapacityRejections = AppLog.RelayCounter(.warn, "NetworkExtension.UDPSession")
    private let conversationCapacityRejections = AppLog.RelayCounter(.warn, "NetworkExtension.UDPSession")

    @discardableResult
    func start(
        id: UUID,
        flow: NEAppProxyUDPFlow,
        initialPlan: UDPFlowInterceptionPlan,
        propagateSourceMetadata: Bool = true,
        profile: UDPFlowSessionProfile = .general,
        queryScope: @escaping @Sendable (Data) -> DNSQueryScope? = { _ in nil },
        conversationKey: @escaping @Sendable (SOCKS5Endpoint, DNSQueryScope?) -> UDPConversationKey,
        planner: @escaping @Sendable (UDPConversationKey) -> UDPFlowInterceptionPlan,
        activitySink: @escaping @Sendable (AppRoutingActivity) -> Void,
        observerFactory:
            @escaping @Sendable (UUID) -> @Sendable (AppRoutingRelaySnapshot) -> Void
    ) -> Bool {
        lock.lock()
        guard sessions.count < Self.maximumActiveSessions else {
            let active = sessions.count
            lock.unlock()
            let limit = Self.maximumActiveSessions
            sessionCapacityRejections.record { rejected in
                "session_capacity_rejected active=\(active) limit=\(limit) rejected=\(rejected)"
            }
            return false
        }
        let expectedGeneration = generation
        let session = UDPFlowSession(
            id: id,
            flow: flow,
            initialPlan: initialPlan,
            propagateSourceMetadata: propagateSourceMetadata,
            profile: profile,
            queryScope: queryScope,
            conversationKey: conversationKey,
            planner: planner,
            activitySink: activitySink,
            observerFactory: observerFactory,
            conversationCapacityRejections: conversationCapacityRejections,
            acquireConversationAdmission: { [weak self] in
                self?.acquireConversation() ?? false
            },
            releaseConversationAdmission: { [weak self] in
                self?.releaseConversation()
            },
            completion: { [weak self] identifier in
                self?.remove(identifier, generation: expectedGeneration)
            }
        )
        sessions[id] = session
        lock.unlock()
        session.start()
        return true
    }

    func cancelAll() {
        lock.lock()
        generation = UUID()
        let current = Array(sessions.values)
        sessions.removeAll(keepingCapacity: false)
        lock.unlock()
        current.forEach { $0.cancel() }
    }

    private func acquireConversation() -> Bool {
        lock.lock()
        guard activeConversations < Self.maximumActiveConversations else {
            lock.unlock()
            return false
        }
        activeConversations += 1
        lock.unlock()
        return true
    }

    private func releaseConversation() {
        lock.lock()
        activeConversations = max(0, activeConversations - 1)
        lock.unlock()
    }

    private func remove(_ identifier: UUID, generation expectedGeneration: UUID) {
        lock.lock()
        if generation == expectedGeneration {
            sessions.removeValue(forKey: identifier)
        }
        lock.unlock()
    }
}

/// Startup probe used by the DNS provider. Success means the private listener
/// accepted the configured authentication and created a SOCKS5 UDP association;
/// no DNS destination or payload is sent by the probe.
final class MihomoUDPAssociationProbe: @unchecked Sendable {
    private let queue = DispatchQueue(label: "local.harry.myproxy.socks-udp-probe")
    private var conversation: MihomoUDPConversation?
    private var completion: (@Sendable (Error?) -> Void)?
    private var cancelled = false

    func start(
        proxy: ProviderSOCKSConfiguration,
        completion: @escaping @Sendable (Error?) -> Void
    ) {
        queue.async { [self] in
            guard self.completion == nil else { return }
            guard !cancelled else {
                completion(UDPFlowSessionError.cancelled)
                return
            }
            self.completion = completion
            do {
                let endpoint = SOCKS5Endpoint(
                    address: SOCKS5Address(ipAddress: try IPAddress("127.0.0.1")),
                    port: 53
                )
                let conversation = MihomoUDPConversation(
                    queue: queue,
                    setupDeadlines: TCPHandshakeDeadlines(),
                    activityIdentifier: UUID(),
                    endpoint: endpoint,
                    proxy: proxy,
                    observer: { _ in },
                    ready: { [weak self] _ in self?.finish(nil) },
                    response: { _, _ in },
                    failure: { [weak self] _, error, _ in self?.finish(error) }
                )
                self.conversation = conversation
                conversation.start()
            } catch {
                finish(error)
            }
        }
    }

    func cancel() {
        queue.async { [self] in
            cancelled = true
            finish(UDPFlowSessionError.cancelled)
        }
    }

    private func finish(_ error: Error?) {
        guard let completion else { return }
        self.completion = nil
        conversation?.stop(error: nil, reportTerminal: false)
        conversation = nil
        completion(error)
    }
}

private extension UDPFlowInterceptionPlan {
    var configurationRevision: UInt64 { activity.configurationRevision }
}
