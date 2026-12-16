import Foundation
import MyproxyNetworkShared

/// Provider-facing name for the shared, independently testable activity ring.
/// Keeping the implementation in MyproxyNetworkShared lets both the system
/// extension and host-side test target use exactly the same cursor semantics.
typealias AppRoutingActivityRing = BoundedAppRoutingActivityRing

struct AppRoutingRelaySnapshot: Sendable {
    let state: AppRoutingRelayState
    let uploadBytes: UInt64
    let downloadBytes: UInt64
    let error: String?
    let note: String?
    let localPort: UInt16?
    let effectiveAction: FlowTrafficDisposition?
    let uploadDatagrams: UInt64?
    let downloadDatagrams: UInt64?
    let droppedDatagrams: UInt64?
    let lastPayloadAt: Date?

    init(
        state: AppRoutingRelayState,
        uploadBytes: UInt64,
        downloadBytes: UInt64,
        error: String?,
        note: String? = nil,
        localPort: UInt16?,
        effectiveAction: FlowTrafficDisposition? = nil,
        uploadDatagrams: UInt64? = nil,
        downloadDatagrams: UInt64? = nil,
        droppedDatagrams: UInt64? = nil,
        lastPayloadAt: Date? = nil
    ) {
        self.state = state
        self.uploadBytes = uploadBytes
        self.downloadBytes = downloadBytes
        self.error = error
        self.note = note
        self.localPort = localPort
        self.effectiveAction = effectiveAction
        self.uploadDatagrams = uploadDatagrams
        self.downloadDatagrams = downloadDatagrams
        self.droppedDatagrams = droppedDatagrams
        self.lastPayloadAt = lastPayloadAt
    }
}

/// Relay-queue-confined publisher that turns high-frequency byte updates into
/// bounded telemetry while preserving immediate lifecycle and final reports.
final class AppRoutingRelayActivityReporter: @unchecked Sendable {
    private let queue: DispatchQueue
    private let observer: @Sendable (AppRoutingRelaySnapshot) -> Void
    private var limiter = AppRoutingRelayReportLimiter()
    private var latestSnapshot: AppRoutingRelaySnapshot?
    private var scheduledReport: DispatchSourceTimer?
    private var hasEmittedRelaying = false

    init(
        queue: DispatchQueue,
        observer: @escaping @Sendable (AppRoutingRelaySnapshot) -> Void
    ) {
        self.queue = queue
        self.observer = observer
    }

    func report(_ snapshot: AppRoutingRelaySnapshot) {
        latestSnapshot = snapshot
        // Always emit lifecycle/terminal transitions immediately. For periodic
        // relaying byte updates, scale the interval dynamically with active
        // load and skip trailing updates when no Host consumer has polled
        // recently (the first `.relaying` sample and terminal totals still emit).
        if snapshot.state == .relaying && hasEmittedRelaying && !RelayDynamicScheduler.shared.hasRecentActivityConsumer {
            cancelScheduledReport()
            return
        }
        let now = DispatchTime.now().uptimeNanoseconds
        let interval = RelayDynamicScheduler.shared.activityReportIntervalNanoseconds
        switch limiter.decision(
            for: snapshot.state,
            nowNanoseconds: now,
            minimumIntervalNanoseconds: interval
        ) {
        case .emit:
            if snapshot.state == .relaying {
                hasEmittedRelaying = true
            }
            cancelScheduledReport()
            observer(snapshot)
        case let .schedule(afterNanoseconds):
            scheduleReport(afterNanoseconds: afterNanoseconds)
        case .suppress:
            break
        }
    }

    private func scheduleReport(afterNanoseconds: UInt64) {
        guard scheduledReport == nil else { return }
        // A cancelled asyncAfter item stays queued until its original deadline.
        let timer = DispatchSource.makeTimerSource(queue: queue)
        let deadline = DispatchTime.now() + .nanoseconds(Int(clamping: afterNanoseconds))
        timer.setEventHandler { [weak self] in
            guard let self else { return }
            // Dispatch timers can fire early. Keep the pending sample armed.
            if DispatchTime.now() < deadline {
                self.scheduledReport?.schedule(deadline: deadline)
                return
            }
            self.flushScheduledReport()
        }
        scheduledReport = timer
        timer.schedule(deadline: deadline)
        timer.resume()
    }

    private func flushScheduledReport() {
        scheduledReport = nil
        guard let latestSnapshot,
              latestSnapshot.state == .relaying,
              limiter.shouldEmitScheduledReport(
                  nowNanoseconds: DispatchTime.now().uptimeNanoseconds
              )
        else { return }
        observer(latestSnapshot)
    }

    private func cancelScheduledReport() {
        scheduledReport?.cancel()
        scheduledReport = nil
    }
}
