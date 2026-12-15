import Dispatch
import Foundation

/// Confined to one relay stripe. A cancelled asyncAfter work item would retain
/// its captures until the original deadline, even after a short-lived flow ends.
final class TCPHandshakeDeadlines: @unchecked Sendable {
    private struct Entry {
        let deadline: DispatchTime
        let onTimeout: @Sendable () -> Void
    }

    private let interval: DispatchTimeInterval
    private var pending: [UUID: Entry] = [:]
    private var wakeScheduled = false

    init(interval: DispatchTimeInterval = .seconds(10)) {
        self.interval = interval
    }

    func schedule(id: UUID, on queue: DispatchQueue, onTimeout: @escaping @Sendable () -> Void) {
        let deadline = DispatchTime.now() + interval
        pending[id] = Entry(deadline: deadline, onTimeout: onTimeout)
        // The interval is fixed. New registrations cannot precede an armed wake,
        // even if every earlier handshake has already been cancelled.
        guard !wakeScheduled else { return }
        wakeScheduled = true
        scheduleWake(on: queue, at: deadline)
    }

    func cancel(id: UUID) {
        pending.removeValue(forKey: id)
    }

    private func scheduleWake(on queue: DispatchQueue, at deadline: DispatchTime) {
        queue.asyncAfter(deadline: deadline) { [weak self] in
            guard let self else { return }
            let now = DispatchTime.now()
            let expired = pending.compactMap { $0.value.deadline <= now ? $0.key : nil }
            for id in expired {
                pending.removeValue(forKey: id)?.onTimeout()
            }
            if let next = pending.values.lazy.map(\.deadline).min() {
                scheduleWake(on: queue, at: next)
            } else {
                wakeScheduled = false
            }
        }
    }
}
