import Dispatch
import Foundation
import MyproxyNetworkShared

/// Process-wide dynamic resource and scheduling coordinator for the Network
/// Extension process (shared by TransparentProxyProvider and DNSProxyProvider).
///
/// Subscribes to macOS kernel memory pressure events and tracks live relay/UDP
/// session counts so timeouts, read chunk sizes, global UDP byte limits,
/// telemetry intervals, and cache/ring trimming adapt automatically under high
/// load and shrink back to minimal RAM during long-running steady state.
final class RelayDynamicScheduler: @unchecked Sendable {
    static let shared = RelayDynamicScheduler()

    private let lock = NSLock()
    private let pressureQueue = DispatchQueue(
        label: "local.harry.myproxy.relay-dynamic-scheduler",
        qos: .utility
    )
    private let pressureSource: DispatchSourceMemoryPressure
    private var memoryPressure: RelayPressureLevel = .normal
    private var activeTCPRelays = 0
    private var activeUDPSessions = 0
    private var lastActivityPollNanoseconds: UInt64 = 0
    private var reclaimers: [UUID: @Sendable (DynamicRelaySchedule) -> Void] = [:]
    private var cachedSchedule: DynamicRelaySchedule

    private static let activityConsumerFreshNanoseconds: UInt64 = 15_000_000_000

    private init() {
        cachedSchedule = DynamicRelaySchedule.resolve(
            memoryPressure: .normal,
            activeRelays: 0,
            maximumActiveRelays: RelayResourceLimits.maximumActiveRelays,
            activeUDPSessions: 0
        )
        let source = DispatchSource.makeMemoryPressureSource(
            eventMask: [.normal, .warning, .critical],
            queue: pressureQueue
        )
        pressureSource = source
        source.setEventHandler { [weak self] in
            guard let self else { return }
            let event = source.data
            let level: RelayPressureLevel
            if event.contains(.critical) {
                level = .critical
            } else if event.contains(.warning) {
                level = .elevated
            } else {
                level = .normal
            }
            self.handleMemoryPressure(level)
        }
        source.resume()
    }

    var currentSchedule: DynamicRelaySchedule {
        lock.lock()
        defer { lock.unlock() }
        return cachedSchedule
    }

    var tcpReadChunkBytes: Int {
        currentSchedule.tcpReadChunkBytes
    }

    var tcpIdleTimeoutNanoseconds: UInt64 {
        UInt64(max(1, currentSchedule.tcpIdleTimeoutSeconds)) * 1_000_000_000
    }

    var activityReportIntervalNanoseconds: UInt64 {
        currentSchedule.activityReportIntervalNanoseconds
    }

    var hasRecentActivityConsumer: Bool {
        lock.lock()
        let last = lastActivityPollNanoseconds
        lock.unlock()
        guard last > 0 else { return false }
        let now = DispatchTime.now().uptimeNanoseconds
        return now >= last && (now - last) <= Self.activityConsumerFreshNanoseconds
    }

    func noteActivityConsumerPolled() {
        let now = DispatchTime.now().uptimeNanoseconds
        lock.lock()
        lastActivityPollNanoseconds = now
        lock.unlock()
    }

    func udpSchedule(profile: UDPFlowSessionProfile) -> DynamicRelaySchedule {
        lock.lock()
        let pressure = memoryPressure
        let tcp = activeTCPRelays
        let udp = activeUDPSessions
        lock.unlock()
        return DynamicRelaySchedule.resolve(
            memoryPressure: pressure,
            activeRelays: tcp + udp,
            maximumActiveRelays: RelayResourceLimits.maximumActiveRelays,
            activeUDPSessions: udp,
            udpProfile: profile
        )
    }

    func tcpRelayStarted() {
        lock.lock()
        activeTCPRelays += 1
        refreshScheduleLocked()
        lock.unlock()
    }

    func tcpRelayFinished() {
        lock.lock()
        activeTCPRelays = max(0, activeTCPRelays - 1)
        refreshScheduleLocked()
        lock.unlock()
    }

    func udpSessionStarted() {
        lock.lock()
        activeUDPSessions += 1
        refreshScheduleLocked()
        lock.unlock()
    }

    func udpSessionFinished() {
        lock.lock()
        activeUDPSessions = max(0, activeUDPSessions - 1)
        refreshScheduleLocked()
        lock.unlock()
    }

    @discardableResult
    func registerReclaimer(_ handler: @escaping @Sendable (DynamicRelaySchedule) -> Void) -> UUID {
        let id = UUID()
        lock.lock()
        reclaimers[id] = handler
        lock.unlock()
        return id
    }

    func unregisterReclaimer(_ id: UUID) {
        lock.lock()
        reclaimers.removeValue(forKey: id)
        lock.unlock()
    }

    private func handleMemoryPressure(_ level: RelayPressureLevel) {
        lock.lock()
        let previous = memoryPressure
        memoryPressure = level
        refreshScheduleLocked()
        let schedule = cachedSchedule
        let tcpCount = activeTCPRelays
        let udpCount = activeUDPSessions
        let callbacks = Array(reclaimers.values)
        lock.unlock()

        if level != previous {
            AppLog.info(
                "NetworkExtension.Scheduler",
                "memory_pressure=\(level) active_tcp=\(tcpCount) active_udp=\(udpCount) tcp_idle=\(schedule.tcpIdleTimeoutSeconds)s chunk=\(schedule.tcpReadChunkBytes) udp_global_mb=\(schedule.globalUDPByteLimit / (1024 * 1024))"
            )
        }
        if level >= .elevated {
            LoopbackRelayQueuePool.drainScratchBuffers()
            for callback in callbacks {
                callback(schedule)
            }
        }
    }

    private func refreshScheduleLocked() {
        let next = DynamicRelaySchedule.resolve(
            memoryPressure: memoryPressure,
            activeRelays: activeTCPRelays + activeUDPSessions,
            maximumActiveRelays: RelayResourceLimits.maximumActiveRelays,
            activeUDPSessions: activeUDPSessions
        )
        if next.globalUDPByteLimit != cachedSchedule.globalUDPByteLimit {
            GlobalUDPByteBudget.shared.updateLimit(next.globalUDPByteLimit)
        }
        cachedSchedule = next
    }
}
