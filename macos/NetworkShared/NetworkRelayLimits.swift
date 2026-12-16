import Foundation

/// Resource bounds shared by the Network Extension relay registries.
///
/// The default leaves enough room for the long-lived connections used by
/// browsers and editor helpers. A process launch environment may override the
/// relay count without rebuilding the extension, while the hard ceiling keeps
/// an accidental value from turning into an unbounded socket allocation.
public enum NetworkRelayLimits {
    public static let defaultMaximumActiveRelays = 4_096
    public static let maximumActiveRelays: Int = {
        guard let raw = ProcessInfo.processInfo.environment["MYPROXY_MAX_ACTIVE_RELAYS"],
              let value = Int(raw.trimmingCharacters(in: .whitespacesAndNewlines)),
              value > 0
        else {
            return defaultMaximumActiveRelays
        }
        return min(value, 16_384)
    }()

    /// Idle TCP streams are still allowed to be long-lived, but an abandoned
    /// stream must eventually release its Network Extension admission slot.
    public static let tcpIdleTimeoutSeconds: Int = 15 * 60
    public static let udpIdleTimeoutSeconds: Int = 120
    public static let dnsTCPConnectTimeoutSeconds: Int = 10
    public static let dnsTCPIdleTimeoutSeconds: Int = 30
    public static let tcpIdleTimeout: DispatchTimeInterval = .seconds(tcpIdleTimeoutSeconds)
    public static let udpIdleTimeout: DispatchTimeInterval = .seconds(udpIdleTimeoutSeconds)

    /// A TCP relay owns one intercepted flow and one NWConnection. The relay
    /// has at most one 64 KiB read/write chunk in each direction, so the
    /// payload buffer bound is about 128 KiB per TCP relay before object
    /// overhead. The budget includes a small allowance for control, logging,
    /// and DNS sockets. A launchd hard limit remains authoritative.
    public static let estimatedFileDescriptorsPerRelay = 2
    public static let estimatedRelayKinds = 2
    public static let maximumActiveUDPConversations = 1_024
    public static let estimatedFileDescriptorsPerUDPConversation = 2
    public static let reservedFileDescriptors = 256

    /// Leave room for one new destination per active flow when retiring idle DNS sockets.
    /// Pending requests can still use the entire shared limit.
    public static func shouldRetireSettledDNSConversation(
        activeConversations: Int,
        activeSessions: Int
    ) -> Bool {
        maximumActiveUDPConversations - activeConversations < activeSessions
    }

    /// Process-wide soft memory cap for queued UDP datagrams across all sessions.
    public static let globalUDPQueueSoftByteLimit = 32 * 1_024 * 1_024
    public static let globalUDPQueueElevatedByteLimit = 12 * 1_024 * 1_024
    public static let globalUDPQueueCriticalByteLimit = 4 * 1_024 * 1_024
}

public enum RelayPressureLevel: Int, Comparable, Codable, Hashable, Sendable {
    case normal = 0
    case elevated = 1
    case critical = 2

    public static func < (lhs: Self, rhs: Self) -> Bool {
        lhs.rawValue < rhs.rawValue
    }
}

public enum UDPFlowSessionProfile: Equatable, Hashable, Sendable {
    case general
    case dns
}

/// Pure, pressure- and load-aware scheduling parameters for Network Extension
/// relays, UDP buffers, idle reclamation, and telemetry coalescing.
public struct DynamicRelaySchedule: Equatable, Sendable {
    public let effectivePressure: RelayPressureLevel
    public let tcpIdleTimeoutSeconds: Int
    public let udpIdleTimeoutSeconds: Int
    public let udpEmptyLingerSeconds: Int
    public let tcpReadChunkBytes: Int
    public let udpMaxOutboundDatagrams: Int
    public let udpMaxOutboundBytes: Int
    public let udpMaxResponseDatagrams: Int
    public let udpMaxResponseBytes: Int
    public let globalUDPByteLimit: Int
    public let activityReportIntervalNanoseconds: UInt64
    public let activityHistoryCap: Int

    public static func resolve(
        memoryPressure: RelayPressureLevel,
        activeRelays: Int,
        maximumActiveRelays: Int,
        activeUDPSessions: Int = 0,
        udpProfile: UDPFlowSessionProfile = .general
    ) -> DynamicRelaySchedule {
        let cap = max(1, maximumActiveRelays)
        let loadRatio = Double(max(0, activeRelays)) / Double(cap)
        let loadPressure: RelayPressureLevel
        if loadRatio >= 0.90 {
            loadPressure = .critical
        } else if loadRatio >= 0.70 {
            loadPressure = .elevated
        } else {
            loadPressure = .normal
        }
        let effective = max(memoryPressure, loadPressure)

        let tcpIdle: Int
        let tcpChunk: Int
        let globalUDPLimit: Int
        let historyCap: Int
        switch effective {
        case .normal:
            tcpIdle = NetworkRelayLimits.tcpIdleTimeoutSeconds
            tcpChunk = 65_536
            globalUDPLimit = NetworkRelayLimits.globalUDPQueueSoftByteLimit
            historyCap = 2_000
        case .elevated:
            // Preserve the full 15-minute TCP idle timeout under routine macOS
            // warning pressure so long-idle SSH/IMAP/WebSocket connections stay alive.
            tcpIdle = NetworkRelayLimits.tcpIdleTimeoutSeconds
            tcpChunk = 32_768
            globalUDPLimit = NetworkRelayLimits.globalUDPQueueElevatedByteLimit
            historyCap = 256
        case .critical:
            tcpIdle = 300
            tcpChunk = 16_384
            globalUDPLimit = NetworkRelayLimits.globalUDPQueueCriticalByteLimit
            historyCap = 64
        }

        let udpIdle: Int
        let udpLinger: Int
        let udpOutDatagrams: Int
        let udpOutBytes: Int
        let udpRespDatagrams: Int
        let udpRespBytes: Int
        switch udpProfile {
        case .dns:
            udpIdle = effective == .critical ? 10 : 15
            udpLinger = 5
            udpOutDatagrams = 64
            udpOutBytes = 128 * 1_024
            udpRespDatagrams = 128
            udpRespBytes = 256 * 1_024
        case .general:
            switch effective {
            case .normal:
                udpIdle = NetworkRelayLimits.udpIdleTimeoutSeconds
                udpLinger = 60
            case .elevated:
                udpIdle = 30
                udpLinger = 15
            case .critical:
                udpIdle = 15
                udpLinger = 5
            }
            // Scale per-session UDP buffer allowance smoothly with active sessions
            // so 256 concurrent sessions stay bounded instead of bursting to 2 GiB.
            let divisor = max(1, min(64, max(activeUDPSessions, 1)))
            let fairShare = max(64 * 1_024, globalUDPLimit / (divisor * 2))
            let maxPerDir = effective == .normal ? (2 * 1_024 * 1_024) : (512 * 1_024)
            let clamped = min(maxPerDir, fairShare)
            udpOutDatagrams = effective == .critical ? 64 : 256
            udpOutBytes = clamped
            udpRespDatagrams = effective == .critical ? 32 : 128
            udpRespBytes = clamped
        }

        let baseIntervalNs: UInt64
        if activeRelays >= 1_024 {
            baseIntervalNs = 2_000_000_000
        } else if activeRelays >= 256 {
            baseIntervalNs = 1_000_000_000
        } else if activeRelays >= 64 {
            baseIntervalNs = 500_000_000
        } else {
            baseIntervalNs = 250_000_000
        }
        let reportIntervalNs: UInt64 = effective == .normal
            ? baseIntervalNs
            : min(2_000_000_000, baseIntervalNs * 2)

        return DynamicRelaySchedule(
            effectivePressure: effective,
            tcpIdleTimeoutSeconds: tcpIdle,
            udpIdleTimeoutSeconds: udpIdle,
            udpEmptyLingerSeconds: udpLinger,
            tcpReadChunkBytes: tcpChunk,
            udpMaxOutboundDatagrams: udpOutDatagrams,
            udpMaxOutboundBytes: udpOutBytes,
            udpMaxResponseDatagrams: udpRespDatagrams,
            udpMaxResponseBytes: udpRespBytes,
            globalUDPByteLimit: globalUDPLimit,
            activityReportIntervalNanoseconds: reportIntervalNs,
            activityHistoryCap: historyCap
        )
    }
}

/// Process-wide dynamic byte cap shared across all UDPFlowSession instances so
/// concurrent bursts stay within bounded resident memory.
public final class GlobalUDPByteBudget: @unchecked Sendable {
    public static let shared = GlobalUDPByteBudget()

    private let lock = NSLock()
    private var limitBytes: Int
    private var usedBytes = 0

    public init(limitBytes: Int = NetworkRelayLimits.globalUDPQueueSoftByteLimit) {
        self.limitBytes = max(65_536, limitBytes)
    }

    public var currentUsedBytes: Int {
        lock.lock()
        defer { lock.unlock() }
        return usedBytes
    }

    public var currentLimitBytes: Int {
        lock.lock()
        defer { lock.unlock() }
        return limitBytes
    }

    public func updateLimit(_ bytes: Int) {
        lock.lock()
        limitBytes = max(65_536, bytes)
        lock.unlock()
    }

    public func reserve(bytes: Int) -> Bool {
        guard bytes >= 0 else { return false }
        lock.lock()
        defer { lock.unlock() }
        guard bytes <= limitBytes - usedBytes else { return false }
        usedBytes += bytes
        return true
    }

    public func release(bytes: Int) {
        guard bytes > 0 else { return }
        lock.lock()
        usedBytes = max(0, usedBytes - bytes)
        lock.unlock()
    }
}
