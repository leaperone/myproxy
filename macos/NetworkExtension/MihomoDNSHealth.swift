import Foundation
#if !MYPROXY_SHARED_TESTS
import MyproxyNetworkShared
#endif
import OSLog

private let dnsHealthLogger = Logger(
    subsystem: "local.harry.myproxy.network-extension",
    category: "DNSHealth"
)

/// Watches Mihomo's fake-ip DNS listener. The SOCKS backend probe cannot see
/// it: the core may be up while its DNS port is not, and a crashed core would
/// otherwise leave public lookups unanswered until the slower backend probe
/// confirms the outage.
///
/// Reuses a loopback UDP socket, probes less often when idle and retries
/// after three seconds while unhealthy.
final class MihomoDNSHealth: @unchecked Sendable {
    private static let activeInterval: DispatchTimeInterval = .seconds(10)
    private static let idleInterval: DispatchTimeInterval = .seconds(20)
    private static let unhealthyRetryInterval: DispatchTimeInterval = .seconds(3)
    private static let timeout: DispatchTimeInterval = .seconds(2)
    private static let idleFlowThresholdNanoseconds: UInt64 = 30_000_000_000
    /// `localhost A`, which Mihomo answers from hosts without an upstream.
    private static let queryTemplate = Data(
        [0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09]
            + Array("localhost".utf8)
            + [0x00, 0x00, 0x01, 0x00, 0x01]
    )

    private let queue = DispatchQueue(label: "local.harry.myproxy.dns-health", qos: .utility)
    private let lock = NSLock()
    private var healthy = true
    private var lastDNSActivityNanoseconds: UInt64 = 0
    private var running = false
    private var timer: DispatchSourceTimer?
    private var socket: LoopbackUDPSocket?
    private var probeTimeout: DispatchWorkItem?
    private var probeInFlight = false
    private var probeGeneration: UInt64 = 0

    var isHealthy: Bool {
        lock.lock()
        defer { lock.unlock() }
        return healthy
    }

    func recordDNSActivity() {
        let now = DispatchTime.now().uptimeNanoseconds
        lock.lock()
        lastDNSActivityNanoseconds = now
        lock.unlock()
    }

    func start() {
        queue.async { [self] in
            guard !running else { return }
            running = true
            setHealthy(true)
            scheduleNextProbe(after: .milliseconds(0))
        }
    }

    func stop() {
        queue.async { [self] in
            running = false
            probeGeneration &+= 1
            probeInFlight = false
            timer?.cancel()
            timer = nil
            probeTimeout?.cancel()
            probeTimeout = nil
            socket?.cancel()
            socket = nil
        }
    }

    private func scheduleNextProbe(after delay: DispatchTimeInterval) {
        guard running else { return }
        timer?.cancel()
        let next = DispatchSource.makeTimerSource(queue: queue)
        next.schedule(deadline: .now() + delay, leeway: .seconds(2))
        next.setEventHandler { [weak self] in
            self?.timerTick()
        }
        timer = next
        next.resume()
    }

    private func nextDelay() -> DispatchTimeInterval {
        let now = DispatchTime.now().uptimeNanoseconds
        lock.lock()
        let isOk = healthy
        let lastActivity = lastDNSActivityNanoseconds
        lock.unlock()
        if !isOk {
            return Self.unhealthyRetryInterval
        }
        if lastActivity > 0 && now >= lastActivity && (now - lastActivity) <= Self.idleFlowThresholdNanoseconds {
            return Self.activeInterval
        }
        return Self.idleInterval
    }

    private func timerTick() {
        guard running, !probeInFlight else { return }
        probe()
    }

    private func ensureSocket() throws -> LoopbackUDPSocket {
        if let socket {
            return socket
        }
        let target = DNSProxyUpstreamResolver.mihomoDNS
        guard let address = target.address.ipAddress, address.isLoopback else {
            throw LoopbackSocketError.nonLoopbackAddress(
                target.address.ipAddress?.presentation ?? target.address.domain ?? "non-loopback"
            )
        }
        let created = LoopbackUDPSocket(address: address, port: target.port, queue: queue)
        _ = try created.start()
        socket = created
        return created
    }

    private func probe() {
        guard running else { return }
        probeTimeout?.cancel()
        probeTimeout = nil
        probeGeneration &+= 1
        let generation = probeGeneration
        probeInFlight = true

        let finish: @Sendable (Bool, Bool) -> Void = { [weak self] answered, resetSocket in
            guard let self, self.probeGeneration == generation, self.probeInFlight else { return }
            self.probeInFlight = false
            self.probeTimeout?.cancel()
            self.probeTimeout = nil
            if resetSocket {
                self.socket?.cancel()
                self.socket = nil
            }
            self.setHealthy(answered)
            self.scheduleNextProbe(after: self.nextDelay())
        }

        let activeSocket: LoopbackUDPSocket
        do {
            activeSocket = try ensureSocket()
        } catch {
            finish(false, true)
            return
        }

        let timeout = DispatchWorkItem { finish(false, true) }
        probeTimeout = timeout
        queue.asyncAfter(deadline: .now() + Self.timeout, execute: timeout)

        let query = Self.query(for: generation)
        activeSocket.send(query) { error in
            if error != nil {
                finish(false, true)
            }
        }
        receiveReply(to: query, generation: generation, finish: finish)
    }

    static func query(for generation: UInt64) -> Data {
        var query = queryTemplate
        query[0] = UInt8(truncatingIfNeeded: generation >> 8)
        query[1] = UInt8(truncatingIfNeeded: generation)
        return query
    }

    static func matchesReply(_ reply: Data, to query: Data) -> Bool {
        // Check listener liveness, independent of the answer records or resolver result.
        reply.count >= query.count
            && reply.prefix(2) == query.prefix(2)
            && reply[reply.startIndex + 2] & 0xF8 == 0x80
            && reply.dropFirst(4).prefix(2) == query[4..<6]
            && reply.dropFirst(12).starts(with: query.dropFirst(12))
    }

    private func receiveReply(
        to query: Data,
        generation: UInt64,
        finish: @escaping @Sendable (Bool, Bool) -> Void
    ) {
        guard probeInFlight, probeGeneration == generation else { return }
        socket?.receiveMessage(maximumLength: 4_096) { [weak self] data, error in
            guard let data, error == nil else {
                finish(false, true)
                return
            }
            if Self.matchesReply(data, to: query) {
                finish(true, false)
                return
            }
            // Yield to cancellation and the original deadline between stale packets.
            self?.queue.async { [weak self] in
                self?.receiveReply(to: query, generation: generation, finish: finish)
            }
        }
    }

    private func setHealthy(_ value: Bool) {
        lock.lock()
        let changed = healthy != value
        healthy = value
        lock.unlock()
        guard changed else { return }
        if value {
            dnsHealthLogger.notice("mihomo DNS answers again; public lookups return to fake-ip")
        } else {
            dnsHealthLogger.error("mihomo DNS stopped answering; public lookups use a real resolver")
        }
    }
}
