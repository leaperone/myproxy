import Foundation
import MyproxyNetworkShared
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
/// Uses a direct loopback UDP socket instead of `NWConnection` so health
/// checks stay isolated from Network.framework's shared workloop.
final class MihomoDNSHealth: @unchecked Sendable {
    private static let interval: DispatchTimeInterval = .seconds(10)
    private static let timeout: DispatchTimeInterval = .seconds(2)
    /// `localhost A`, which Mihomo answers from hosts without an upstream.
    private static let query = Data(
        [0x6D, 0x79, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09]
            + Array("localhost".utf8)
            + [0x00, 0x00, 0x01, 0x00, 0x01]
    )

    private let queue = DispatchQueue(label: "local.harry.myproxy.dns-health")
    private let lock = NSLock()
    private var healthy = true
    private var timer: DispatchSourceTimer?
    private var socket: LoopbackUDPSocket?
    private var probeTimeout: DispatchWorkItem?

    var isHealthy: Bool {
        lock.lock()
        defer { lock.unlock() }
        return healthy
    }

    func start() {
        queue.async { [self] in
            guard timer == nil else { return }
            setHealthy(true)
            let timer = DispatchSource.makeTimerSource(queue: queue)
            timer.schedule(deadline: .now(), repeating: Self.interval)
            timer.setEventHandler { [weak self] in self?.probe() }
            self.timer = timer
            timer.resume()
        }
    }

    func stop() {
        queue.async { [self] in
            timer?.cancel()
            timer = nil
            probeTimeout?.cancel()
            probeTimeout = nil
            socket?.cancel()
            socket = nil
        }
    }

    private func probe() {
        probeTimeout?.cancel()
        probeTimeout = nil
        socket?.cancel()
        socket = nil

        let target = DNSProxyUpstreamResolver.mihomoDNS
        guard let address = target.address.ipAddress, address.isLoopback else { return }
        let socket = LoopbackUDPSocket(address: address, port: target.port, queue: queue)
        self.socket = socket

        let finish: @Sendable (Bool) -> Void = { [weak self] answered in
            guard let self, self.socket === socket else { return }
            self.probeTimeout?.cancel()
            self.probeTimeout = nil
            self.socket = nil
            socket.cancel()
            self.setHealthy(answered)
        }

        do {
            _ = try socket.start()
        } catch {
            finish(false)
            return
        }

        let timeout = DispatchWorkItem { finish(false) }
        probeTimeout = timeout
        queue.asyncAfter(deadline: .now() + Self.timeout, execute: timeout)

        socket.send(Self.query) { error in
            if error != nil {
                finish(false)
            }
        }
        socket.receiveMessage(maximumLength: 4_096) { data, error in
            finish(error == nil && data?.isEmpty == false)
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
