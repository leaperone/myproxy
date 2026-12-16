import Darwin
import Dispatch
import Foundation

public enum LoopbackSocketError: Error, LocalizedError, Equatable, Sendable {
    case nonLoopbackAddress(String)
    case invalidPort
    case closed
    case posix(code: Int32, operation: String)

    public var errorDescription: String? {
        switch self {
        case let .nonLoopbackAddress(address):
            "Refusing to open loopback socket to non-loopback address \(address)."
        case .invalidPort:
            "Loopback socket port must be non-zero."
        case .closed:
            "The loopback socket is closed."
        case let .posix(code, operation):
            "\(operation) failed: \(String(cString: strerror(code))) (errno \(code))."
        }
    }
}

private final class FDCloseGate: @unchecked Sendable {
    private let lock = NSLock()
    private var fd: Int32
    private var remaining: Int

    init(fd: Int32, sources: Int) {
        self.fd = fd
        remaining = sources
    }

    func sourceCancelled() {
        let toClose: Int32
        lock.lock()
        remaining -= 1
        if remaining <= 0, fd >= 0 {
            toClose = fd
            fd = -1
        } else {
            toClose = -1
        }
        lock.unlock()
        if toClose >= 0 {
            Darwin.close(toClose)
        }
    }

    deinit {
        if fd >= 0 {
            Darwin.close(fd)
        }
    }
}

/// Shared striped serial queue pool for relays and loopback sockets.
///
/// Reusing a bounded set of serial queues avoids creating thousands of
/// per-connection DispatchQueues under high concurrency while providing each
/// queue with a dedicated, lock-free reusable 64 KiB read scratch buffer,
/// least-loaded stripe selection, and a single coalesced idle-sweep timer per
/// active stripe (replacing thousands of per-flow DispatchSourceTimers).
public final class LoopbackRelayQueuePool: @unchecked Sendable {
    public static let shared = LoopbackRelayQueuePool()

    fileprivate static let scratchBufferCapacity = 65_536
    fileprivate static let scratchKey = DispatchSpecificKey<ScratchBufferBox>()

    fileprivate final class ScratchBufferBox: @unchecked Sendable {
        let pointer: UnsafeMutableRawPointer
        let capacity: Int

        init(capacity: Int) {
            self.capacity = capacity
            pointer = UnsafeMutableRawPointer.allocate(byteCount: capacity, alignment: 1)
        }

        deinit {
            pointer.deallocate()
        }
    }

    public struct IdleRegistration: Sendable {
        public let id: UUID
        let stripeIndex: Int
    }

    /// Holds an active relay's slot on one pool stripe so new relays prefer
    /// least-loaded stripes. Automatically releases on `release()` or `deinit`.
    public final class StripeLease: @unchecked Sendable {
        public let queue: DispatchQueue
        public let stripeIndex: Int
        private weak var pool: LoopbackRelayQueuePool?
        private let lock = NSLock()
        private var released = false

        init(pool: LoopbackRelayQueuePool, stripeIndex: Int, queue: DispatchQueue) {
            self.pool = pool
            self.stripeIndex = stripeIndex
            self.queue = queue
        }

        public func release() {
            lock.lock()
            guard !released else {
                lock.unlock()
                return
            }
            released = true
            lock.unlock()
            pool?.decrementLoad(stripeIndex: stripeIndex)
        }

        deinit {
            release()
        }
    }

    private struct IdleEntry {
        let lastActivity: () -> UInt64
        let timeoutNanoseconds: () -> UInt64
        let onTimeout: () -> Void
    }

    private final class StripeTimerState: @unchecked Sendable {
        let queue: DispatchQueue
        var entries: [UUID: IdleEntry] = [:]
        var timer: DispatchSourceTimer?
        var currentIntervalNanoseconds: UInt64 = 0

        init(queue: DispatchQueue) {
            self.queue = queue
        }

        func register(
            id: UUID,
            lastActivity: @escaping () -> UInt64,
            timeoutNanoseconds: @escaping () -> UInt64,
            onTimeout: @escaping () -> Void,
            sweepIntervalNanoseconds: UInt64
        ) {
            entries[id] = IdleEntry(
                lastActivity: lastActivity,
                timeoutNanoseconds: timeoutNanoseconds,
                onTimeout: onTimeout
            )
            ensureTimer(intervalNanoseconds: sweepIntervalNanoseconds)
        }

        func unregister(id: UUID) {
            entries.removeValue(forKey: id)
            if entries.isEmpty {
                timer?.cancel()
                timer = nil
                currentIntervalNanoseconds = 0
                if entries.capacity > 64 {
                    entries.removeAll(keepingCapacity: false)
                }
            }
        }

        private func ensureTimer(intervalNanoseconds: UInt64) {
            let interval = max(50_000_000, intervalNanoseconds)
            if timer != nil, interval >= currentIntervalNanoseconds {
                return
            }
            timer?.cancel()
            let source = DispatchSource.makeTimerSource(queue: queue)
            let clamped = Int(min(interval, UInt64(Int.max)))
            let leeway = Int(min(interval / 4, 1_000_000_000))
            source.schedule(
                deadline: .now() + .nanoseconds(clamped),
                repeating: .nanoseconds(clamped),
                leeway: .nanoseconds(leeway)
            )
            source.setEventHandler { [weak self] in
                self?.sweep()
            }
            timer = source
            currentIntervalNanoseconds = interval
            source.resume()
        }

        func sweep() {
            guard !entries.isEmpty else {
                timer?.cancel()
                timer = nil
                currentIntervalNanoseconds = 0
                return
            }
            let now = DispatchTime.now().uptimeNanoseconds
            var expired: [(UUID, () -> Void)] = []
            for (id, entry) in entries {
                let last = entry.lastActivity()
                if last == 0 { continue }
                let elapsed = now >= last ? now - last : 0
                if elapsed >= entry.timeoutNanoseconds() {
                    expired.append((id, entry.onTimeout))
                }
            }
            for (id, callback) in expired {
                entries.removeValue(forKey: id)
                callback()
            }
            if entries.isEmpty {
                timer?.cancel()
                timer = nil
                currentIntervalNanoseconds = 0
                if entries.capacity > 64 {
                    entries.removeAll(keepingCapacity: false)
                }
            }
        }
    }

    private let queues: [DispatchQueue]
    private let stripeTimers: [StripeTimerState]
    private let lock = NSLock()
    private var stripeLoads: [Int]
    private var nextIndex = 0

    public init(stripeCount: Int? = nil, labelPrefix: String = "com.leaperone.myproxy.relay-pool") {
        let count = max(1, stripeCount ?? max(4, min(16, ProcessInfo.processInfo.activeProcessorCount * 2)))
        var created: [DispatchQueue] = []
        var timers: [StripeTimerState] = []
        created.reserveCapacity(count)
        timers.reserveCapacity(count)
        for index in 0 ..< count {
            let queue = DispatchQueue(label: "\(labelPrefix).\(index)", qos: .userInitiated)
            queue.setSpecific(key: Self.scratchKey, value: ScratchBufferBox(capacity: Self.scratchBufferCapacity))
            created.append(queue)
            timers.append(StripeTimerState(queue: queue))
        }
        queues = created
        stripeTimers = timers
        stripeLoads = Array(repeating: 0, count: count)
    }

    public var stripeCount: Int { queues.count }

    /// Acquires a lease on the currently least-loaded stripe, breaking ties by
    /// rotating index so concurrent short-lived relays still spread evenly.
    public func acquireLeastLoadedStripe() -> StripeLease {
        lock.lock()
        let count = queues.count
        var bestIndex = nextIndex
        var bestLoad = stripeLoads[bestIndex]
        if count > 1 {
            for offset in 1 ..< count {
                let candidate = (nextIndex + offset) % count
                let load = stripeLoads[candidate]
                if load < bestLoad {
                    bestLoad = load
                    bestIndex = candidate
                    if bestLoad == 0 { break }
                }
            }
        }
        stripeLoads[bestIndex] += 1
        nextIndex = (bestIndex + 1) % count
        let queue = queues[bestIndex]
        lock.unlock()
        return StripeLease(pool: self, stripeIndex: bestIndex, queue: queue)
    }

    public func nextQueue() -> DispatchQueue {
        lock.lock()
        let count = queues.count
        var bestIndex = nextIndex
        var bestLoad = stripeLoads[bestIndex]
        if count > 1 {
            for offset in 1 ..< count {
                let candidate = (nextIndex + offset) % count
                let load = stripeLoads[candidate]
                if load < bestLoad {
                    bestLoad = load
                    bestIndex = candidate
                    if bestLoad == 0 { break }
                }
            }
        }
        nextIndex = (bestIndex + 1) % count
        let queue = queues[bestIndex]
        lock.unlock()
        return queue
    }

    /// Registers an idle-timeout check on the stripe's coalesced sweeper.
    /// Must be called on the stripe's queue.
    public func registerIdleCheck(
        stripeIndex: Int,
        id: UUID,
        sweepIntervalNanoseconds: UInt64 = 2_000_000_000,
        lastActivity: @escaping () -> UInt64,
        timeoutNanoseconds: @escaping () -> UInt64,
        onTimeout: @escaping () -> Void
    ) {
        guard stripeIndex >= 0, stripeIndex < stripeTimers.count else { return }
        stripeTimers[stripeIndex].register(
            id: id,
            lastActivity: lastActivity,
            timeoutNanoseconds: timeoutNanoseconds,
            onTimeout: onTimeout,
            sweepIntervalNanoseconds: sweepIntervalNanoseconds
        )
    }

    /// Unregisters an idle-timeout check on the stripe's coalesced sweeper.
    /// Must be called on the stripe's queue.
    public func unregisterIdleCheck(stripeIndex: Int, id: UUID) {
        guard stripeIndex >= 0, stripeIndex < stripeTimers.count else { return }
        stripeTimers[stripeIndex].unregister(id: id)
    }

    /// Returns the number of stripes currently running a coalesced sweep timer.
    public func activeTimerStripeCount() -> Int {
        var active = 0
        for state in stripeTimers {
            state.queue.sync {
                if state.timer != nil {
                    active += 1
                }
            }
        }
        return active
    }

    /// Releases cached non-stripe scratch buffers immediately (e.g. under memory pressure).
    public static func drainScratchBuffers() {
        LoopbackScratchBufferPool.shared.drain()
    }

    private func decrementLoad(stripeIndex: Int) {
        lock.lock()
        if stripeIndex >= 0, stripeIndex < stripeLoads.count, stripeLoads[stripeIndex] > 0 {
            stripeLoads[stripeIndex] -= 1
        }
        lock.unlock()
    }
}

private final class LoopbackScratchBufferPool: @unchecked Sendable {
    static let shared = LoopbackScratchBufferPool()
    static let standardCapacity = LoopbackRelayQueuePool.scratchBufferCapacity
    private static let maximumCached = 16

    private let lock = NSLock()
    private var available: [UnsafeMutableRawPointer] = []

    func drain() {
        lock.lock()
        let buffers = available
        available.removeAll(keepingCapacity: false)
        lock.unlock()
        for ptr in buffers {
            ptr.deallocate()
        }
    }

    func withBuffer<R>(byteCount: Int, _ body: (UnsafeMutableRawPointer) -> R) -> R {
        if byteCount <= Self.standardCapacity {
            if let queueBox = DispatchQueue.getSpecific(key: LoopbackRelayQueuePool.scratchKey) {
                return body(queueBox.pointer)
            }
            let ptr: UnsafeMutableRawPointer
            lock.lock()
            if let reused = available.popLast() {
                lock.unlock()
                ptr = reused
            } else {
                lock.unlock()
                ptr = UnsafeMutableRawPointer.allocate(byteCount: Self.standardCapacity, alignment: 1)
            }
            defer {
                lock.lock()
                if available.count < Self.maximumCached {
                    available.append(ptr)
                    lock.unlock()
                } else {
                    lock.unlock()
                    ptr.deallocate()
                }
            }
            return body(ptr)
        }
        let ptr = UnsafeMutableRawPointer.allocate(byteCount: byteCount, alignment: 1)
        defer { ptr.deallocate() }
        return body(ptr)
    }
}

private enum LoopbackPOSIX {
    static func createSocket(
        address: IPAddress,
        port: UInt16,
        type: Int32,
        enableTCPNoDelay: Bool
    ) throws -> Int32 {
        guard address.isLoopback else {
            throw LoopbackSocketError.nonLoopbackAddress(address.presentation)
        }
        guard port > 0 else {
            throw LoopbackSocketError.invalidPort
        }
        let family: Int32 = switch address.family {
        case .ipv4: AF_INET
        case .ipv6: AF_INET6
        }
        let fd = Darwin.socket(family, type, 0)
        guard fd >= 0 else {
            throw LoopbackSocketError.posix(code: errno, operation: "socket")
        }

        do {
            try configure(fd: fd, enableTCPNoDelay: enableTCPNoDelay)
            return fd
        } catch {
            Darwin.close(fd)
            throw error
        }
    }

    static func configure(fd: Int32, enableTCPNoDelay: Bool) throws {
        guard Darwin.fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 else {
            throw LoopbackSocketError.posix(code: errno, operation: "fcntl(FD_CLOEXEC)")
        }
        let flFlags = Darwin.fcntl(fd, F_GETFL, 0)
        guard flFlags >= 0, Darwin.fcntl(fd, F_SETFL, flFlags | O_NONBLOCK) == 0 else {
            throw LoopbackSocketError.posix(code: errno, operation: "fcntl(O_NONBLOCK)")
        }
        var one: Int32 = 1
        guard Darwin.setsockopt(
            fd,
            SOL_SOCKET,
            SO_NOSIGPIPE,
            &one,
            socklen_t(MemoryLayout<Int32>.size)
        ) == 0 else {
            throw LoopbackSocketError.posix(code: errno, operation: "setsockopt(SO_NOSIGPIPE)")
        }
        if enableTCPNoDelay {
            _ = Darwin.setsockopt(
                fd,
                IPPROTO_TCP,
                TCP_NODELAY,
                &one,
                socklen_t(MemoryLayout<Int32>.size)
            )
        }
    }

    static func connect(fd: Int32, address: IPAddress, port: UInt16) -> Int32 {
        switch address.family {
        case .ipv4:
            var addr = sockaddr_in()
            addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_port = port.bigEndian
            withUnsafeMutableBytes(of: &addr.sin_addr) { dest in
                address.copyNetworkBytes(to: dest)
            }
            return withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    Darwin.connect(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        case .ipv6:
            var addr = sockaddr_in6()
            addr.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
            addr.sin6_family = sa_family_t(AF_INET6)
            addr.sin6_port = port.bigEndian
            withUnsafeMutableBytes(of: &addr.sin6_addr) { dest in
                address.copyNetworkBytes(to: dest)
            }
            return withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    Darwin.connect(fd, sa, socklen_t(MemoryLayout<sockaddr_in6>.size))
                }
            }
        }
    }

    static func localPort(of fd: Int32) -> UInt16? {
        var storage = sockaddr_storage()
        var length = socklen_t(MemoryLayout<sockaddr_storage>.size)
        let rc = withUnsafeMutablePointer(to: &storage) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.getsockname(fd, sa, &length)
            }
        }
        guard rc == 0 else { return nil }
        switch Int32(storage.ss_family) {
        case AF_INET:
            return withUnsafePointer(to: &storage) { ptr in
                ptr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
                    UInt16(bigEndian: $0.pointee.sin_port)
                }
            }
        case AF_INET6:
            return withUnsafePointer(to: &storage) { ptr in
                ptr.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) {
                    UInt16(bigEndian: $0.pointee.sin6_port)
                }
            }
        default:
            return nil
        }
    }

    static func socketError(of fd: Int32) -> Int32 {
        var soError: Int32 = 0
        var length = socklen_t(MemoryLayout<Int32>.size)
        guard Darwin.getsockopt(fd, SOL_SOCKET, SO_ERROR, &soError, &length) == 0 else {
            return errno
        }
        return soError
    }
}

/// Non-blocking POSIX TCP client restricted to loopback (`127.0.0.1` / `::1`).
///
/// Using BSD sockets + DispatchSource instead of `NWConnection` for local
/// Mihomo relays avoids Apple Network.framework's shared `nw_association`
/// hash-table path updates, which become O(N^2) on the internal workloop when
/// hundreds of flows target `127.0.0.1:<port>` concurrently.
///
/// All methods must be invoked on the serial `queue` supplied to `init`.
public final class LoopbackTCPSocket: @unchecked Sendable {
    private struct PendingSend {
        let data: Data
        var offset: Int
        let completion: @Sendable (Error?) -> Void
    }

    private struct PendingReceive {
        let maximumLength: Int
        let completion: @Sendable (Data?, Bool, Error?) -> Void
    }

    private let address: IPAddress
    private let port: UInt16
    private let queue: DispatchQueue

    private var fd: Int32 = -1
    private var readSource: DispatchSourceRead?
    private var writeSource: DispatchSourceWrite?
    private var readSuspended = false
    private var writeSuspended = false
    private var started = false
    private var connecting = false
    private var connected = false
    private var closed = false

    private var readyHandler: (@Sendable (UInt16?) -> Void)?
    private var connectFailureHandler: (@Sendable (Error) -> Void)?
    private var pendingSend: PendingSend?
    private var pendingReceive: PendingReceive?
    private var drainingSend = false
    private var drainingReceive = false

    public init(address: IPAddress, port: UInt16, queue: DispatchQueue) {
        self.address = address
        self.port = port
        self.queue = queue
    }

    deinit {
        teardown()
    }

    public func start(
        onReady: @escaping @Sendable (UInt16?) -> Void,
        onFailure: @escaping @Sendable (Error) -> Void
    ) {
        guard !closed, !started else { return }
        started = true

        let rawFD: Int32
        do {
            rawFD = try LoopbackPOSIX.createSocket(
                address: address,
                port: port,
                type: SOCK_STREAM,
                enableTCPNoDelay: true
            )
        } catch {
            closed = true
            onFailure(error)
            return
        }

        fd = rawFD
        let gate = FDCloseGate(fd: rawFD, sources: 2)
        let read = DispatchSource.makeReadSource(fileDescriptor: rawFD, queue: queue)
        read.setEventHandler { [weak self] in
            self?.handleReadable()
        }
        read.setCancelHandler {
            gate.sourceCancelled()
        }
        readSource = read
        readSuspended = true

        let write = DispatchSource.makeWriteSource(fileDescriptor: rawFD, queue: queue)
        write.setEventHandler { [weak self] in
            self?.handleWritable()
        }
        write.setCancelHandler {
            gate.sourceCancelled()
        }
        writeSource = write
        writeSuspended = true

        let rc = LoopbackPOSIX.connect(fd: rawFD, address: address, port: port)
        if rc == 0 {
            connected = true
            onReady(LoopbackPOSIX.localPort(of: rawFD))
            return
        }
        let code = errno
        if code == EINPROGRESS || code == EINTR {
            connecting = true
            readyHandler = onReady
            connectFailureHandler = onFailure
            resumeWrite()
            return
        }
        teardown()
        onFailure(LoopbackSocketError.posix(code: code, operation: "connect"))
    }

    public func send(
        _ data: Data,
        completion: @escaping @Sendable (Error?) -> Void
    ) {
        guard !closed, connected, fd >= 0 else {
            completion(LoopbackSocketError.closed)
            return
        }
        guard !data.isEmpty else {
            completion(nil)
            return
        }
        pendingSend = PendingSend(data: data, offset: 0, completion: completion)
        drainPendingSend()
    }

    public func sendEOF(completion: @escaping @Sendable (Error?) -> Void) {
        guard !closed, connected, fd >= 0 else {
            completion(LoopbackSocketError.closed)
            return
        }
        if Darwin.shutdown(fd, SHUT_WR) == 0 {
            completion(nil)
            return
        }
        let code = errno
        if code == ENOTCONN {
            completion(nil)
        } else {
            completion(LoopbackSocketError.posix(code: code, operation: "shutdown"))
        }
    }

    public func receive(
        maximumLength: Int,
        completion: @escaping @Sendable (Data?, Bool, Error?) -> Void
    ) {
        guard !closed, connected, fd >= 0 else {
            completion(nil, false, LoopbackSocketError.closed)
            return
        }
        pendingReceive = PendingReceive(
            maximumLength: max(1, maximumLength),
            completion: completion
        )
        drainPendingReceive()
    }

    public func cancel() {
        teardown()
    }

    private func handleWritable() {
        guard !closed, fd >= 0 else { return }
        if connecting {
            suspendWrite()
            connecting = false
            let soError = LoopbackPOSIX.socketError(of: fd)
            let ready = readyHandler
            let failure = connectFailureHandler
            readyHandler = nil
            connectFailureHandler = nil
            if soError != 0 {
                teardown()
                failure?(LoopbackSocketError.posix(code: soError, operation: "connect"))
            } else {
                connected = true
                ready?(LoopbackPOSIX.localPort(of: fd))
            }
            return
        }
        drainPendingSend()
    }

    private func drainPendingSend() {
        guard !drainingSend else { return }
        drainingSend = true
        defer { drainingSend = false }

        while var current = pendingSend, !closed, fd >= 0 {
            let remaining = current.data.count - current.offset
            let written: Int = current.data.withUnsafeBytes { rawBuffer in
                guard let base = rawBuffer.baseAddress else { return 0 }
                return Darwin.send(fd, base.advanced(by: current.offset), remaining, 0)
            }
            if written > 0 {
                current.offset += written
                if current.offset >= current.data.count {
                    pendingSend = nil
                    suspendWrite()
                    current.completion(nil)
                    continue
                }
                pendingSend = current
                continue
            }
            if written < 0 {
                let code = errno
                if code == EINTR { continue }
                if code == EAGAIN || code == EWOULDBLOCK {
                    pendingSend = current
                    resumeWrite()
                    return
                }
                pendingSend = nil
                suspendWrite()
                current.completion(LoopbackSocketError.posix(code: code, operation: "send"))
                continue
            }
            pendingSend = nil
            suspendWrite()
            current.completion(LoopbackSocketError.closed)
            continue
        }
        if pendingSend == nil {
            suspendWrite()
        }
    }

    private func handleReadable() {
        guard !closed, fd >= 0 else { return }
        if pendingReceive == nil {
            suspendRead()
            return
        }
        drainPendingReceive()
    }

    private func drainPendingReceive() {
        guard !drainingReceive else { return }
        drainingReceive = true
        defer { drainingReceive = false }

        while !closed, fd >= 0, let request = pendingReceive {
            let maxLen = request.maximumLength
            let result: (data: Data?, received: Int, readErrno: Int32) =
                LoopbackScratchBufferPool.shared.withBuffer(byteCount: maxLen) { buffer in
                    var received = 0
                    var readErrno: Int32 = 0
                    while true {
                        received = Darwin.recv(fd, buffer, maxLen, 0)
                        if received < 0 {
                            readErrno = errno
                            if readErrno == EINTR { continue }
                        }
                        break
                    }
                    if received > 0 {
                        return (Data(bytes: buffer, count: received), received, 0)
                    }
                    return (nil, received, readErrno)
                }

            if result.received > 0, let data = result.data {
                pendingReceive = nil
                // Lazy suspend: keep readSource armed to avoid per-chunk kevent
                // suspend/resume churn. If kqueue fires while pendingReceive is
                // still nil, handleReadable() suspends it immediately.
                request.completion(data, false, nil)
                continue
            }

            if result.received == 0 {
                pendingReceive = nil
                suspendRead()
                request.completion(nil, true, nil)
                continue
            }
            if result.readErrno == EAGAIN || result.readErrno == EWOULDBLOCK {
                resumeRead()
                return
            }
            pendingReceive = nil
            suspendRead()
            request.completion(nil, false, LoopbackSocketError.posix(code: result.readErrno, operation: "recv"))
            continue
        }
    }

    private func resumeRead() {
        guard !closed, readSuspended, let readSource else { return }
        readSuspended = false
        readSource.resume()
    }

    private func suspendRead() {
        guard !closed, !readSuspended, let readSource else { return }
        readSuspended = true
        readSource.suspend()
    }

    private func resumeWrite() {
        guard !closed, writeSuspended, let writeSource else { return }
        writeSuspended = false
        writeSource.resume()
    }

    private func suspendWrite() {
        guard !closed, !writeSuspended, let writeSource else { return }
        writeSuspended = true
        writeSource.suspend()
    }

    private func teardown() {
        guard !closed else { return }
        closed = true
        connecting = false
        connected = false
        readyHandler = nil
        connectFailureHandler = nil
        pendingSend = nil
        pendingReceive = nil
        fd = -1

        if let read = readSource {
            readSource = nil
            read.setEventHandler {}
            read.cancel()
            if readSuspended {
                readSuspended = false
                read.resume()
            }
        }
        if let write = writeSource {
            writeSource = nil
            write.setEventHandler {}
            write.cancel()
            if writeSuspended {
                writeSuspended = false
                write.resume()
            }
        }
    }
}

/// Non-blocking connected POSIX UDP client restricted to loopback (`127.0.0.1` / `::1`).
///
/// All methods must be invoked on the serial `queue` supplied to `init`.
public final class LoopbackUDPSocket: @unchecked Sendable {
    private struct PendingSend {
        let header: Data?
        let data: Data
        let completion: @Sendable (Error?) -> Void
    }

    private struct PendingReceive {
        let maximumLength: Int
        let completion: @Sendable (Data?, Error?) -> Void
    }

    private let address: IPAddress
    private let port: UInt16
    private let queue: DispatchQueue

    private var fd: Int32 = -1
    private var readSource: DispatchSourceRead?
    private var writeSource: DispatchSourceWrite?
    private var readSuspended = false
    private var writeSuspended = true
    private var writeCloseGate: FDCloseGate?
    #if MYPROXY_SHARED_TESTS
    var blockNextSend = false
    var hasWriteSource: Bool { writeSource != nil }
    #endif
    private var started = false
    private var closed = false

    private var pendingSend: PendingSend?
    private var pendingReceive: PendingReceive?
    private var drainingSend = false
    private var drainingReceive = false

    public init(address: IPAddress, port: UInt16, queue: DispatchQueue) {
        self.address = address
        self.port = port
        self.queue = queue
    }

    deinit {
        teardown()
    }

    @discardableResult
    public func start() throws -> UInt16? {
        guard !closed, !started else {
            throw LoopbackSocketError.closed
        }
        started = true

        let rawFD = try LoopbackPOSIX.createSocket(
            address: address,
            port: port,
            type: SOCK_DGRAM,
            enableTCPNoDelay: false
        )
        var rc: Int32 = -1
        var connectErrno: Int32 = 0
        while true {
            rc = LoopbackPOSIX.connect(fd: rawFD, address: address, port: port)
            if rc == 0 { break }
            connectErrno = errno
            if connectErrno == EINTR { continue }
            break
        }
        guard rc == 0 else {
            Darwin.close(rawFD)
            closed = true
            throw LoopbackSocketError.posix(code: connectErrno, operation: "connect")
        }

        fd = rawFD
        let gate = FDCloseGate(fd: rawFD, sources: 2)
        let read = DispatchSource.makeReadSource(fileDescriptor: rawFD, queue: queue)
        read.setEventHandler { [weak self] in
            self?.handleReadable()
        }
        read.setCancelHandler {
            gate.sourceCancelled()
        }
        readSource = read
        readSuspended = true

        // Keep the write source's share of the close gate until a send blocks.
        writeCloseGate = gate
        return LoopbackPOSIX.localPort(of: rawFD)
    }

    public func send(
        _ data: Data,
        completion: @escaping @Sendable (Error?) -> Void
    ) {
        guard !closed, fd >= 0 else {
            completion(LoopbackSocketError.closed)
            return
        }
        pendingSend = PendingSend(header: nil, data: data, completion: completion)
        drainPendingSend()
    }

    /// Sends a pre-encoded header followed by payload as a single UDP datagram
    /// via scatter-gather `sendmsg`, avoiding concatenating the buffers.
    public func send(
        header: Data,
        payload: Data,
        completion: @escaping @Sendable (Error?) -> Void
    ) {
        if header.isEmpty {
            send(payload, completion: completion)
            return
        }
        guard !closed, fd >= 0 else {
            completion(LoopbackSocketError.closed)
            return
        }
        pendingSend = PendingSend(header: header, data: payload, completion: completion)
        drainPendingSend()
    }

    public func receiveMessage(
        maximumLength: Int = 65_535,
        completion: @escaping @Sendable (Data?, Error?) -> Void
    ) {
        guard !closed, fd >= 0 else {
            completion(nil, LoopbackSocketError.closed)
            return
        }
        pendingReceive = PendingReceive(
            maximumLength: max(1, maximumLength),
            completion: completion
        )
        drainPendingReceive()
    }

    public func cancel() {
        teardown()
    }

    private func drainPendingSend() {
        guard !drainingSend else { return }
        drainingSend = true
        defer { drainingSend = false }

        while !closed, fd >= 0, let current = pendingSend {
            var written = 0
            var sendErrno: Int32 = 0
            while true {
                #if MYPROXY_SHARED_TESTS
                if blockNextSend {
                    blockNextSend = false
                    written = -1
                    sendErrno = EAGAIN
                    break
                }
                #endif
                if let header = current.header {
                    written = header.withUnsafeBytes { headerBuf in
                        current.data.withUnsafeBytes { payloadBuf in
                            var iov = (
                                iovec(
                                    iov_base: UnsafeMutableRawPointer(mutating: headerBuf.baseAddress),
                                    iov_len: headerBuf.count
                                ),
                                iovec(
                                    iov_base: UnsafeMutableRawPointer(mutating: payloadBuf.baseAddress),
                                    iov_len: payloadBuf.count
                                )
                            )
                            return withUnsafeMutablePointer(to: &iov) { iovPtr in
                                iovPtr.withMemoryRebound(to: iovec.self, capacity: 2) { vec in
                                    var msg = msghdr()
                                    msg.msg_iov = vec
                                    msg.msg_iovlen = payloadBuf.isEmpty ? 1 : 2
                                    return Darwin.sendmsg(fd, &msg, 0)
                                }
                            }
                        }
                    }
                } else {
                    written = current.data.withUnsafeBytes { rawBuffer in
                        if rawBuffer.isEmpty {
                            var zero: UInt8 = 0
                            return Darwin.send(fd, &zero, 0, 0)
                        }
                        guard let base = rawBuffer.baseAddress else { return -1 }
                        return Darwin.send(fd, base, rawBuffer.count, 0)
                    }
                }
                if written < 0 {
                    sendErrno = errno
                    if sendErrno == EINTR { continue }
                }
                break
            }
            if written >= 0 {
                pendingSend = nil
                suspendWrite()
                current.completion(nil)
                continue
            }
            if sendErrno == EAGAIN || sendErrno == EWOULDBLOCK {
                resumeWrite()
                return
            }
            pendingSend = nil
            suspendWrite()
            current.completion(LoopbackSocketError.posix(code: sendErrno, operation: "send"))
            continue
        }
        if pendingSend == nil {
            suspendWrite()
        }
    }

    private func handleReadable() {
        guard !closed, fd >= 0 else { return }
        if pendingReceive == nil {
            suspendRead()
            return
        }
        drainPendingReceive()
    }

    private func drainPendingReceive() {
        guard !drainingReceive else { return }
        drainingReceive = true
        defer { drainingReceive = false }

        while !closed, fd >= 0, let request = pendingReceive {
            let maxLen = request.maximumLength
            let result: (data: Data?, received: Int, readErrno: Int32) =
                LoopbackScratchBufferPool.shared.withBuffer(byteCount: maxLen) { buffer in
                    var received = 0
                    var readErrno: Int32 = 0
                    while true {
                        received = Darwin.recv(fd, buffer, maxLen, 0)
                        if received < 0 {
                            readErrno = errno
                            if readErrno == EINTR { continue }
                        }
                        break
                    }
                    if received >= 0 {
                        return (Data(bytes: buffer, count: received), received, 0)
                    }
                    return (nil, received, readErrno)
                }

            if result.received >= 0, let data = result.data {
                pendingReceive = nil
                // Lazy suspend: avoid per-datagram kevent suspend/resume churn.
                request.completion(data, nil)
                continue
            }

            if result.readErrno == EAGAIN || result.readErrno == EWOULDBLOCK {
                resumeRead()
                return
            }
            pendingReceive = nil
            suspendRead()
            request.completion(nil, LoopbackSocketError.posix(code: result.readErrno, operation: "recv"))
            continue
        }
    }

    private func resumeRead() {
        guard !closed, readSuspended, let readSource else { return }
        readSuspended = false
        readSource.resume()
    }

    private func suspendRead() {
        guard !closed, !readSuspended, let readSource else { return }
        readSuspended = true
        readSource.suspend()
    }

    private func resumeWrite() {
        guard !closed, writeSuspended else { return }
        if let gate = writeCloseGate {
            let write = DispatchSource.makeWriteSource(fileDescriptor: fd, queue: queue)
            write.setEventHandler { [weak self] in
                self?.drainPendingSend()
            }
            write.setCancelHandler {
                gate.sourceCancelled()
            }
            writeSource = write
            writeCloseGate = nil
        }
        writeSuspended = false
        writeSource?.resume()
    }

    private func suspendWrite() {
        guard !closed, !writeSuspended, let writeSource else { return }
        writeSuspended = true
        writeSource.suspend()
    }

    private func teardown() {
        guard !closed else { return }
        closed = true
        pendingSend = nil
        pendingReceive = nil
        fd = -1

        if let read = readSource {
            readSource = nil
            read.setEventHandler {}
            read.cancel()
            if readSuspended {
                readSuspended = false
                read.resume()
            }
        }
        // If no write source was needed, no cancellation handler will release its share.
        writeCloseGate?.sourceCancelled()
        writeCloseGate = nil
        if let write = writeSource {
            writeSource = nil
            write.setEventHandler {}
            write.cancel()
            if writeSuspended {
                writeSuspended = false
                write.resume()
            }
        }
    }
}
