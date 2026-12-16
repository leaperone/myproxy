import Foundation
import MyproxyNetworkShared
@preconcurrency import Network
@preconcurrency import NetworkExtension

enum TCPFlowRelayError: Error, LocalizedError, Sendable {
    case cancelled
    case capacityExceeded
    case handshakeTimedOut
    case idleTimedOut
    case upstreamClosedDuringHandshake
    /// The loopback listener could not be reached at all. Unlike
    /// `upstreamFailed`, this never follows a remote reset.
    case listenerUnreachable(String)
    case upstreamFailed(String)
    case flowOpenFailed(String)
    case flowReadFailed(String)
    case flowWriteFailed(String)

    var errorDescription: String? {
        switch self {
        case .cancelled:
            "The TCP relay was cancelled because App Routing stopped or slept."
        case .capacityExceeded:
            "myproxy reached the active TCP relay safety limit."
        case .handshakeTimedOut:
            "The local mihomo SOCKS5 handshake timed out."
        case .idleTimedOut:
            "The TCP relay exceeded its idle timeout."
        case .upstreamClosedDuringHandshake:
            "The local mihomo SOCKS5 listener closed during handshake."
        case let .listenerUnreachable(message):
            "The local mihomo SOCKS5 listener could not be reached: \(message)"
        case let .upstreamFailed(message):
            "The local mihomo SOCKS5 connection failed: \(message)"
        case let .flowOpenFailed(message):
            "The intercepted TCP flow could not be opened: \(message)"
        case let .flowReadFailed(message):
            "Reading the intercepted TCP flow failed: \(message)"
        case let .flowWriteFailed(message):
            "Writing the intercepted TCP flow failed: \(message)"
        }
    }
}

enum TCPFlowRelayExit: Sendable {
    case finished
    case directFallback(String)
}

enum AppProxyFlowCompatibility {
    static func open(
        _ flow: NEAppProxyFlow,
        completion: @escaping @Sendable (Error?) -> Void
    ) {
        if #available(macOS 15.0, *) {
            flow.open(withLocalFlowEndpoint: nil, completionHandler: completion)
            return
        }

        // The macOS 14 Objective-C selector remains public and supported, but
        // Swift 6 hides its deprecated NWHostEndpoint parameter when compiling
        // against the macOS 15+ SDK. Invoke that exact selector only on 14.
        let selector = NSSelectorFromString("openWithLocalEndpoint:completionHandler:")
        let block: @convention(block) (NSError?) -> Void = { error in
            completion(error)
        }
        _ = flow.perform(selector, with: nil, with: block)
    }
}

/// Owns one intercepted TCP flow from the synchronous provider callback until
/// both halves close. Reads are issued only after the previous write completes,
/// providing bounded backpressure in both directions.
final class TCPFlowRelay: @unchecked Sendable {
    let id = UUID()

    private let flow: NEAppProxyTCPFlow
    private let proxy: ProviderSOCKSConfiguration
    private let destination: SOCKS5Endpoint
    private let stripeLease: LoopbackRelayQueuePool.StripeLease
    private var queue: DispatchQueue { stripeLease.queue }
    private let completion: @Sendable (UUID, TCPFlowRelayExit) -> Void
    private let activityReporter: AppRoutingRelayActivityReporter

    private var connection: LoopbackTCPSocket?
    private var handshakeTimeout: TCPHandshakeDeadlines?
    private var lastActivityNanoseconds: UInt64 = 0
    private var idleCheckRegistered = false
    private var methodDecoder = SOCKS5MethodSelectionDecoder()
    private var authenticationDecoder = SOCKS5UsernamePasswordResponseDecoder()
    private var commandDecoder = SOCKS5CommandReplyDecoder()
    private var openedFlow = false
    private var handshakeStarted = false
    private var failoverState: TCPRelayFailoverState
    private var halfCloseState = TCPRelayHalfCloseState()
    private var backpressureState = TCPRelayBackpressureState()
    private var finished = false
    private var byteLedger = TCPRelayByteLedger()
    private var relayLocalPort: UInt16?

    init(
        flow: NEAppProxyTCPFlow,
        proxy: ProviderSOCKSConfiguration,
        destination: SOCKS5Endpoint,
        unavailableFallback: UnavailableFallback,
        activityObserver: @escaping @Sendable (AppRoutingRelaySnapshot) -> Void,
        completion: @escaping @Sendable (UUID, TCPFlowRelayExit) -> Void
    ) {
        self.flow = flow
        self.proxy = proxy
        self.destination = destination
        failoverState = TCPRelayFailoverState(
            unavailableFallback: unavailableFallback
        )
        self.completion = completion
        let lease = LoopbackRelayQueuePool.shared.acquireLeastLoadedStripe()
        stripeLease = lease
        activityReporter = AppRoutingRelayActivityReporter(
            queue: lease.queue,
            observer: activityObserver
        )
        RelayDynamicScheduler.shared.tcpRelayStarted()
    }

    func start() {
        queue.async { [self] in
            guard !finished else { return }
            let connection = LoopbackTCPSocket(
                address: proxy.loopbackAddress,
                port: proxy.port,
                queue: queue
            )
            self.connection = connection
            scheduleHandshakeTimeout()
            connection.start(
                onReady: { [weak self] localPort in
                    guard let self, !self.finished, !self.handshakeStarted else { return }
                    self.handshakeStarted = true
                    self.relayLocalPort = localPort
                    self.beginSOCKSHandshake()
                },
                onFailure: { [weak self] error in
                    guard let self, !self.finished else { return }
                    self.finish(error: self.connectionFailure(error))
                }
            )
        }
    }

    func cancel() {
        queue.async { [self] in
            finish(error: TCPFlowRelayError.cancelled, allowDirectFallback: false)
        }
    }

    private func scheduleHandshakeTimeout() {
        let deadlines = TCPHandshakeDeadlines.forStripe(stripeLease.stripeIndex)
        handshakeTimeout = deadlines
        deadlines.schedule(id: id, on: queue) { [weak self] in
            self?.finish(error: TCPFlowRelayError.handshakeTimedOut)
        }
    }

    private func cancelHandshakeTimeout() {
        handshakeTimeout?.cancel(id: id)
        handshakeTimeout = nil
    }

    /// Before the connection was ever ready, a failure is the listener's.
    /// Later it can be a remote reset that Mihomo passed on.
    private func connectionFailure(_ error: Error) -> TCPFlowRelayError {
        handshakeStarted
            ? .upstreamFailed(error.localizedDescription)
            : .listenerUnreachable(error.localizedDescription)
    }

    private func beginSOCKSHandshake() {
        do {
            let negotiator = SOCKS5ClientAuthenticationNegotiator(
                credentials: proxy.credentials
            )
            try send(proxy.greetingData) { [weak self] in
                self?.receiveMethodSelection(negotiator: negotiator)
            }
        } catch {
            finish(error: error)
        }
    }

    private func receiveMethodSelection(
        negotiator: SOCKS5ClientAuthenticationNegotiator
    ) {
        receiveHandshakeChunk { [weak self] data in
            guard let self else { return }
            do {
                guard let selection = try methodDecoder.append(data) else {
                    receiveMethodSelection(negotiator: negotiator)
                    return
                }
                switch try negotiator.handle(selection) {
                case .authenticated:
                    sendConnectRequest()
                case let .sendUsernamePassword(request):
                    try send(request) { [weak self] in
                        self?.receiveAuthenticationResponse()
                    }
                }
            } catch {
                finish(error: error)
            }
        }
    }

    private func receiveAuthenticationResponse() {
        receiveHandshakeChunk { [weak self] data in
            guard let self else { return }
            do {
                guard let response = try authenticationDecoder.append(data) else {
                    receiveAuthenticationResponse()
                    return
                }
                try response.requireSuccess()
                sendConnectRequest()
            } catch {
                finish(error: error)
            }
        }
    }

    private func sendConnectRequest() {
        do {
            let request = try SOCKS5CommandRequest(
                command: .connect,
                endpoint: destination
            )
            try send(SOCKS5Codec.encodeCommandRequest(request)) { [weak self] in
                self?.receiveCommandResponse()
            }
        } catch {
            finish(error: error)
        }
    }

    private func receiveCommandResponse() {
        receiveHandshakeChunk { [weak self] data in
            guard let self else { return }
            do {
                guard let response = try commandDecoder.append(data) else {
                    receiveCommandResponse()
                    return
                }
                try response.requireSuccess()
                failoverState.markSOCKSHandshakeSucceeded()
                cancelHandshakeTimeout()
                methodDecoder.reset()
                authenticationDecoder.reset()
                openFlow()
            } catch {
                finish(error: error)
            }
        }
    }

    private func send(_ data: Data, then next: @escaping @Sendable () -> Void) throws {
        guard let connection else {
            throw TCPFlowRelayError.upstreamClosedDuringHandshake
        }
        connection.send(data) { [weak self] error in
            guard let self else { return }
            if let error {
                self.finish(error: TCPFlowRelayError.upstreamFailed(
                    error.localizedDescription
                ))
            } else if !self.finished {
                next()
            }
        }
    }

    private func receiveHandshakeChunk(
        _ consume: @escaping @Sendable (Data) -> Void
    ) {
        guard let connection else {
            finish(error: TCPFlowRelayError.upstreamClosedDuringHandshake)
            return
        }
        connection.receive(maximumLength: RelayDynamicScheduler.shared.tcpReadChunkBytes) { [weak self] data, isComplete, error in
            guard let self else { return }
            if let error {
                self.finish(error: TCPFlowRelayError.upstreamFailed(
                    error.localizedDescription
                ))
                return
            }
            if let data, !data.isEmpty {
                consume(data)
                return
            }
            if isComplete {
                self.finish(error: TCPFlowRelayError.upstreamClosedDuringHandshake)
            } else {
                self.receiveHandshakeChunk(consume)
            }
        }
    }

    private func openFlow() {
        resetIdleTimeout()
        let completion: @Sendable (Error?) -> Void = { [weak self] error in
            guard let self else { return }
            self.queue.async {
                guard !self.finished else { return }
                if let error {
                    self.finish(error: TCPFlowRelayError.flowOpenFailed(
                        error.localizedDescription
                    ))
                    return
                }
                self.openedFlow = true
                self.report(.ready)
                self.resetIdleTimeout()
                // Keep early bytes in the decoder until open succeeds so cancellation can release them.
                let initialUpstreamPayload = self.commandDecoder.takeRemainingData()
                if initialUpstreamPayload.isEmpty {
                    self.startPumps()
                } else {
                    self.byteLedger.recordUpstreamReceived(initialUpstreamPayload.count)
                    self.report(.relaying)
                    self.writeToFlow(initialUpstreamPayload) { [weak self] in
                        self?.report(.relaying)
                        self?.startPumps()
                    }
                }
            }
        }
        AppProxyFlowCompatibility.open(flow, completion: completion)
    }

    private func startPumps() {
        readFromFlow()
        readFromUpstream()
    }

    private func readFromFlow() {
        guard !finished,
              !halfCloseState.appReadEnded,
              backpressureState.begin(.appToUpstream)
        else { return }
        flow.readData { [weak self] data, error in
            guard let self else { return }
            self.queue.async {
                if let error {
                    self.finish(error: TCPFlowRelayError.flowReadFailed(
                        error.localizedDescription
                    ))
                    return
                }
                guard let data, !data.isEmpty else {
                    self.halfCloseState.markAppReadEnded()
                    self.resetIdleTimeout()
                    guard let connection = self.connection else {
                        self.finish(error: TCPFlowRelayError.upstreamFailed(
                            "The connection disappeared before the upload half closed."
                        ))
                        return
                    }
                    connection.sendEOF { [weak self] error in
                        guard let self else { return }
                        if let error {
                            self.finish(error: TCPFlowRelayError.upstreamFailed(
                                error.localizedDescription
                            ))
                        } else {
                            self.backpressureState.end(.appToUpstream)
                            self.finishIfBothHalvesClosed()
                        }
                    }
                    return
                }
                self.byteLedger.recordAppRead(data.count)
                guard let connection = self.connection else {
                    self.finish(error: TCPFlowRelayError.upstreamFailed(
                        "The connection disappeared before the payload was sent."
                    ))
                    return
                }
                connection.send(data) { [weak self] error in
                    guard let self else { return }
                    if let error {
                        self.finish(error: TCPFlowRelayError.upstreamFailed(
                            error.localizedDescription
                        ))
                    } else {
                        self.backpressureState.end(.appToUpstream)
                        self.byteLedger.recordUpstreamAccepted(data.count)
                        self.resetIdleTimeout()
                        self.failoverState.markApplicationPayloadForwarded()
                        self.report(.relaying)
                        self.readFromFlow()
                    }
                }
            }
        }
    }

    private func readFromUpstream() {
        guard !finished,
              !halfCloseState.upstreamReadEnded,
              let connection,
              backpressureState.begin(.upstreamToApp)
        else { return }
        connection.receive(maximumLength: RelayDynamicScheduler.shared.tcpReadChunkBytes) { [weak self] data, isComplete, error in
            guard let self else { return }
            if let error {
                self.finish(error: TCPFlowRelayError.upstreamFailed(
                    error.localizedDescription
                ))
                return
            }
            if let data, !data.isEmpty {
                self.byteLedger.recordUpstreamReceived(data.count)
                self.writeToFlow(data) { [weak self] in
                    guard let self else { return }
                    self.backpressureState.end(.upstreamToApp)
                    self.report(.relaying)
                    if isComplete {
                        self.markUpstreamReadFinished()
                    } else {
                        self.readFromUpstream()
                    }
                }
            } else if isComplete {
                self.backpressureState.end(.upstreamToApp)
                self.markUpstreamReadFinished()
            } else {
                self.backpressureState.end(.upstreamToApp)
                self.readFromUpstream()
            }
        }
    }

    private func writeToFlow(_ data: Data, then next: @escaping @Sendable () -> Void) {
        flow.write(data) { [weak self, byteCount = data.count] error in
            guard let self else { return }
            self.queue.async {
                if let error {
                    self.finish(error: TCPFlowRelayError.flowWriteFailed(
                        error.localizedDescription
                    ))
                } else if !self.finished {
                    self.byteLedger.recordAppDelivered(byteCount)
                    self.resetIdleTimeout()
                    next()
                }
            }
        }
    }

    private func markUpstreamReadFinished() {
        halfCloseState.markUpstreamReadEnded()
        resetIdleTimeout()
        flow.closeWriteWithError(nil)
        finishIfBothHalvesClosed()
    }

    private func finishIfBothHalvesClosed() {
        if halfCloseState.bothReadHalvesEnded {
            finish(error: nil)
        }
    }

    private func finish(
        error: Error?,
        allowDirectFallback: Bool = true
    ) {
        guard !finished else { return }
        if let error,
           allowDirectFallback,
           failoverState.canFallbackToDirect,
           !openedFlow {
            finishForDirectFallback(error: error)
            return
        }
        finished = true
        cancelHandshakeTimeout()
        unregisterIdleTimeout()
        methodDecoder.reset()
        authenticationDecoder.reset()
        commandDecoder.reset()
        connection?.cancel()
        connection = nil
        stripeLease.release()
        RelayDynamicScheduler.shared.tcpRelayFinished()

        if let error {
            flow.closeReadWithError(error)
            flow.closeWriteWithError(error)
        } else if openedFlow {
            if !halfCloseState.appReadEnded { flow.closeReadWithError(nil) }
            if !halfCloseState.upstreamReadEnded { flow.closeWriteWithError(nil) }
        }
        report(
            error == nil ? .completed : .failed,
            error: error?.localizedDescription
        )
        completion(id, .finished)
    }

    private func finishForDirectFallback(error: Error) {
        finished = true
        cancelHandshakeTimeout()
        unregisterIdleTimeout()
        methodDecoder.reset()
        authenticationDecoder.reset()
        commandDecoder.reset()
        connection?.cancel()
        connection = nil
        stripeLease.release()
        RelayDynamicScheduler.shared.tcpRelayFinished()
        completion(id, .directFallback(error.localizedDescription))
    }

    private func resetIdleTimeout() {
        lastActivityNanoseconds = DispatchTime.now().uptimeNanoseconds
        guard !finished, !idleCheckRegistered else { return }
        idleCheckRegistered = true
        LoopbackRelayQueuePool.shared.registerIdleCheck(
            stripeIndex: stripeLease.stripeIndex,
            id: id,
            sweepIntervalNanoseconds: 5_000_000_000,
            lastActivity: { [weak self] in self?.lastActivityNanoseconds ?? 0 },
            timeoutNanoseconds: { RelayDynamicScheduler.shared.tcpIdleTimeoutNanoseconds },
            onTimeout: { [weak self] in
                self?.finish(error: TCPFlowRelayError.idleTimedOut)
            }
        )
    }

    private func unregisterIdleTimeout() {
        guard idleCheckRegistered else { return }
        idleCheckRegistered = false
        LoopbackRelayQueuePool.shared.unregisterIdleCheck(
            stripeIndex: stripeLease.stripeIndex,
            id: id
        )
    }

    private func report(_ state: AppRoutingRelayState, error: String? = nil) {
        activityReporter.report(AppRoutingRelaySnapshot(
            state: state,
            uploadBytes: byteLedger.uploadBytes,
            downloadBytes: byteLedger.downloadBytes,
            error: error,
            localPort: relayLocalPort
        ))
    }
}

final class TCPFlowRelayRegistry: @unchecked Sendable {
    private static var maximumActiveRelays: Int { RelayResourceLimits.maximumActiveRelays }
    private let lock = NSLock()
    private var mihomoRelays: [UUID: TCPFlowRelay] = [:]
    private var directRelays: [UUID: DirectTCPFlowRelay] = [:]
    private var generation = UUID()
    private let capacityRejections = AppLog.RelayCounter(.warn, "NetworkExtension.TCPRelay")

    func startMihomo(
        flow: NEAppProxyTCPFlow,
        proxy: ProviderSOCKSConfiguration,
        destination: SOCKS5Endpoint,
        directFallbackDestination: SOCKS5Endpoint? = nil,
        unavailableFallback: UnavailableFallback,
        activityObserver: @escaping @Sendable (AppRoutingRelaySnapshot) -> Void
    ) {
        let fallbackDestination = directFallbackDestination ?? destination
        let relayGeneration = currentGeneration()
        lock.lock()
        guard generation == relayGeneration else {
            lock.unlock()
            Self.rejectBeforeStart(
                flow,
                error: .cancelled,
                activityObserver: activityObserver
            )
            return
        }
        guard mihomoRelays.count + directRelays.count < Self.maximumActiveRelays else {
            let active = mihomoRelays.count + directRelays.count
            lock.unlock()
            let limit = Self.maximumActiveRelays
            capacityRejections.record { rejected in
                "capacity_rejected active=\(active) limit=\(limit) rejected=\(rejected)"
            }
            Self.rejectBeforeStart(
                flow,
                error: .capacityExceeded,
                activityObserver: activityObserver
            )
            return
        }
        let relay = TCPFlowRelay(
            flow: flow,
            proxy: proxy,
            destination: destination,
            unavailableFallback: unavailableFallback,
            activityObserver: activityObserver
        ) { [weak self] identifier, exit in
            guard let self else {
                // Only a fallback leaves the flow open for another relay.
                if case .directFallback = exit {
                    Self.rejectBeforeStart(flow, error: .cancelled, activityObserver: activityObserver)
                }
                return
            }
            finishMihomo(
                identifier,
                exit: exit,
                generation: relayGeneration,
                flow: flow,
                destination: fallbackDestination,
                activityObserver: activityObserver
            )
        }
        mihomoRelays[relay.id] = relay
        lock.unlock()
        relay.start()
    }

    func startDirect(
        flow: NEAppProxyTCPFlow,
        destination: SOCKS5Endpoint,
        relayNote: String? = nil,
        propagateSourceMetadata: Bool = true,
        connectTimeoutSeconds: Int = 30,
        idleTimeoutSeconds: Int = NetworkRelayLimits.tcpIdleTimeoutSeconds,
        activityObserver: @escaping @Sendable (AppRoutingRelaySnapshot) -> Void
    ) {
        startDirect(
            flow: flow,
            destination: destination,
            relayNote: relayNote,
            propagateSourceMetadata: propagateSourceMetadata,
            connectTimeoutSeconds: connectTimeoutSeconds,
            idleTimeoutSeconds: idleTimeoutSeconds,
            activityObserver: activityObserver,
            expectedGeneration: currentGeneration()
        )
    }

    deinit {
        cancelAll()
    }

    func cancelAll() {
        lock.lock()
        generation = UUID()
        let currentMihomo = Array(mihomoRelays.values)
        let currentDirect = Array(directRelays.values)
        mihomoRelays.removeAll(keepingCapacity: false)
        directRelays.removeAll(keepingCapacity: false)
        lock.unlock()
        currentMihomo.forEach { $0.cancel() }
        currentDirect.forEach { $0.cancel() }
    }

    private func finishMihomo(
        _ identifier: UUID,
        exit: TCPFlowRelayExit,
        generation relayGeneration: UUID,
        flow: NEAppProxyTCPFlow,
        destination: SOCKS5Endpoint,
        activityObserver: @escaping @Sendable (AppRoutingRelaySnapshot) -> Void
    ) {
        switch exit {
        case .finished:
            lock.lock()
            mihomoRelays.removeValue(forKey: identifier)
            if mihomoRelays.isEmpty && mihomoRelays.capacity > 64 {
                mihomoRelays.removeAll(keepingCapacity: false)
            }
            lock.unlock()
        case let .directFallback(reason):
            startDirect(
                flow: flow,
                destination: destination,
                relayNote: "Mihomo SOCKS setup failed before application payload forwarding; myproxy used the rule's Direct fallback. \(reason)",
                activityObserver: activityObserver,
                expectedGeneration: relayGeneration,
                replacingMihomo: identifier
            )
        }
    }

    private func startDirect(
        flow: NEAppProxyTCPFlow,
        destination: SOCKS5Endpoint,
        relayNote: String? = nil,
        propagateSourceMetadata: Bool = true,
        connectTimeoutSeconds: Int = 30,
        idleTimeoutSeconds: Int = NetworkRelayLimits.tcpIdleTimeoutSeconds,
        activityObserver: @escaping @Sendable (AppRoutingRelaySnapshot) -> Void,
        expectedGeneration: UUID,
        replacingMihomo identifier: UUID? = nil
    ) {
        lock.lock()
        guard generation == expectedGeneration else {
            lock.unlock()
            Self.rejectBeforeStart(
                flow,
                error: .cancelled,
                activityObserver: activityObserver
            )
            return
        }
        if let identifier {
            guard mihomoRelays.removeValue(forKey: identifier) != nil else {
                lock.unlock()
                Self.rejectBeforeStart(
                    flow,
                    error: .cancelled,
                    activityObserver: activityObserver
                )
                return
            }
        } else {
            guard mihomoRelays.count + directRelays.count < Self.maximumActiveRelays else {
                let active = mihomoRelays.count + directRelays.count
                lock.unlock()
                let limit = Self.maximumActiveRelays
                capacityRejections.record { rejected in
                    "capacity_rejected active=\(active) limit=\(limit) rejected=\(rejected)"
                }
                Self.rejectBeforeStart(
                    flow,
                    error: .capacityExceeded,
                    activityObserver: activityObserver
                )
                return
            }
        }
        let relay = DirectTCPFlowRelay(
            flow: flow,
            destination: destination,
            relayNote: relayNote,
            propagateSourceMetadata: propagateSourceMetadata,
            connectTimeoutSeconds: connectTimeoutSeconds,
            idleTimeoutSeconds: idleTimeoutSeconds,
            activityObserver: activityObserver
        ) { [weak self] identifier in
            self?.removeDirect(identifier)
        }
        directRelays[relay.id] = relay
        lock.unlock()
        relay.start()
    }

    private func removeDirect(_ identifier: UUID) {
        lock.lock()
        directRelays.removeValue(forKey: identifier)
        lock.unlock()
    }

    private func currentGeneration() -> UUID {
        lock.lock()
        defer { lock.unlock() }
        return generation
    }

    private static func rejectBeforeStart(
        _ flow: NEAppProxyTCPFlow,
        error: TCPFlowRelayError,
        activityObserver: @escaping @Sendable (AppRoutingRelaySnapshot) -> Void
    ) {
        flow.closeReadWithError(error)
        flow.closeWriteWithError(error)
        activityObserver(AppRoutingRelaySnapshot(
            state: .failed,
            uploadBytes: 0,
            downloadBytes: 0,
            error: error.localizedDescription,
            localPort: nil,
            effectiveAction: .reject
        ))
    }
}
