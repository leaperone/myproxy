import Foundation
import MyproxyNetworkShared
import OSLog
@preconcurrency import Network
@preconcurrency import NetworkExtension

private let appRoutingFlowLogger = Logger(
    subsystem: "local.harry.myproxy.network-extension",
    category: "AppRouting.Flow"
)

private let lifecycleLogger = Logger(
    subsystem: "local.harry.myproxy.network-extension",
    category: "Lifecycle"
)

/// Caps relay failure lines. A dead backend fails every flow at once, and the
/// first lines of a burst already name the cause.
private final class RelayFailureLogBudget: @unchecked Sendable {
    private static let limit = 20
    private static let window: TimeInterval = 60

    private let lock = NSLock()
    private var windowStart = Date.distantPast
    private var used = 0
    private var suppressed = 0

    /// Whether this failure may be logged, and how many the last window dropped.
    func take(now: Date = Date()) -> (allowed: Bool, droppedBefore: Int) {
        lock.lock()
        defer { lock.unlock() }
        var dropped = 0
        if now.timeIntervalSince(windowStart) >= Self.window {
            dropped = suppressed
            windowStart = now
            used = 0
            suppressed = 0
        }
        if used < Self.limit {
            used += 1
            return (true, dropped)
        }
        suppressed += 1
        return (false, dropped)
    }
}

/// The local Mihomo backend failing is myproxy's own fault line. It gets its
/// own budget, so unreachable destinations on a bad network cannot crowd it out.
private let backendFailureLogBudget = RelayFailureLogBudget()
private let relayFailureLogBudget = RelayFailureLogBudget()

/// Transparent application proxy entry point. The framework first sends all
/// outbound TCP/UDP flows (except loopback) to this provider. Direct and true
/// fail-open decisions are handed back to macOS immediately so they keep the
/// original kernel-managed network path. Only reject and Mihomo routes are
/// owned; an already-owned Mihomo flow may still use the Direct relay as a
/// fail-open fallback because returning it to macOS is no longer possible.
final class TransparentProxyProvider: NETransparentProxyProvider {
    private let runtime = ProviderRuntimeState(providerName: "transparent-proxy")
    private let flowDecisionCoordinator = NetworkExtensionFlowDecisionCoordinator()
    private let tcpRelays = TCPFlowRelayRegistry()
    private let udpSessions = UDPFlowSessionRegistry()
    private let activities = AppRoutingActivityRing(capacity: 2_000)
    private var pressureReclaimerID: UUID?

    override init() {
        super.init()
        let activities = self.activities
        let coordinator = self.flowDecisionCoordinator
        pressureReclaimerID = RelayDynamicScheduler.shared.registerReclaimer { schedule in
            activities.trimHistory(
                maximumEntries: schedule.activityHistoryCap,
                compactBacking: true
            )
            coordinator.trimForMemoryPressure(level: schedule.effectivePressure)
        }
    }

    deinit {
        if let pressureReclaimerID {
            RelayDynamicScheduler.shared.unregisterReclaimer(pressureReclaimerID)
        }
    }

    override func startProxy(
        options: [String: Any]? = nil,
        completionHandler: @escaping (Error?) -> Void
    ) {
        RelayResourceLimits.prepare()
        let providerConfiguration =
            (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
        let configuration = providerConfiguration ?? options

        let prepared = NetworkExtensionFlowDecisionCoordinator.prepare(configuration: configuration)
        guard prepared.isValid else {
            runtime.stop()
            flowDecisionCoordinator.reset()
            lifecycleLogger.error("transparent proxy start rejected: invalid bootstrap configuration")
            completionHandler(Self.invalidBootstrapConfigurationError())
            return
        }

        runtime.start(configuration: configuration)
        flowDecisionCoordinator.install(prepared)
        Self.prepareDNSRegistry(from: configuration, rules: prepared.rules)
        let runtime = runtime
        let flowDecisionCoordinator = flowDecisionCoordinator
        let completion = ProxyStartCompletion(completionHandler)
        setTunnelNetworkSettings(Self.transparentProxyNetworkSettings()) { error in
            if let error {
                runtime.stop()
                flowDecisionCoordinator.reset()
                lifecycleLogger.error(
                    "transparent proxy start failed: \(error.localizedDescription, privacy: .public)"
                )
            } else {
                lifecycleLogger.notice("transparent proxy started")
            }
            completion.call(error)
        }
    }

    override func stopProxy(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        lifecycleLogger.notice(
            "transparent proxy stopping reason=\(reason.rawValue, privacy: .public) active=\(self.activities.activeCount, privacy: .public)"
        )
        runtime.stop()
        flowDecisionCoordinator.reset()
        tcpRelays.cancelAll()
        udpSessions.cancelAll()
        completionHandler()
    }

    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        guard InitialFlowOwnershipPolicy.shouldEvaluate(
            metadataSigningIdentifier: flow.metaData.sourceAppSigningIdentifier
        ) else { return false }

        let decision: FlowTrafficDecision
        if let tcpFlow = flow as? NEAppProxyTCPFlow {
            let plan = flowDecisionCoordinator.planTCPFlow(tcpFlow)
            let activity = Self.annotatedActivity(plan.activity)
            activities.upsert(activity)
            if activity.isLiveManagedFlow {
                Self.logRelayMetrics(activities, lifecycle: activity.relayState)
            }
            Self.logDecision(activity)
            decision = plan.decision
            guard InitialFlowOwnershipPolicy.owns(decision.disposition) else {
                return false
            }
            switch decision.disposition {
            case .direct:
                // Kept as a defensive fallback if the ownership policy gains
                // a new exception without this switch being updated.
                return false
            case .failOpen:
                return false
            case .reject:
                let completion: @Sendable (Error?) -> Void = { error in
                    let rejection = error ?? NSError(
                        domain: "local.harry.myproxy.network-extension",
                        code: 1,
                        userInfo: [NSLocalizedDescriptionKey: "Connection rejected by myproxy rule"]
                    )
                    tcpFlow.closeReadWithError(rejection)
                    tcpFlow.closeWriteWithError(rejection)
                }
                AppProxyFlowCompatibility.open(tcpFlow, completion: completion)
                return true
            case .mihomo:
                guard let proxy = plan.proxy,
                      let destination = plan.mihomoDestination
                else {
                    return handleUnavailableMihomoTCPRoute(
                        tcpFlow,
                        plan: plan
                    )
                }
                markRelayConnecting(plan.activity.flowIdentifier)
                tcpRelays.startMihomo(
                    flow: tcpFlow,
                    proxy: proxy,
                    destination: destination,
                    directFallbackDestination: plan.destination,
                    unavailableFallback: plan.unavailableFallback,
                    activityObserver: relayObserver(for: plan.activity.flowIdentifier)
                )
                return true
            }
        } else {
            decision = flowDecisionCoordinator.failOpen(.unsupportedRemoteEndpoint)
        }
        return observeWithoutIntercepting(decision)
    }

    @available(macOS, introduced: 14.0, obsoleted: 15.0)
    override func __handleNewUDPFlow(
        _ flow: NEAppProxyUDPFlow,
        initialRemoteEndpoint remoteEndpoint: NetworkExtension.__NWEndpoint
    ) -> Bool {
        guard InitialFlowOwnershipPolicy.shouldEvaluateUDP(flow.metaData) else { return false }

        let parentFlowIdentifier = UUID()
        let plan = flowDecisionCoordinator.planLegacyUDPFlow(
            flow,
            initialRemoteEndpoint: remoteEndpoint,
            parentFlowIdentifier: parentFlowIdentifier
        )
        return handleUDPFlow(
            flow,
            plan: plan,
            parentFlowIdentifier: parentFlowIdentifier
        )
    }

    private func handleUDPFlow(
        _ flow: NEAppProxyUDPFlow,
        plan: UDPFlowInterceptionPlan,
        parentFlowIdentifier: UUID
    ) -> Bool {
        let activity = Self.annotatedActivity(plan.activity)
        activities.upsert(activity)
        if activity.isLiveManagedFlow {
            Self.logRelayMetrics(activities, lifecycle: activity.relayState)
        }
        Self.logDecision(activity)
        // A Direct initial UDP decision stays on the original macOS path.
        // Per-destination Direct fallback remains available only inside a flow
        // that was already owned by a Mihomo/reject decision.
        guard InitialFlowOwnershipPolicy.owns(plan.decision.disposition) else {
            return false
        }

        guard plan.initialDestination != nil else {
            recordUDPDirectRelayUnavailable(plan.activity)
            return false
        }
        let coordinator = flowDecisionCoordinator
        let activities = activities
        let started = udpSessions.start(
            id: parentFlowIdentifier,
            flow: flow,
            initialPlan: plan,
            conversationKey: { destination, queryScope in
                UDPConversationKey(
                    destination: destination,
                    revision: coordinator.currentRevision(),
                    queryScope: queryScope
                )
            },
            planner: { key in
                coordinator.planUDPDatagram(
                    flow,
                    destination: key.destination,
                    parentFlowIdentifier: parentFlowIdentifier
                )
            },
            activitySink: { activity in
                activities.upsert(Self.annotatedActivity(activity))
            },
            observerFactory: { identifier in
                Self.relayObserver(
                    activities: activities,
                    flowIdentifier: identifier
                )
            }
        )
        guard started else {
            recordUDPAdmissionFailure(plan.activity, flow: flow)
            return true
        }
        return true
    }

    /// Adds a durable, user-visible explanation when the provider had to use
    /// NetworkExtension's flow metadata instead of resolved process details.
    /// No audit token, full path, destination, or other sensitive material is
    /// copied into the note.
    private static func annotatedActivity(
        _ original: AppRoutingActivity
    ) -> AppRoutingActivity {
        var activity = original
        guard activity.relayNote == nil else { return activity }
        let usedKernelFlowMetadata = activity.source.processIdentifier <= 0
        let usedDefaultDirect: Bool
        if case let .rule(cause) = activity.cause,
           case .defaultDirect = cause {
            usedDefaultDirect = true
        } else {
            usedDefaultDirect = false
        }

        if usedKernelFlowMetadata && usedDefaultDirect {
            activity.relayNote = "Process details were unavailable, so rules were evaluated using macOS flow metadata and destination information. No rule matched; macOS kept the original Direct connection and its payload was not measured."
        } else if usedKernelFlowMetadata {
            activity.relayNote = "Process details were unavailable; the rule was evaluated using macOS flow metadata and destination information."
        } else if usedDefaultDirect {
            activity.relayNote = "No enabled App Routing rule matched; macOS kept the original Direct connection and its payload was not measured."
        } else if activity.effectiveAction == .direct,
                  activity.relayState == .notApplicable {
            activity.relayNote = "macOS kept the original Direct connection; its payload was not measured by myproxy."
        }
        return activity
    }

    /// Emits only exceptional fail-open decisions. Normal decisions already
    /// live in the bounded activity ring; formatting and privacy-hashing a
    /// Unified Logging record for every short connection adds avoidable work to
    /// the synchronous admission path.
    private static func logDecision(_ activity: AppRoutingActivity) {
        guard case .failOpen = activity.effectiveAction else { return }
        let sourceMode = activity.source.processIdentifier > 0
            ? "resolved-process"
            : "kernel-flow-metadata"
        let processName = activity.source.executablePath.map {
            URL(fileURLWithPath: $0).lastPathComponent
        } ?? activity.source.signingIdentifier ?? activity.source.bundleIdentifier ?? "unknown"
        let destination = activity.destination.hostname
            ?? activity.destination.ipAddress
            ?? "unknown"
        let disposition = diagnosticDisposition(activity.effectiveAction)
        let reason = diagnosticReason(activity.cause)
        let rule = activity.matchedRuleIdentifier ?? "none"
        let flow = String(activity.flowIdentifier.uuidString.prefix(8))
        let transport = activity.transportProtocol.rawValue

        appRoutingFlowLogger.error(
            "decision flow=\(flow, privacy: .public) protocol=\(transport, privacy: .public) source=\(sourceMode, privacy: .public) disposition=\(disposition, privacy: .public) reason=\(reason, privacy: .public) pid=\(activity.source.processIdentifier, privacy: .public) process=\(processName, privacy: .private(mask: .hash)) destination=\(destination, privacy: .private(mask: .hash)) port=\(activity.destination.port, privacy: .public) rule=\(rule, privacy: .private(mask: .hash))"
        )
    }

    private static func diagnosticDisposition(_ disposition: FlowTrafficDisposition) -> String {
        switch disposition {
        case .direct: "direct"
        case .reject: "reject"
        case .mihomo: "mihomo"
        case .failOpen: "fail-open"
        }
    }

    private static func diagnosticReason(_ reason: FlowTrafficDecisionReason) -> String {
        switch reason {
        case .captureDisabled:
            "capture-disabled"
        case .configurationUnavailable:
            "configuration-unavailable"
        case .contextUnavailable:
            "context-unavailable"
        case let .rule(cause):
            diagnosticRuleCause(cause)
        case .mihomoUnavailable:
            "mihomo-route-unavailable"
        }
    }

    private static func diagnosticRuleCause(_ cause: RuleDecisionCause) -> String {
        switch cause {
        case .matchedRule: "matched-rule"
        case let .builtInBypass(reason): "built-in-\(reason.rawValue)"
        case .defaultDirect: "default-direct"
        }
    }

    private func observeWithoutIntercepting(_ decision: FlowTrafficDecision) -> Bool {
        // Returning false is the documented transparent-provider path for
        // preserving the original connection when a flow is not owned.
        _ = decision
        return false
    }

    private static func transparentProxyNetworkSettings() -> NETransparentProxyNetworkSettings {
        let settings = NETransparentProxyNetworkSettings(
            tunnelRemoteAddress: "127.0.0.1"
        )
        settings.includedNetworkRules = [allOutboundNetworkRule()]
        return settings
    }

    private static func allOutboundNetworkRule() -> NENetworkRule {
        if #available(macOS 15.0, *) {
            return NENetworkRule(
                remoteNetworkEndpoint: nil,
                remotePrefix: 0,
                localNetworkEndpoint: nil,
                localPrefix: 0,
                protocol: .any,
                direction: .outbound
            )
        }
        return NENetworkRule(
            __remoteNetwork: nil,
            remotePrefix: 0,
            localNetwork: nil,
            localPrefix: 0,
            protocol: .any,
            direction: .outbound
        )
    }

    private static func invalidBootstrapConfigurationError() -> Error {
        NSError(
            domain: "local.harry.myproxy.network-extension",
            code: 3,
            userInfo: [
                NSLocalizedDescriptionKey:
                    "The capture snapshot or local Mihomo SOCKS endpoint is invalid"
            ]
        )
    }

    override func handleAppMessage(
        _ messageData: Data,
        completionHandler: ((Data?) -> Void)? = nil
    ) {
        let response: ProviderControlResponse
        do {
            let request = try ProviderControlCodec.decode(messageData)
            switch request.command {
            case .status:
                response = runtime.apply(request)
            case .prepareDNS:
                let snapshot = runtime.apply(request)
                guard snapshot.accepted else {
                    response = snapshot
                    break
                }
                let rejection: String?
                if !snapshot.running {
                    rejection = "Transparent proxy is not running"
                } else if request.revision != snapshot.revision {
                    rejection = "DNS preparation revision does not match the active capture revision"
                } else if request.activationIdentifier == nil {
                    rejection = "DNS preparation is missing its activation identifier"
                } else if let payload = request.dnsProxyBootstrap,
                          let bootstrap = try? DNSProxyBootstrapConfiguration.decode(payload) {
                    if bootstrap.revision != snapshot.revision ||
                        bootstrap.activationIdentifier != request.activationIdentifier {
                        rejection = "DNS bootstrap identity does not match the preparation request"
                    } else if !DNSProxyRuntimeRegistry.shared.prepare(bootstrap) {
                        rejection = "DNS provider rejected the live bootstrap update"
                    } else {
                        rejection = nil
                    }
                } else {
                    rejection = "DNS preparation bootstrap is missing or invalid"
                }
                if let rejection {
                    response = Self.response(from: snapshot, accepted: false, message: rejection)
                    break
                }
                response = snapshot
            case .dnsStatus:
                let snapshot = runtime.apply(request)
                response = Self.response(
                    from: snapshot,
                    dnsRuntimeReport: DNSProxyRuntimeRegistry.shared.snapshot()
                )
            case .activity:
                RelayDynamicScheduler.shared.noteActivityConsumerPolled()
                let snapshot = runtime.apply(request)
                let batch = activities.batch(
                    after: request.activityCursor ?? 0,
                    limit: min(max(request.activityLimit ?? 200, 1), 500)
                )
                response = ProviderControlResponse(
                    protocolVersion: snapshot.protocolVersion,
                    accepted: snapshot.accepted,
                    provider: snapshot.provider,
                    revision: snapshot.revision,
                    running: snapshot.running,
                    captureEnabled: snapshot.captureEnabled,
                    failOpen: snapshot.failOpen,
                    message: snapshot.message,
                    activityBatch: batch,
                    dnsRuntimeReport: nil
                )
            case .activityPorts:
                RelayDynamicScheduler.shared.noteActivityConsumerPolled()
                let snapshot = runtime.apply(request)
                let portBatch = activities.portBatch(
                    after: request.activityCursor ?? 0,
                    limit: min(max(request.activityLimit ?? 200, 1), 500)
                )
                response = ProviderControlResponse(
                    protocolVersion: snapshot.protocolVersion,
                    accepted: snapshot.accepted,
                    provider: snapshot.provider,
                    revision: snapshot.revision,
                    running: snapshot.running,
                    captureEnabled: snapshot.captureEnabled,
                    failOpen: snapshot.failOpen,
                    message: snapshot.message,
                    activityBatch: nil,
                    activityPortBatch: portBatch,
                    dnsRuntimeReport: nil
                )
            case .clearActivity:
                activities.removeHistory()
                response = runtime.apply(request)
            case .quiesce:
                response = runtime.apply(request) {
                    flowDecisionCoordinator.quiesce()
                }
            case .applyConfiguration:
                let configuration = providerConfiguration(from: request)
                let prepared = NetworkExtensionFlowDecisionCoordinator.prepare(configuration: configuration)
                guard prepared.isValid else {
                    let snapshot = runtime.snapshot(
                        message: "Invalid capture snapshot or mihomo SOCKS endpoint"
                    )
                    response = ProviderControlResponse(
                        protocolVersion: ProviderControlRequest.currentProtocolVersion,
                        accepted: false,
                        provider: snapshot.provider,
                        revision: snapshot.revision,
                        running: snapshot.running,
                        captureEnabled: false,
                        failOpen: true,
                        message: snapshot.message,
                        activityBatch: nil,
                        dnsRuntimeReport: nil
                    )
                    completionHandler?(ProviderControlCodec.encode(response))
                    return
                }
                response = runtime.apply(request) {
                    flowDecisionCoordinator.install(prepared)
                }
                if response.accepted {
                    Self.prepareDNSRegistry(from: configuration, rules: prepared.rules)
                }
            }
        } catch {
            let snapshot = runtime.snapshot(message: "Invalid provider message: \(error)")
            response = ProviderControlResponse(
                protocolVersion: ProviderControlRequest.currentProtocolVersion,
                accepted: false,
                provider: snapshot.provider,
                revision: snapshot.revision,
                running: snapshot.running,
                captureEnabled: snapshot.captureEnabled,
                failOpen: snapshot.failOpen,
                message: snapshot.message,
                activityBatch: nil,
                dnsRuntimeReport: nil
            )
        }
        completionHandler?(ProviderControlCodec.encode(response))
    }

    private static func response(
        from snapshot: ProviderControlResponse,
        accepted: Bool? = nil,
        message: String? = nil,
        dnsRuntimeReport: DNSProxyRuntimeReport? = nil
    ) -> ProviderControlResponse {
        ProviderControlResponse(
            protocolVersion: snapshot.protocolVersion,
            accepted: accepted ?? snapshot.accepted,
            provider: snapshot.provider,
            revision: snapshot.revision,
            running: snapshot.running,
            captureEnabled: snapshot.captureEnabled,
            failOpen: snapshot.failOpen,
            message: message ?? snapshot.message,
            activityBatch: nil,
            dnsRuntimeReport: dnsRuntimeReport
        )
    }

    private func providerConfiguration(
        from request: ProviderControlRequest
    ) -> [String: Any] {
        var configuration: [String: Any] = [:]
        if let revision = request.revision {
            configuration[ProviderConfigurationKey.revision] = revision
        }
        if let activationIdentifier = request.activationIdentifier {
            configuration[ProviderConfigurationKey.activationIdentifier] =
                activationIdentifier.uuidString
        }
        if let dnsProxyBootstrap = request.dnsProxyBootstrap {
            configuration[ProviderConfigurationKey.dnsProxyBootstrap] = dnsProxyBootstrap
        }
        if let captureEnabled = request.captureEnabled {
            configuration[ProviderConfigurationKey.captureEnabled] = captureEnabled
        }
        if let failOpen = request.failOpen {
            configuration[ProviderConfigurationKey.failOpen] = failOpen
        }
        if let snapshot = request.captureConfigurationSnapshot {
            configuration[ProviderConfigurationKey.captureConfigurationSnapshot] = snapshot
        }
        if let catalog = request.mihomoRouteProxyCatalog {
            configuration[ProviderConfigurationKey.mihomoRouteProxyCatalog] = catalog
        }
        if let host = request.mihomoSOCKSHost {
            configuration[ProviderConfigurationKey.mihomoSOCKSHost] = host
        }
        if let port = request.mihomoSOCKSPort {
            configuration[ProviderConfigurationKey.mihomoSOCKSPort] = port
        }
        if let username = request.mihomoSOCKSUsername {
            configuration[ProviderConfigurationKey.mihomoSOCKSUsername] = username
        }
        if let password = request.mihomoSOCKSPassword {
            configuration[ProviderConfigurationKey.mihomoSOCKSPassword] = password
        }
        return configuration
    }

    private static func prepareDNSRegistry(
        from configuration: [String: Any]?,
        rules: ProviderCaptureRules
    ) {
        guard let configuration,
              let payload = data(
                  configuration[ProviderConfigurationKey.dnsProxyBootstrap]
              ),
              let bootstrap = try? DNSProxyBootstrapConfiguration.decode(payload)
        else {
            return
        }
        let snapshot = configuration[ProviderConfigurationKey.captureConfigurationSnapshot] as? Data
        DNSProxyRuntimeRegistry.shared.prepare(
            bootstrap,
            sharing: snapshot == bootstrap.encodedCaptureSnapshot ? rules : nil
        )
    }

    private static func data(_ value: Any?) -> Data? {
        switch value {
        case let value as Data: value
        case let value as NSData: value as Data
        default: nil
        }
    }

    private func markRelayConnecting(_ flowIdentifier: UUID) {
        _ = activities.update(flowIdentifier: flowIdentifier) { activity in
            activity.relayState = .connecting
            activity.payloadBytesAreMeasured = true
            activity.endedAt = nil
        }
    }

    private func recordUDPDirectRelayUnavailable(_ original: AppRoutingActivity) {
        _ = activities.update(flowIdentifier: original.flowIdentifier) { activity in
            activity.relayState = .failed
            activity.relayError = "The original UDP destination could not be converted for direct relay; traffic was left to macOS."
            activity.endedAt = Date()
        }
    }

    private func recordUDPAdmissionFailure(
        _ original: AppRoutingActivity,
        flow: NEAppProxyUDPFlow
    ) {
        let error = NSError(
            domain: "local.harry.myproxy.network-extension",
            code: 6,
            userInfo: [
                NSLocalizedDescriptionKey:
                    "App Routing reached its active UDP flow safety limit"
            ]
        )
        AppProxyFlowCompatibility.open(flow) { completionError in
            let terminalError = completionError ?? error
            flow.closeReadWithError(terminalError)
            flow.closeWriteWithError(terminalError)
        }
        guard var activity = activities.activity(for: original.flowIdentifier) else { return }
        activity.relayState = .failed
        activity.relayError = error.localizedDescription
        activity.endedAt = Date()
        activities.upsert(activity)
    }

    private func recordDirectRelayUnavailable(_ original: AppRoutingActivity) {
        guard var activity = activities.activity(for: original.flowIdentifier) else { return }
        activity.relayState = .failed
        activity.relayError = "The original TCP destination could not be converted for direct relay; traffic was left to macOS."
        activity.endedAt = Date()
        activities.upsert(activity)
    }

    private func handleUnavailableMihomoTCPRoute(
        _ flow: NEAppProxyTCPFlow,
        plan: TCPFlowInterceptionPlan
    ) -> Bool {
        switch plan.unavailableFallback {
        case .direct:
            guard let destination = plan.destination else {
                recordDirectRelayUnavailable(plan.activity)
                return false
            }
            markRelayConnecting(plan.activity.flowIdentifier)
            tcpRelays.startDirect(
                flow: flow,
                destination: destination,
                relayNote: "The configured Mihomo route has no route-specific listener; myproxy used the rule's Direct fallback.",
                activityObserver: relayObserver(for: plan.activity.flowIdentifier)
            )
            return true
        case .profileRules:
            recordDirectRelayUnavailable(plan.activity)
            return false
        case .reject:
            let error = NSError(
                domain: "local.harry.myproxy.network-extension",
                code: 4,
                userInfo: [
                    NSLocalizedDescriptionKey:
                        "The selected Mihomo route is unavailable and this rule rejects fallback"
                ]
            )
            AppProxyFlowCompatibility.open(flow) { completionError in
                let rejection = completionError ?? error
                flow.closeReadWithError(rejection)
                flow.closeWriteWithError(rejection)
            }
            guard var activity = activities.activity(for: plan.activity.flowIdentifier) else {
                return true
            }
            activity.effectiveAction = .reject
            activity.relayState = .failed
            activity.relayError = error.localizedDescription
            activity.endedAt = Date()
            activities.upsert(activity)
            return true
        }
    }

    private func relayObserver(
        for flowIdentifier: UUID
    ) -> @Sendable (AppRoutingRelaySnapshot) -> Void {
        Self.relayObserver(
            activities: activities,
            flowIdentifier: flowIdentifier
        )
    }

    private static func relayObserver(
        activities: AppRoutingActivityRing,
        flowIdentifier: UUID
    ) -> @Sendable (AppRoutingRelaySnapshot) -> Void {
        return { snapshot in
            guard let activity = activities.update(flowIdentifier: flowIdentifier, { activity in
                activity.relayState = snapshot.state
                activity.relayError = snapshot.error
                if let note = snapshot.note {
                    activity.relayNote = note
                }
                activity.uploadBytes = snapshot.uploadBytes
                activity.downloadBytes = snapshot.downloadBytes
                activity.relayLocalPort = snapshot.localPort
                if let value = snapshot.uploadDatagrams {
                    activity.uploadDatagrams = value
                }
                if let value = snapshot.downloadDatagrams {
                    activity.downloadDatagrams = value
                }
                if let value = snapshot.droppedDatagrams {
                    activity.droppedDatagrams = value
                }
                if let value = snapshot.lastPayloadAt {
                    activity.lastPayloadAt = value
                }
                if let effectiveAction = snapshot.effectiveAction {
                    activity.effectiveAction = effectiveAction
                    if effectiveAction == .direct {
                        activity.payloadBytesAreMeasured = true
                    }
                }
                switch snapshot.state {
                case .completed, .failed:
                    activity.endedAt = Date()
                case .notApplicable, .pending, .connecting, .ready, .relaying:
                    activity.endedAt = nil
                }
            }) else { return }
            if snapshot.state == .failed {
                Self.logRelayFailure(activity)
            }
            switch snapshot.state {
            case .connecting, .ready, .completed, .failed:
                Self.logRelayMetrics(activities, lifecycle: snapshot.state)
            case .notApplicable, .pending, .relaying:
                break
            }
        }
    }

    /// Ends that every healthy session produces: an idle timeout, a cancel
    /// on sleep or stop, and the app closing its side. They report `.failed`
    /// too, and would use up the budget before a real backend failure.
    private static let routineRelayEnds: (exact: Set<String>, prefixes: [String]) = {
        let exact: [Error] = [
            TCPFlowRelayError.cancelled, TCPFlowRelayError.idleTimedOut,
            DirectTCPFlowRelayError.cancelled, DirectTCPFlowRelayError.idleTimedOut,
            UDPFlowSessionError.cancelled, UDPFlowSessionError.idleTimedOut,
        ]
        let prefixes: [Error] = [
            TCPFlowRelayError.flowReadFailed(""), TCPFlowRelayError.flowWriteFailed(""),
            DirectTCPFlowRelayError.flowReadFailed(""), DirectTCPFlowRelayError.flowWriteFailed(""),
            UDPFlowSessionError.flowReadFailed(""), UDPFlowSessionError.flowWriteFailed(""),
        ]
        return (
            Set(exact.map(\.localizedDescription)),
            prefixes.map(\.localizedDescription)
        )
    }()

    /// Failures that can only be the local Mihomo SOCKS backend's. A send or
    /// receive error during or after the handshake can be a remote reset that
    /// Mihomo passed on, so it counts as the destination's.
    private static let backendFailurePrefixes: [String] = {
        let errors: [Error] = [
            TCPFlowRelayError.handshakeTimedOut,
            TCPFlowRelayError.upstreamClosedDuringHandshake,
            TCPFlowRelayError.listenerUnreachable(""),
            UDPFlowSessionError.mihomoSetupFailed(""),
        ]
        return errors.map(\.localizedDescription)
    }()

    private static func isRoutineRelayEnd(_ reason: String) -> Bool {
        routineRelayEnds.exact.contains(reason)
            || routineRelayEnds.prefixes.contains { reason.hasPrefix($0) }
    }

    /// A failed relay is otherwise visible only in the in-memory activity
    /// ring. The app label is public on purpose: a failure that cannot be
    /// tied to an app is of little use. The destination stays hashed like in
    /// `logDecision`.
    private static func logRelayFailure(_ activity: AppRoutingActivity) {
        let reason = activity.relayError ?? "unknown"
        guard !isRoutineRelayEnd(reason) else { return }
        let backend = backendFailurePrefixes.contains { reason.hasPrefix($0) }
        let kind = backend ? "backend" : "destination"
        let budget = (backend ? backendFailureLogBudget : relayFailureLogBudget).take()
        if budget.droppedBefore > 0 {
            appRoutingFlowLogger.error(
                "relay failures over the limit were not logged kind=\(kind, privacy: .public) count=\(budget.droppedBefore, privacy: .public)"
            )
        }
        guard budget.allowed else { return }
        let app = activity.source.bundleIdentifier
            ?? activity.source.signingIdentifier
            ?? activity.source.executablePath.map { URL(fileURLWithPath: $0).lastPathComponent }
            ?? "unknown"
        let destination = activity.destination.hostname
            ?? activity.destination.ipAddress
            ?? "unknown"
        let disposition = diagnosticDisposition(activity.effectiveAction)
        let transport = activity.transportProtocol.rawValue
        appRoutingFlowLogger.error(
            "relay failed kind=\(kind, privacy: .public) protocol=\(transport, privacy: .public) app=\(app, privacy: .public) disposition=\(disposition, privacy: .public) destination=\(destination, privacy: .private(mask: .hash)) port=\(activity.destination.port, privacy: .public) error=\(reason, privacy: .public)"
        )
    }

    private static let relayMetrics = Dictionary(uniqueKeysWithValues: AppRoutingRelayState.allCases.map {
        ($0, AppLog.RelayCounter(.debug, "NetworkExtension.Relays"))
    })

    private static func logRelayMetrics(
        _ activities: AppRoutingActivityRing,
        lifecycle: AppRoutingRelayState
    ) {
        guard AppLog.isDebugEnabled else { return }
        relayMetrics[lifecycle]?.record { [weak activities] _ in
            guard let activities else { return "lifecycle=\(lifecycle.rawValue) snapshot=unavailable" }
            let counts = activities.activeSourceCounts()
            let distribution = counts.sorted { $0.key < $1.key }
                .map { "\($0.key)=\($0.value)" }
                .joined(separator: ",")
            let active = counts.values.reduce(0, +)
            return "lifecycle=\(lifecycle.rawValue) active=\(active) by_app=\(distribution.isEmpty ? "none" : distribution)"
        }
    }

    override func sleep(completionHandler: @escaping () -> Void) {
        lifecycleLogger.notice(
            "transparent proxy sleep active=\(self.activities.activeCount, privacy: .public)"
        )
        tcpRelays.cancelAll()
        udpSessions.cancelAll()
        completionHandler()
    }

    override func wake() {
        lifecycleLogger.notice("transparent proxy wake")
        // Configuration remains revisioned and quiesced by the host when the
        // backend is unavailable. Nothing needs to be reasserted in the shell.
    }
}

private final class ProxyStartCompletion: @unchecked Sendable {
    private let completion: (Error?) -> Void

    init(_ completion: @escaping (Error?) -> Void) {
        self.completion = completion
    }

    func call(_ error: Error?) {
        completion(error)
    }
}

@available(macOS 15.0, *)
extension TransparentProxyProvider: NEAppProxyUDPFlowHandling {
    func handleNewUDPFlow(
        _ flow: NEAppProxyUDPFlow,
        initialRemoteFlowEndpoint remoteEndpoint: Network.NWEndpoint
    ) -> Bool {
        guard InitialFlowOwnershipPolicy.shouldEvaluateUDP(flow.metaData) else { return false }

        let parentFlowIdentifier = UUID()
        let plan = flowDecisionCoordinator.planUDPFlow(
            flow,
            initialRemoteEndpoint: remoteEndpoint,
            parentFlowIdentifier: parentFlowIdentifier
        )
        return handleUDPFlow(
            flow,
            plan: plan,
            parentFlowIdentifier: parentFlowIdentifier
        )
    }
}
