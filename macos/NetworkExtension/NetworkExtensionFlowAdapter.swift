import Foundation
import MyproxyNetworkShared
import Network
import NetworkExtension
import Security

enum InitialFlowOwnershipPolicy {
    private nonisolated(unsafe) static let tailscaleRequirement: SecRequirement? = {
        let expression = #"anchor apple generic and identifier "io.tailscale.ipn.macsys.network-extension" and certificate leaf[subject.OU] = "W5364U7YZB""#
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString(expression as CFString, [], &requirement) == errSecSuccess else {
            return nil
        }
        return requirement
    }()

    private final class TailscaleAuditCache: @unchecked Sendable {
        static let shared = TailscaleAuditCache()
        private let lock = NSLock()
        private var cache: [SourceAppAuditToken: Bool] = [:]
        private var order: [SourceAppAuditToken] = []
        private let capacity = 32

        func lookup(_ token: SourceAppAuditToken) -> Bool? {
            lock.lock()
            defer { lock.unlock() }
            return cache[token]
        }

        func store(_ token: SourceAppAuditToken, shouldEvaluate: Bool) {
            lock.lock()
            defer { lock.unlock() }
            if cache[token] != nil {
                cache[token] = shouldEvaluate
                return
            }
            if order.count >= capacity {
                let oldest = order.removeFirst()
                cache.removeValue(forKey: oldest)
            }
            order.append(token)
            cache[token] = shouldEvaluate
        }
    }

    static func shouldEvaluate(metadataSigningIdentifier: String) -> Bool {
        !TrustedMyproxyComponentPolicy().contains(
            metadataSigningIdentifier: metadataSigningIdentifier
        )
    }

    static func shouldEvaluateUDP(_ metadata: NEFlowMetaData) -> Bool {
        let identifier = metadata.sourceAppSigningIdentifier
        guard shouldEvaluate(metadataSigningIdentifier: identifier) else { return false }
        guard identifier == "io.tailscale.ipn.macsys.network-extension",
              let audit = metadata.sourceAppAuditToken else { return true }
        let token = try? SourceAppAuditToken(audit)
        if let token, let cached = TailscaleAuditCache.shared.lookup(token) {
            return cached
        }
        guard let requirement = tailscaleRequirement else { return true }
        let attributes = [kSecGuestAttributeAudit: audit as CFData] as CFDictionary
        var code: SecCode?
        guard SecCodeCopyGuestWithAttributes(nil, attributes, [], &code) == errSecSuccess,
              let code else { return true }
        // Keep the tunnel's shared discovery and relay socket native in every routing mode.
        let evaluate = SecCodeCheckValidity(code, [], requirement) != errSecSuccess
        if let token {
            TailscaleAuditCache.shared.store(token, shouldEvaluate: evaluate)
        }
        return evaluate
    }

    /// Returning `false` from an NE transparent provider preserves the original
    /// application connection. Direct must therefore never be owned merely for
    /// byte accounting; doing so adds a second socket and a user-space relay to
    /// traffic that explicitly requested the native network path.
    static func owns(_ disposition: FlowTrafficDisposition) -> Bool {
        switch disposition {
        case .direct, .failOpen:
            false
        case .reject, .mihomo:
            true
        }
    }
}

enum MihomoRouteAvailabilityPolicy {
    /// Availability is route-specific. Treating one live listener (normally
    /// Profile Rules) as proof that every group/global listener exists can turn
    /// a requested Direct fallback into an unnecessary owned relay.
    static func resolve(
        _ decision: FlowTrafficDecision,
        availableRoutes: Set<MihomoRoute>,
        rulesByIdentifier: [String: CaptureRule]
    ) -> FlowTrafficDecision {
        guard case let .mihomo(route) = decision.disposition,
              !availableRoutes.contains(route),
              case let .rule(cause) = decision.reason else {
            return decision
        }
        let requestedFallback: UnavailableFallback
        if case let .matchedRule(identifier) = cause,
           let rule = rulesByIdentifier[identifier] {
            requestedFallback = rule.unavailableFallback
        } else {
            requestedFallback = .direct
        }
        if requestedFallback != .reject,
           route != .profileRules,
           availableRoutes.contains(.profileRules) {
            return FlowTrafficDecision(
                disposition: .mihomo(.profileRules),
                reason: .mihomoUnavailable(rule: cause, fallback: .profileRules),
                ruleEvidence: decision.ruleEvidence
            )
        }
        let disposition: FlowTrafficDisposition = switch requestedFallback {
        case .direct, .profileRules: .direct
        case .reject: .reject
        }
        return FlowTrafficDecision(
            disposition: disposition,
            reason: .mihomoUnavailable(rule: cause, fallback: requestedFallback),
            ruleEvidence: decision.ruleEvidence
        )
    }
}

final class NetworkExtensionFlowDecisionCoordinator: @unchecked Sendable {
    struct State: Sendable {
        fileprivate var revision: UInt64 = 0
        fileprivate var captureEnabled = false
        fileprivate var preparedConfiguration = PreparedCaptureConfiguration(
            .failOpen(.missingEncodedSnapshot)
        )
        fileprivate var mihomoSOCKSConfigurations: [MihomoRoute: ProviderSOCKSConfiguration] = [:]
        fileprivate var availableMihomoRoutes: Set<MihomoRoute> = []
        fileprivate var rulesByIdentifier: [String: CaptureRule] = [:]

        var isValid: Bool {
            !captureEnabled || (preparedConfiguration.loadResult.snapshot != nil
                && mihomoSOCKSConfigurations[.profileRules] != nil)
        }
    }

    private let lock = NSLock()
    private let identityResolver = ProcessIdentityResolver()
    private let identityCache = ProcessIdentityResolutionCache(capacity: 512)
    private let trustedComponentPolicy = TrustedMyproxyComponentPolicy()
    private let contextBuilder = FlowContextBuilder()
    private let decisionAdapter = FlowTrafficDecisionAdapter()
    private var state = State()

    static func prepare(configuration: [String: Any]?) -> State {
        let captureEnabled = Self.bool(
            configuration?[ProviderConfigurationKey.captureEnabled]
        ) ?? false
        let encodedSnapshot = configuration?[
            ProviderConfigurationKey.captureConfigurationSnapshot
        ] as? Data
        let loadResult = CaptureConfigurationSnapshotLoader().load(encodedSnapshot)
        // Compile destination indexes once per provider configuration load,
        // never once per intercepted connection.
        let preparedConfiguration = PreparedCaptureConfiguration(loadResult)

        var state = State()
        state.revision = Self.uint64(configuration?[ProviderConfigurationKey.revision]) ?? 0
        state.captureEnabled = captureEnabled
        state.preparedConfiguration = preparedConfiguration
        let routeCatalog = ProviderSOCKSConfiguration.routeCatalog(
            providerConfiguration: configuration
        ) ?? [:]
        state.mihomoSOCKSConfigurations = routeCatalog
        state.availableMihomoRoutes = Set(routeCatalog.keys)
        state.rulesByIdentifier = Dictionary(
            uniqueKeysWithValues: loadResult.snapshot?.rules.map { ($0.id, $0) } ?? []
        )
        return state
    }

    /// Keep destruction of the previous indexes outside the flow admission lock.
    @discardableResult
    func install(_ prepared: State) -> State {
        lock.lock()
        let previous = state
        state = prepared
        lock.unlock()
        return previous
    }

    @discardableResult
    func reset() -> State {
        install(State())
    }

    func quiesce() {
        lock.lock()
        state.captureEnabled = false
        lock.unlock()
    }

    func trimForMemoryPressure(level: RelayPressureLevel) {
        let cap: Int
        switch level {
        case .normal: cap = 512
        case .elevated: cap = 128
        case .critical: cap = 32
        }
        identityCache.trimForMemoryPressure(maximumIdentities: cap)
    }

    func planTCPFlow(_ flow: NEAppProxyTCPFlow) -> TCPFlowInterceptionPlan {
        let endpoint: FlowRemoteEndpoint
        if #available(macOS 15.0, *) {
            guard let converted = Self.endpoint(flow.remoteFlowEndpoint) else {
                return TCPFlowInterceptionPlan(
                    decision: failOpen(.unsupportedRemoteEndpoint),
                    destination: nil,
                    mihomoDestination: nil,
                    proxy: nil,
                    unavailableFallback: .direct,
                    activity: fallbackActivity(
                        flow: flow,
                        endpoint: nil,
                        transportProtocol: .tcp,
                        failure: .unsupportedRemoteEndpoint
                    )
                )
            }
            endpoint = converted
        } else {
            guard let converted = Self.legacyEndpoint(flow.__remoteEndpoint) else {
                return TCPFlowInterceptionPlan(
                    decision: failOpen(.unsupportedRemoteEndpoint),
                    destination: nil,
                    mihomoDestination: nil,
                    proxy: nil,
                    unavailableFallback: .direct,
                    activity: fallbackActivity(
                        flow: flow,
                        endpoint: nil,
                        transportProtocol: .tcp,
                        failure: .unsupportedRemoteEndpoint
                    )
                )
            }
            endpoint = converted
        }
        let currentState = snapshotState()
        let outcome = decide(
            flow: flow,
            endpoint: endpoint,
            transportProtocol: .tcp,
            state: currentState
        )
        let routePlan = try? ProviderSOCKSConfiguration.flowPlan(
            for: outcome.decision,
            endpoint: endpoint,
            preferredHostname: outcome.destinationHostname,
            routeCatalog: currentState.mihomoSOCKSConfigurations
        )
        return TCPFlowInterceptionPlan(
            decision: outcome.decision,
            destination: routePlan?.destinations.original,
            mihomoDestination: routePlan.map {
                DNSProxyUpstreamResolver.relayDestination(
                    for: $0.destinations.mihomo,
                    resolvers: [$0.destinations.original]
                )
            },
            proxy: routePlan?.proxy,
            unavailableFallback: unavailableFallbackRequested(
                by: outcome.decision,
                rulesByIdentifier: currentState.rulesByIdentifier
            ),
            activity: outcome.activity
        )
    }

    func decideTCPFlow(_ flow: NEAppProxyTCPFlow) -> FlowTrafficDecision {
        planTCPFlow(flow).decision
    }

    func isTrustedMyproxyComponent(_ flow: NEAppProxyFlow) -> Bool {
        if trustedComponentPolicy.contains(
            metadataSigningIdentifier: flow.metaData.sourceAppSigningIdentifier
        ) {
            return true
        }
        guard let auditToken = flow.metaData.sourceAppAuditToken else { return false }
        return trustedComponentPolicy.contains(
            identityCache.resolve(
                sourceAppAuditToken: auditToken,
                using: identityResolver
            )
        )
    }

    /// Whether this app's connections to `hostname` pass to macOS unrelayed by
    /// an app-only rule, so its lookup must return a real address rather than a
    /// Mihomo fake-ip. A hostname DIRECT rule does not count: an app that
    /// connects by address would lose the hostname, while a fake-ip lets Mihomo
    /// restore it and apply the same rule. The port is unknown at lookup time;
    /// host capture rules carry no port ranges.
    func passesNatively(_ flow: NEAppProxyFlow, hostname: String) -> Bool {
        // Fast O(1) short-circuit: when capture is enabled with a valid loaded
        // configuration that has no enabled unconstrained (app-only) DIRECT rule,
        // and hostname is pure ASCII and non-empty after stripping ASCII whitespace
        // and an outer `[...]` pair (matching `FlowContextBuilder.makeDestination`),
        // `passesNatively` is guaranteed to return false.
        let utf8 = hostname.utf8
        var isASCII = true
        for b in utf8 where b >= 0x80 {
            isASCII = false
            break
        }
        if isASCII {
            var start = utf8.startIndex
            var end = utf8.endIndex
            while start < end {
                let b = utf8[start]
                if b == 0x20 || (b >= 0x09 && b <= 0x0D) { utf8.formIndex(after: &start) } else { break }
            }
            while end > start {
                let prev = utf8.index(before: end)
                let b = utf8[prev]
                if b == 0x20 || (b >= 0x09 && b <= 0x0D) { end = prev } else { break }
            }
            if start < end && utf8[start] == 0x5B { // '['
                let last = utf8.index(before: end)
                if last > start && utf8[last] == 0x5D { // ']'
                    utf8.formIndex(after: &start)
                    end = last
                }
            }
            if start < end {
                lock.lock()
                let fastFalse = state.captureEnabled
                    && state.preparedConfiguration.loadResult.snapshot != nil
                    && !state.preparedConfiguration.hasEnabledUnconstrainedDirectRule
                lock.unlock()
                if fastFalse {
                    return false
                }
            }
        }
        let currentState = snapshotState()
        let decision = decideDecisionOnly(
            flow: flow,
            endpoint: FlowRemoteEndpoint(host: hostname, port: "443"),
            transportProtocol: .tcp,
            state: currentState,
            remoteHostname: hostname
        )
        switch (decision.disposition, decision.reason) {
        case (.failOpen, _):
            return true
        case let (.direct, .rule(.matchedRule(identifier))):
            return currentState.rulesByIdentifier[identifier]?.destinations.isEmpty == true
        default:
            return false
        }
    }

    @available(macOS 15.0, *)
    func planUDPFlow(
        _ flow: NEAppProxyUDPFlow,
        initialRemoteEndpoint: Network.NWEndpoint,
        parentFlowIdentifier: UUID? = nil
    ) -> UDPFlowInterceptionPlan {
        guard let endpoint = Self.endpoint(initialRemoteEndpoint) else {
            return UDPFlowInterceptionPlan(
                decision: failOpen(.unsupportedRemoteEndpoint),
                initialDestination: nil,
                mihomoDestination: nil,
                proxy: nil,
                unavailableFallback: .direct,
                activity: fallbackActivity(
                    flow: flow,
                    endpoint: nil,
                    transportProtocol: .udp,
                    failure: .unsupportedRemoteEndpoint
                ),
                parentFlowIdentifier: parentFlowIdentifier
            )
        }
        return planUDPFlow(
            flow: flow,
            endpoint: endpoint,
            state: snapshotState(),
            parentFlowIdentifier: parentFlowIdentifier
        )
    }

    @available(macOS 15.0, *)
    func decideUDPFlow(
        _ flow: NEAppProxyUDPFlow,
        initialRemoteEndpoint: Network.NWEndpoint
    ) -> FlowTrafficDecision {
        planUDPFlow(flow, initialRemoteEndpoint: initialRemoteEndpoint).decision
    }

    @available(macOS, introduced: 14.0, obsoleted: 15.0)
    func planLegacyUDPFlow(
        _ flow: NEAppProxyUDPFlow,
        initialRemoteEndpoint: NetworkExtension.__NWEndpoint,
        parentFlowIdentifier: UUID? = nil
    ) -> UDPFlowInterceptionPlan {
        guard let endpoint = Self.legacyEndpoint(initialRemoteEndpoint) else {
            return UDPFlowInterceptionPlan(
                decision: failOpen(.unsupportedRemoteEndpoint),
                initialDestination: nil,
                mihomoDestination: nil,
                proxy: nil,
                unavailableFallback: .direct,
                activity: fallbackActivity(
                    flow: flow,
                    endpoint: nil,
                    transportProtocol: .udp,
                    failure: .unsupportedRemoteEndpoint
                ),
                parentFlowIdentifier: parentFlowIdentifier
            )
        }
        return planUDPFlow(
            flow: flow,
            endpoint: endpoint,
            state: snapshotState(),
            parentFlowIdentifier: parentFlowIdentifier
        )
    }

    /// Re-evaluates one destination of an already-owned UDP flow. A UDP socket
    /// may send datagrams to several endpoints, so the initial flow decision is
    /// not a safe substitute for a per-destination rule decision.
    func planUDPDatagram(
        _ flow: NEAppProxyUDPFlow,
        destination: SOCKS5Endpoint,
        parentFlowIdentifier: UUID
    ) -> UDPFlowInterceptionPlan {
        let endpoint = FlowRemoteEndpoint(
            host: destination.address.ipAddress?.presentation
                ?? destination.address.domain
                ?? "",
            port: destination.port
        )
        return planUDPFlow(
            flow: flow,
            endpoint: endpoint,
            state: snapshotState(),
            parentFlowIdentifier: parentFlowIdentifier,
            // An NE UDP flow's remoteHostname describes its initial target and
            // must not leak into later per-datagram destination decisions.
            remoteHostname: ""
        )
    }

    func currentRevision() -> UInt64 {
        lock.lock()
        let rev = state.revision
        lock.unlock()
        return rev
    }

    @available(macOS, introduced: 14.0, obsoleted: 15.0)
    func decideLegacyUDPFlow(
        _ flow: NEAppProxyUDPFlow,
        initialRemoteEndpoint: NetworkExtension.__NWEndpoint
    ) -> FlowTrafficDecision {
        planLegacyUDPFlow(flow, initialRemoteEndpoint: initialRemoteEndpoint).decision
    }

    func failOpen(_ failure: FlowContextConversionFailure) -> FlowTrafficDecision {
        let currentState = snapshotState()
        return decisionAdapter.decide(
            preparedConfiguration: currentState.preparedConfiguration,
            context: .failOpen(failure),
            captureEnabled: currentState.captureEnabled,
            mihomoAvailable: false
        )
    }

    private func decideDecisionOnly(
        flow: NEAppProxyFlow,
        endpoint: FlowRemoteEndpoint,
        transportProtocol: TransportProtocol,
        state currentState: State,
        remoteHostname: String? = nil
    ) -> FlowTrafficDecision {
        let metadata = flow.metaData
        let applicationMetadata = FlowApplicationMetadata(
            sourceAppAuditToken: metadata.sourceAppAuditToken,
            sourceAppUniqueIdentifier: metadata.sourceAppUniqueIdentifier,
            sourceAppSigningIdentifier: metadata.sourceAppSigningIdentifier
        )
        let identityResolution: ProcessIdentityResolution
        if let auditTokenData = applicationMetadata.sourceAppAuditToken {
            identityResolution = identityCache.resolve(
                sourceAppAuditToken: auditTokenData,
                using: identityResolver
            )
        } else {
            identityResolution = .unavailable(.invalidAuditTokenLength(expected: 32, actual: 0))
        }
        let isTrustedMyproxyComponent = trustedComponentPolicy.contains(identityResolution)
            || trustedComponentPolicy.contains(
                metadataSigningIdentifier: applicationMetadata.sourceAppSigningIdentifier
            )
        let context = contextBuilder.resolve(
            endpoint: endpoint,
            remoteHostname: remoteHostname ?? flow.remoteHostname,
            metadata: applicationMetadata,
            identityResolution: identityResolution,
            transportProtocol: transportProtocol,
            isTrustedMyproxyComponent: isTrustedMyproxyComponent
        )
        let preliminaryDecision = decisionAdapter.decide(
            preparedConfiguration: currentState.preparedConfiguration,
            context: context,
            captureEnabled: currentState.captureEnabled,
            mihomoAvailable: !currentState.mihomoSOCKSConfigurations.isEmpty
        )
        return MihomoRouteAvailabilityPolicy.resolve(
            preliminaryDecision,
            availableRoutes: currentState.availableMihomoRoutes,
            rulesByIdentifier: currentState.rulesByIdentifier
        )
    }

    private func decide(
        flow: NEAppProxyFlow,
        endpoint: FlowRemoteEndpoint,
        transportProtocol: TransportProtocol,
        state currentState: State,
        remoteHostname: String? = nil,
        activityFlowIdentifier: UUID? = nil,
        parentFlowIdentifier: UUID? = nil
    ) -> FlowDecisionOutcome {
        let metadata = flow.metaData
        let applicationMetadata = FlowApplicationMetadata(
            sourceAppAuditToken: metadata.sourceAppAuditToken,
            sourceAppUniqueIdentifier: metadata.sourceAppUniqueIdentifier,
            sourceAppSigningIdentifier: metadata.sourceAppSigningIdentifier
        )
        let identityResolution: ProcessIdentityResolution
        if let auditTokenData = applicationMetadata.sourceAppAuditToken {
            identityResolution = identityCache.resolve(
                sourceAppAuditToken: auditTokenData,
                using: identityResolver
            )
        } else {
            identityResolution = .unavailable(.invalidAuditTokenLength(expected: 32, actual: 0))
        }
        let isTrustedMyproxyComponent = trustedComponentPolicy.contains(identityResolution)
            || trustedComponentPolicy.contains(
                metadataSigningIdentifier: applicationMetadata.sourceAppSigningIdentifier
            )
        let context = contextBuilder.resolve(
            endpoint: endpoint,
            remoteHostname: remoteHostname ?? flow.remoteHostname,
            metadata: applicationMetadata,
            identityResolution: identityResolution,
            transportProtocol: transportProtocol,
            isTrustedMyproxyComponent: isTrustedMyproxyComponent
        )
        let preliminaryDecision = decisionAdapter.decide(
            preparedConfiguration: currentState.preparedConfiguration,
            context: context,
            captureEnabled: currentState.captureEnabled,
            mihomoAvailable: !currentState.mihomoSOCKSConfigurations.isEmpty
        )
        let decision = MihomoRouteAvailabilityPolicy.resolve(
            preliminaryDecision,
            availableRoutes: currentState.availableMihomoRoutes,
            rulesByIdentifier: currentState.rulesByIdentifier
        )
        return FlowDecisionOutcome(
            decision: decision,
            destinationHostname: context.context?.destination.hostname,
            activity: makeActivity(
                flow: flow,
                endpoint: endpoint,
                transportProtocol: transportProtocol,
                context: context,
                identityResolution: identityResolution,
                decision: decision,
                state: currentState,
                flowIdentifier: activityFlowIdentifier,
                parentFlowIdentifier: parentFlowIdentifier
            )
        )
    }

    private func planUDPFlow(
        flow: NEAppProxyUDPFlow,
        endpoint: FlowRemoteEndpoint,
        state currentState: State,
        parentFlowIdentifier: UUID? = nil,
        remoteHostname: String? = nil
    ) -> UDPFlowInterceptionPlan {
        let outcome = decide(
            flow: flow,
            endpoint: endpoint,
            transportProtocol: .udp,
            state: currentState,
            remoteHostname: remoteHostname,
            parentFlowIdentifier: parentFlowIdentifier
        )
        let routePlan: ProviderSOCKSFlowPlan?
        if case .reject = outcome.decision.disposition,
           let destinations = try? ProviderSOCKSConfiguration.destinations(
               for: endpoint,
               preferredHostname: outcome.destinationHostname
           ) {
            routePlan = ProviderSOCKSFlowPlan(
                destinations: destinations,
                proxy: nil
            )
        } else {
            routePlan = try? ProviderSOCKSConfiguration.flowPlan(
                for: outcome.decision,
                endpoint: endpoint,
                preferredHostname: outcome.destinationHostname,
                routeCatalog: currentState.mihomoSOCKSConfigurations
            )
        }
        return UDPFlowInterceptionPlan(
            decision: outcome.decision,
            initialDestination: routePlan?.destinations.original,
            mihomoDestination: routePlan.map {
                DNSProxyUpstreamResolver.relayDestination(
                    for: $0.destinations.mihomo,
                    resolvers: [$0.destinations.original]
                )
            },
            proxy: routePlan?.proxy,
            unavailableFallback: unavailableFallbackRequested(
                by: outcome.decision,
                rulesByIdentifier: currentState.rulesByIdentifier
            ),
            activity: outcome.activity
        )
    }

    private func makeActivity(
        flow: NEAppProxyFlow,
        endpoint: FlowRemoteEndpoint,
        transportProtocol: TransportProtocol,
        context: FlowContextResolution,
        identityResolution: ProcessIdentityResolution,
        decision: FlowTrafficDecision,
        state: State,
        flowIdentifier: UUID? = nil,
        parentFlowIdentifier: UUID? = nil
    ) -> AppRoutingActivity {
        let resolvedContext = context.context
        let identity = identityResolution.identity
        let signing: SignedCodeIdentity?
        if case let .signed(value) = identity?.codeSigning {
            signing = value
        } else {
            signing = nil
        }
        let source = resolvedContext?.source
        let resolvedDestination = resolvedContext?.destination
        let ipAddressPresentation: String?
        if let resolvedIP = resolvedDestination?.ipAddress {
            ipAddressPresentation = resolvedIP.presentation
        } else {
            var host = endpoint.host.trimmingCharacters(in: .whitespacesAndNewlines)
            if host.hasPrefix("["), host.hasSuffix("]") {
                host.removeFirst()
                host.removeLast()
            }
            ipAddressPresentation = IPAddress.parse(host)?.presentation
        }
        let configuredAction = actionRequested(
            by: decision,
            rulesByIdentifier: state.rulesByIdentifier
        )
        let terminal: Bool = switch decision.disposition {
        case .mihomo: false
        case .direct, .reject, .failOpen: true
        }
        let now = Date()

        return AppRoutingActivity(
            flowIdentifier: flowIdentifier ?? UUID(),
            parentFlowIdentifier: parentFlowIdentifier,
            configurationRevision: state.revision,
            startedAt: now,
            endedAt: terminal ? now : nil,
            source: AppRoutingActivitySource(
                processIdentifier: source?.processIdentifier ?? identity?.processIdentifier ?? 0,
                processStartTime: source?.processStartTime ?? identity?.processStartTime,
                userIdentifier: source?.userID ?? identity?.effectiveUserID ?? 0,
                executablePath: source?.executablePath ?? identity?.executablePath,
                bundleIdentifier: source?.bundleIdentifier ?? signing?.securedBundleIdentifier,
                signingIdentifier: source?.signingIdentifier ?? signing?.signingIdentifier,
                teamIdentifier: source?.teamIdentifier ?? signing?.teamIdentifier
            ),
            destination: AppRoutingActivityDestination(
                hostname: resolvedDestination?.hostname ?? flow.remoteHostname,
                ipAddress: ipAddressPresentation,
                port: resolvedDestination?.port ?? UInt16(endpoint.port) ?? 0
            ),
            transportProtocol: transportProtocol,
            decision: decision,
            configuredAction: configuredAction,
            effectiveAction: decision.disposition,
            relayState: terminal ? .notApplicable : .pending
        )
    }

    private func fallbackActivity(
        flow: NEAppProxyFlow,
        endpoint: FlowRemoteEndpoint?,
        transportProtocol: TransportProtocol,
        failure: FlowContextConversionFailure
    ) -> AppRoutingActivity {
        let currentState = snapshotState()
        let decision = failOpen(failure)
        let metadata = flow.metaData
        return AppRoutingActivity(
            configurationRevision: currentState.revision,
            startedAt: Date(),
            endedAt: Date(),
            source: AppRoutingActivitySource(
                processIdentifier: 0,
                userIdentifier: 0,
                signingIdentifier: metadata.sourceAppSigningIdentifier
            ),
            destination: AppRoutingActivityDestination(
                hostname: flow.remoteHostname,
                ipAddress: endpoint?.host,
                port: endpoint.flatMap { UInt16($0.port) } ?? 0
            ),
            transportProtocol: transportProtocol,
            decision: decision,
            configuredAction: .direct,
            effectiveAction: .failOpen,
            relayState: .notApplicable,
            relayError: failure.description
        )
    }

    private func actionRequested(
        by decision: FlowTrafficDecision,
        rulesByIdentifier: [String: CaptureRule]
    ) -> CaptureAction {
        let cause: RuleDecisionCause?
        switch decision.reason {
        case let .rule(value):
            cause = value
        case let .mihomoUnavailable(rule, _):
            cause = rule
        case .captureDisabled, .configurationUnavailable, .contextUnavailable:
            cause = nil
        }
        if case let .matchedRule(identifier) = cause,
           let rule = rulesByIdentifier[identifier] {
            return rule.action
        }
        return switch decision.disposition {
        case .reject: .reject
        case let .mihomo(route): .mihomo(route)
        case .direct, .failOpen: .direct
        }
    }

    private func unavailableFallbackRequested(
        by decision: FlowTrafficDecision,
        rulesByIdentifier: [String: CaptureRule]
    ) -> UnavailableFallback {
        let cause: RuleDecisionCause?
        switch decision.reason {
        case let .rule(value):
            cause = value
        case let .mihomoUnavailable(rule, fallback):
            if case .matchedRule = rule {
                return fallback
            }
            cause = rule
        case .captureDisabled, .configurationUnavailable, .contextUnavailable:
            cause = nil
        }
        if case let .matchedRule(identifier) = cause,
           let rule = rulesByIdentifier[identifier] {
            return rule.unavailableFallback
        }
        return .direct
    }

    private func snapshotState() -> State {
        lock.lock()
        defer { lock.unlock() }
        return state
    }

    @available(macOS 15.0, *)
    private static func endpoint(_ endpoint: Network.NWEndpoint) -> FlowRemoteEndpoint? {
        guard case let .hostPort(host, port) = endpoint else { return nil }
        return FlowRemoteEndpoint(host: host.debugDescription, port: port.rawValue)
    }

    @available(macOS, introduced: 14.0, obsoleted: 15.0)
    private static func legacyEndpoint(
        _ endpoint: NetworkExtension.__NWEndpoint
    ) -> FlowRemoteEndpoint? {
        // Swift 6 hides the deprecated NWHostEndpoint wrapper. KVC keeps the
        // macOS 14 compatibility path isolated without importing deprecated
        // members into the strict-concurrency build.
        let object = endpoint as NSObject
        guard object.isKind(of: NetworkExtension.__NWHostEndpoint.self),
              let host = object.value(forKey: "hostname") as? String,
              let port = object.value(forKey: "port") as? String
        else {
            return nil
        }
        return FlowRemoteEndpoint(host: host, port: port)
    }

    private static func bool(_ value: Any?) -> Bool? {
        switch value {
        case let value as Bool: value
        case let value as NSNumber: value.boolValue
        case let value as String:
            switch value.lowercased() {
            case "true", "yes", "1": true
            case "false", "no", "0": false
            default: nil
            }
        default: nil
        }
    }

    private static func uint64(_ value: Any?) -> UInt64? {
        switch value {
        case let value as UInt64: value
        case let value as Int where value >= 0: UInt64(value)
        case let value as NSNumber where value.int64Value >= 0: value.uint64Value
        case let value as String: UInt64(value)
        default: nil
        }
    }
}

private struct FlowDecisionOutcome: Sendable {
    let decision: FlowTrafficDecision
    let destinationHostname: String?
    let activity: AppRoutingActivity
}

struct TCPFlowInterceptionPlan: Sendable {
    let decision: FlowTrafficDecision
    /// Original macOS endpoint, retained for Direct and unavailable fallback.
    let destination: SOCKS5Endpoint?
    /// Hostname-preserving SOCKS target used only for Mihomo relay.
    let mihomoDestination: SOCKS5Endpoint?
    let proxy: ProviderSOCKSConfiguration?
    let unavailableFallback: UnavailableFallback
    let activity: AppRoutingActivity
}

struct UDPFlowInterceptionPlan: Sendable {
    let decision: FlowTrafficDecision
    /// Original datagram endpoint, retained as the conversation key and for Direct.
    let initialDestination: SOCKS5Endpoint?
    /// Hostname-preserving SOCKS target used only for Mihomo relay.
    let mihomoDestination: SOCKS5Endpoint?
    /// Target a Direct or unavailable-fallback relay dials when it differs from
    /// the original endpoint. The DNS provider sets this when macOS reports the
    /// queried name instead of the resolver the flow actually addresses.
    let directDestination: SOCKS5Endpoint?
    let proxy: ProviderSOCKSConfiguration?
    let unavailableFallback: UnavailableFallback
    let activity: AppRoutingActivity
    let parentFlowIdentifier: UUID?

    init(
        decision: FlowTrafficDecision,
        initialDestination: SOCKS5Endpoint?,
        mihomoDestination: SOCKS5Endpoint?,
        directDestination: SOCKS5Endpoint? = nil,
        proxy: ProviderSOCKSConfiguration?,
        unavailableFallback: UnavailableFallback,
        activity: AppRoutingActivity,
        parentFlowIdentifier: UUID? = nil
    ) {
        self.decision = decision
        self.initialDestination = initialDestination
        self.mihomoDestination = mihomoDestination
        self.directDestination = directDestination
        self.proxy = proxy
        self.unavailableFallback = unavailableFallback
        self.activity = activity
        self.parentFlowIdentifier = parentFlowIdentifier ?? activity.parentFlowIdentifier
    }
}
