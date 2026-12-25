import MyproxyNetworkShared
@preconcurrency import Darwin
@preconcurrency import Foundation
@preconcurrency import NetworkExtension

enum SystemDNSProbe: Sendable, Equatable {
    case intercepted
    case clear
    case unproven
}

/// Owns myproxy's system DNS proxy configuration. NEDNSProxyManager has no
/// start method: saving an enabled provider configuration activates it, and
/// removing that configuration restores the resolver managed by macOS.
actor AppleDNSProxyManager {
    private let providerBundleIdentifier: String
    private var manager: NEDNSProxyManager?

    init(
        providerBundleIdentifier: String = MyproxyNetworkExtensionIdentifiers.systemExtension
    ) {
        self.providerBundleIdentifier = providerBundleIdentifier
    }

    func configureAndEnable(_ bootstrap: Data) async throws {
        let manager = NEDNSProxyManager.shared()
        try await load(manager, operation: .configureDNSProxy)
        try Task.checkCancellation()
        let providerProtocol = NEDNSProxyProviderProtocol()
        providerProtocol.providerBundleIdentifier = providerBundleIdentifier
        providerProtocol.providerConfiguration = [
            ProviderConfigurationKey.dnsProxyBootstrap: bootstrap
        ]
        manager.providerProtocol = providerProtocol
        manager.localizedDescription = MyproxyNetworkExtensionIdentifiers.localizedDescription
        manager.isEnabled = true
        do {
            try await save(manager, operation: .configureDNSProxy)
        } catch {
            manager.isEnabled = false
            if !isPreferenceTimeout(error) {
                try? await save(manager, operation: .configureDNSProxy)
            }
            throw NetworkExtensionControlFailure(
                operation: .configureDNSProxy,
                underlying: error
            )
        }
        self.manager = manager
    }

    /// `getaddrinfo` is the path NEDNSProxy actually intercepts. Each attempt
    /// uses a fresh name so mDNSResponder cannot deduplicate it onto an earlier
    /// stuck question.
    func proveSystemResolver(while isCurrent: @Sendable () -> Bool) async -> SystemDNSProbe {
        var sawClear = false
        for attempt in 0..<4 {
            if attempt > 0 {
                try? await Task.sleep(for: .milliseconds(400))
            }
            guard isCurrent() else { return .unproven }
            switch await probeSystemResolverOnce() {
            case .intercepted:
                return .intercepted
            case .clear:
                sawClear = true
            case .unproven:
                break
            }
        }
        return sawClear ? .clear : .unproven
    }

    func disable() async throws {
        let manager = NEDNSProxyManager.shared()
        try await load(manager, operation: .stopDNSProxy)
        try Task.checkCancellation()
        guard manager.providerProtocol?.providerBundleIdentifier == providerBundleIdentifier else {
            self.manager = nil
            return
        }
        do {
            manager.isEnabled = false
            try await save(manager, operation: .stopDNSProxy)
            try await remove(manager, operation: .stopDNSProxy)
        } catch {
            // Saving disabled is the important resolver restoration step;
            // remove is best effort because macOS may reject it while the
            // provider is stopping. Skip another round-trip when nehelper
            // already timed out.
            if !isPreferenceTimeout(error) {
                manager.isEnabled = false
                try? await save(manager, operation: .stopDNSProxy)
            }
            self.manager = manager
            throw NetworkExtensionControlFailure(
                operation: .stopDNSProxy,
                underlying: error
            )
        }
        self.manager = nil
    }

    private func probeSystemResolverOnce() async -> SystemDNSProbe {
        let host = makeSystemResolverProbeName()
        let reply = OnceReply<SystemDNSProbe>()
        do {
            return try await withCheckedThrowingContinuation { continuation in
                reply.attach(continuation)
                Thread.detachNewThread {
                    reply.finish(.success(resolveProbeARecord(host: host)))
                }
                DispatchQueue.global().asyncAfter(deadline: .now() + 3) {
                    reply.finish(.success(.unproven))
                }
            }
        } catch {
            return .unproven
        }
    }

    private func load(
        _ manager: NEDNSProxyManager,
        operation: NetworkExtensionControlOperation
    ) async throws {
        try await awaitPreferenceCallback(
            operation: operation,
            api: "loadFromPreferences"
        ) { completion in
            manager.loadFromPreferences(completionHandler: completion)
        }
    }

    private func save(
        _ manager: NEDNSProxyManager,
        operation: NetworkExtensionControlOperation
    ) async throws {
        try await awaitPreferenceCallback(
            operation: operation,
            api: "saveToPreferences"
        ) { completion in
            manager.saveToPreferences(completionHandler: completion)
        }
    }

    private func remove(
        _ manager: NEDNSProxyManager,
        operation: NetworkExtensionControlOperation
    ) async throws {
        try await awaitPreferenceCallback(
            operation: operation,
            api: "removeFromPreferences"
        ) { completion in
            manager.removeFromPreferences(completionHandler: completion)
        }
    }
}

private func isPreferenceTimeout(_ error: Error) -> Bool {
    guard let failure = error as? NetworkExtensionControlFailure else { return false }
    return failure.message.hasPrefix("Timed out waiting for ")
}

private func makeSystemResolverProbeName() -> String {
    let token = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
    return "\(token).myproxy-probe.example.com"
}

private func resolveProbeARecord(host: String) -> SystemDNSProbe {
    var hints = addrinfo()
    hints.ai_family = AF_INET
    hints.ai_socktype = SOCK_STREAM
    var result: UnsafeMutablePointer<addrinfo>?
    let status = getaddrinfo(host, nil, &hints, &result)
    defer {
        if let result {
            freeaddrinfo(result)
        }
    }
    if status != 0 {
        return (status == EAI_NONAME || status == EAI_NODATA) ? .clear : .unproven
    }
    var cursor = result
    var sawAddress = false
    while let info = cursor {
        if info.pointee.ai_family == AF_INET, let addr = info.pointee.ai_addr {
            sawAddress = true
            let ipv4 = addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { pointer in
                UInt32(bigEndian: pointer.pointee.sin_addr.s_addr)
            }
            if ipv4 >> 16 == 0xC612 {
                return .intercepted
            }
        }
        cursor = info.pointee.ai_next
    }
    return sawAddress ? .clear : .unproven
}
