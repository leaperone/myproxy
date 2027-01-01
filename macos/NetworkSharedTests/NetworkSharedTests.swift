import Darwin
import Dispatch
import Foundation

// The repo has no SwiftPM or Xcode test target, so this is a plain executable harness.

enum ExpectationFailure: Error, CustomStringConvertible {
    case message(String)

    var description: String {
        switch self {
        case let .message(text): text
        }
    }
}

func expect(_ condition: @autoclosure () -> Bool, _ message: String) throws {
    if !condition() {
        throw ExpectationFailure.message(message)
    }
}

func expectEqual<T: Equatable>(_ actual: T, _ expected: T, _ label: String) throws {
    if actual != expected {
        throw ExpectationFailure.message("\(label): got \(actual), expected \(expected)")
    }
}

func expectBytes(_ actual: Data, _ expected: [UInt8], _ label: String) throws {
    let actualBytes = Array(actual)
    if actualBytes != expected {
        throw ExpectationFailure.message(
            "\(label): got [\(actualBytes.map { String(format: "0x%02X", $0) }.joined(separator: ", "))], "
                + "expected [\(expected.map { String(format: "0x%02X", $0) }.joined(separator: ", "))]"
        )
    }
}

func expectThrows<E: Error & Equatable>(
    _ expected: E,
    _ label: String,
    _ body: () throws -> Void
) throws {
    do {
        try body()
        throw ExpectationFailure.message("\(label): expected throw \(expected), got success")
    } catch let error as E {
        try expectEqual(error, expected, label)
    } catch let failure as ExpectationFailure {
        throw failure
    } catch {
        throw ExpectationFailure.message("\(label): expected \(expected), got \(error)")
    }
}

struct TestRun {
    var passed = 0
    var failed = 0

    mutating func test(_ name: String, _ body: () throws -> Void) {
        do {
            try body()
            passed += 1
            print("ok \(name)")
        } catch {
            failed += 1
            print("FAIL \(name): \(error)")
        }
    }
}

private func emptyAuditToken() -> Data {
    Data(repeating: 0, count: 32)
}

private func flowSource(
    executablePath: String? = nil,
    designatedRequirement: String? = nil,
    signingIdentifier: String? = nil,
    bundleIdentifier: String? = nil,
    isTrustedMyproxyComponent: Bool = false
) -> FlowSource {
    FlowSource(
        processIdentifier: 4242,
        auditToken: emptyAuditToken(),
        userID: 501,
        executablePath: executablePath,
        designatedRequirement: designatedRequirement,
        signingIdentifier: signingIdentifier,
        bundleIdentifier: bundleIdentifier,
        isTrustedMyproxyComponent: isTrustedMyproxyComponent
    )
}

private func engine(
    rules: [CaptureRule],
    capturePrivateNetworks: Bool = false,
    tailnet: Bool = false
) throws -> CaptureRuleEngine {
    try CaptureRuleEngine(
        snapshot: CaptureConfigurationSnapshot(
            revision: 1,
            rules: rules,
            capturePrivateNetworks: capturePrivateNetworks,
            tailnet: tailnet
        )
    )
}

private func context(
    source: FlowSource,
    destination: FlowDestination,
    transportProtocol: TransportProtocol = .tcp
) -> FlowContext {
    FlowContext(source: source, destination: destination, transportProtocol: transportProtocol)
}

@main
struct NetworkSharedTests {
    static func main() {
        var run = TestRun()

        run.test("rejected_control_requests_leave_capture_unchanged") {
            let runtime = ProviderRuntimeState(providerName: "test")
            runtime.start(configuration: ["revision": 3, "captureEnabled": true])
            var changes = 0
            func apply(_ command: ProviderControlCommand, _ revision: UInt64) -> Bool {
                runtime.apply(ProviderControlRequest(
                    command: command, revision: revision, captureEnabled: true
                )) { changes += 1 }.accepted
            }
            try expect(!apply(.quiesce, 3), "stale quiesce rejected")
            try expect(runtime.snapshot().captureEnabled, "still capturing")
            try expect(apply(.quiesce, 4), "new revision")
            try expect(!apply(.applyConfiguration, 3), "wrong pending revision")
            try expect(apply(.applyConfiguration, 4), "matching apply")
            runtime.stop()
            try expect(!apply(.quiesce, 5), "late quiesce after stop")
            try expect(!apply(.applyConfiguration, 5), "late apply after stop")
            try expectEqual(changes, 2, "only accepted changes reached the coordinator")
        }

        run.test("dns_shares_only_current_rules_without_extending_their_lifetime") {
            let registry = DNSProxyRuntimeRegistry()
            let proxy = try MihomoRouteProxyEndpoint(
                route: .profileRules, host: "127.0.0.1", port: 12345
            )
            let bytes = try JSONEncoder().encode(CaptureConfigurationSnapshot(revision: 1, rules: []))
            let current = try DNSProxyBootstrapConfiguration(
                revision: 1, activationIdentifier: UUID(), profileRulesProxy: proxy,
                encodedCaptureSnapshot: bytes
            )
            let other = try DNSProxyBootstrapConfiguration(
                revision: 1, activationIdentifier: current.activationIdentifier,
                profileRulesProxy: proxy, encodedCaptureSnapshot: Data()
            )
            var rules: ProviderCaptureRules? = ProviderCaptureRules(bytes)
            try expect(registry.prepare(current, sharing: rules), "stage rules")
            try expect(registry.prepare(current), "repeat without a rule reference")
            try expect(registry.rules(for: current) === rules, "reuse staged indexes")
            try expect(registry.rules(for: other) == nil, "different bytes with the same identity")
            let id = registry.registerLiveUpdater { _ in false }
            try expect(!registry.prepare(other), "rejected update")
            registry.unregisterLiveUpdater(id)
            try expect(registry.rules(for: current) === rules, "rollback restores indexes")
            rules = nil
            try expect(registry.rules(for: current) == nil, "registry does not retain rules")
        }

        run.test("relay_log_batch_preserves_totals_across_writer_stalls") {
            let batch = RelayLogBatch<Int>()
            try expect(batch.record(0), "schedule the first write")
            for index in 1 ... 4096 {
                try expect(!batch.record(index), "one pending write")
            }
            let first = batch.take()
            try expectEqual(first.sample, 4096, "latest sample")
            try expectEqual(first.count, 4097, "all events counted")
            try expect(batch.record(7), "schedule again while the first write is in progress")
            let second = batch.take()
            try expectEqual(second.count, 1, "new batch")
            try expectEqual(second.total, 4098, "cumulative count")
        }

        run.test("relay_log_batch_separates_concurrent_writers") {
            let sessions = RelayLogBatch<Int>()
            let conversations = RelayLogBatch<Int>()
            let scheduled = DispatchSemaphore(value: 0)
            DispatchQueue.concurrentPerform(iterations: 8) { worker in
                for _ in 0 ..< 512 {
                    if sessions.record(worker) { scheduled.signal() }
                    if conversations.record(worker) { scheduled.signal() }
                }
            }
            try expect(scheduled.wait(timeout: .now()) == .success, "first write")
            try expect(scheduled.wait(timeout: .now()) == .success, "independent write")
            try expect(scheduled.wait(timeout: .now()) == .timedOut, "no duplicate work")
            try expectEqual(sessions.take().count, 4096, "session count")
            try expectEqual(conversations.take().count, 4096, "conversation count")
        }

        testProcessIdentityCache(&run)
        run.test("host reply releases delivered results while late callbacks still hold it") {
            final class Payload: Sendable {}
            for finishFirst in [false, true] {
                let reply = OnceReply<Payload>()
                let released = DispatchSemaphore(value: 0)
                Task.detached {
                    if finishFirst { reply.finish(.success(Payload())) }
                    var value: Payload? = try? await withCheckedThrowingContinuation { continuation in
                        reply.attach(continuation)
                        if !finishFirst { reply.finish(.success(Payload())) }
                        reply.finish(.failure(CancellationError()))
                    }
                    guard value != nil else { return }
                    weak var probe: Payload?
                    probe = value
                    value = nil
                    if probe == nil { released.signal() }
                }
                try withExtendedLifetime(reply) {
                    try expect(released.wait(timeout: .now() + 5) == .success, "release after delivery")
                }
            }
        }

        run.test("provider status request retains its versioned wire shape") {
            let data = try JSONEncoder().encode(ProviderControlRequest(command: .dnsStatus))
            let json = try JSONSerialization.jsonObject(with: data) as? NSDictionary
            try expectEqual(json, ["command": "dnsStatus", "protocolVersion": 3] as NSDictionary, "request")
            let previous = Data(#"{"command":"activity","protocolVersion":2,"activityLimit":4}"#.utf8)
            let decoded = try JSONDecoder().decode(ProviderControlRequest.self, from: previous)
            try expectEqual(decoded.protocolVersion, 2, "preserve sender version for validation")
            try expectEqual(decoded.activityLimit, 4, "activity limit")
        }

        run.test("socks5_encode_greeting_no_auth") {
            let data = try SOCKS5Codec.encodeGreeting(methods: [.noAuthenticationRequired])
            try expectBytes(data, [0x05, 0x01, 0x00], "greeting")
        }

        run.test("socks5_encode_connect_ipv4") {
            let endpoint = SOCKS5Endpoint(
                address: SOCKS5Address(ipAddress: try IPAddress("1.2.3.4")),
                port: 443
            )
            let request = try SOCKS5CommandRequest(command: .connect, endpoint: endpoint)
            let data = try SOCKS5Codec.encodeCommandRequest(request)
            try expectBytes(
                data,
                [0x05, 0x01, 0x00, 0x01, 0x01, 0x02, 0x03, 0x04, 0x01, 0xBB],
                "connect ipv4"
            )
        }

        run.test("socks5_encode_connect_ipv6") {
            let endpoint = SOCKS5Endpoint(
                address: SOCKS5Address(ipAddress: try IPAddress("2001:db8::1")),
                port: 80
            )
            let request = try SOCKS5CommandRequest(command: .connect, endpoint: endpoint)
            let data = try SOCKS5Codec.encodeCommandRequest(request)
            try expectBytes(
                data,
                [
                    0x05, 0x01, 0x00, 0x04,
                    0x20, 0x01, 0x0D, 0xB8, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
                    0x00, 0x50,
                ],
                "connect ipv6"
            )
        }

        run.test("socks5_encode_connect_domain") {
            let endpoint = SOCKS5Endpoint(
                address: try SOCKS5Address(domain: "example.com"),
                port: 443
            )
            let request = try SOCKS5CommandRequest(command: .connect, endpoint: endpoint)
            let data = try SOCKS5Codec.encodeCommandRequest(request)
            var expected: [UInt8] = [0x05, 0x01, 0x00, 0x03, 0x0B]
            expected.append(contentsOf: Array("example.com".utf8))
            expected.append(contentsOf: [0x01, 0xBB])
            try expectBytes(data, expected, "connect domain")
        }

        run.test("socks5_reply_decoder_keeps_coalesced_payload") {
            var decoder = SOCKS5CommandReplyDecoder()
            var frame: [UInt8] = [
                0x05, 0x00, 0x00, 0x01,
                0x00, 0x00, 0x00, 0x00,
                0x00, 0x00,
            ]
            frame.append(contentsOf: Array("HELLO".utf8))
            let reply = try decoder.append(Data(frame))
            try expect(reply != nil, "reply should complete")
            try expectEqual(reply!.code, .succeeded, "reply code")
            try expectEqual(reply!.boundEndpoint.port, 0, "bound port")
            try expectEqual(
                reply!.boundEndpoint.address.ipAddress?.presentation,
                "0.0.0.0",
                "bound address"
            )
            try expectBytes(decoder.remainingData, Array("HELLO".utf8), "remaining payload")
            try expect(decoder.isComplete, "decoder complete")
        }

        run.test("socks5_reply_rejects_bad_version") {
            try expectThrows(SOCKS5CodecError.invalidVersion(0x04), "bad version") {
                _ = try SOCKS5Codec.decodeCommandReply(
                    Data([0x04, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
                )
            }
        }

        run.test("socks5_reply_rejects_oversize_input") {
            let limit = SOCKS5Limits.maximumStreamInputBytes
            let oversized = Data(repeating: 0x05, count: limit + 1)
            try expectThrows(
                SOCKS5CodecError.inputTooLarge(limit: limit, actual: limit + 1),
                "oversize"
            ) {
                _ = try SOCKS5Codec.decodeCommandReply(oversized)
            }
        }

        run.test("socks5_udp_datagram_round_trip") {
            let destination = SOCKS5Endpoint(
                address: SOCKS5Address(ipAddress: try IPAddress("8.8.4.4")),
                port: 53
            )
            let original = try SOCKS5UDPDatagram(
                destination: destination,
                payload: Data([0xDE, 0xAD, 0xBE, 0xEF])
            )
            let encoded = try SOCKS5Codec.encodeUDPDatagram(original)
            try expectBytes(
                encoded,
                [
                    0x00, 0x00, 0x00, 0x01,
                    0x08, 0x08, 0x04, 0x04,
                    0x00, 0x35,
                    0xDE, 0xAD, 0xBE, 0xEF,
                ],
                "udp wire"
            )
            let decoded = try SOCKS5Codec.decodeUDPDatagram(encoded)
            try expectEqual(decoded, original, "udp round trip")
        }

        run.test("socks5_udp_rejects_fragment") {
            let bytes: [UInt8] = [
                0x00, 0x00, 0x01, 0x01,
                0x08, 0x08, 0x08, 0x08,
                0x00, 0x35,
                0x01,
            ]
            try expectThrows(SOCKS5CodecError.fragmentedUDPDatagram(0x01), "udp fragment") {
                _ = try SOCKS5Codec.decodeUDPDatagram(Data(bytes))
            }
        }

        run.test("capture_exact_application_match") {
            let requirement = "anchor apple generic and identifier \"com.example.app\""
            let rule = try CaptureRule(
                id: "exact-app",
                priority: 10,
                sources: [
                    .application(
                        ApplicationSourceMatcher(
                            designatedRequirement: requirement,
                            bundleIdentifier: "com.example.app"
                        )
                    ),
                ],
                action: .reject
            )
            let engine = try engine(rules: [rule])
            let matched = engine.evaluate(
                context(
                    source: flowSource(
                        designatedRequirement: requirement,
                        bundleIdentifier: "com.example.app"
                    ),
                    destination: try FlowDestination(hostname: "example.com", port: 443)
                )
            )
            try expectEqual(matched.cause, .matchedRule("exact-app"), "exact app cause")
            try expectEqual(matched.action, .reject, "exact app action")

            let missed = engine.evaluate(
                context(
                    source: flowSource(
                        designatedRequirement: "different requirement",
                        bundleIdentifier: "com.example.app"
                    ),
                    destination: try FlowDestination(hostname: "example.com", port: 443)
                )
            )
            try expectEqual(missed.cause, .defaultDirect, "exact app miss")
        }

        run.test("bilibili_live_cdn_direct_precedes_application_proxy") {
            let bilibili = try BuiltInDirectCaptureRules.bilibiliLiveCDN()
            let appProxy = try CaptureRule(
                id: "dia-default",
                priority: 1,
                sources: [
                    .applicationIdentifierPattern(
                        try ApplicationIdentifierPatternMatcher(pattern: "company.thebrowser.dia")
                    )
                ],
                action: .mihomo(.group("Default")),
                unavailableFallback: .profileRules
            )
            let source = flowSource(bundleIdentifier: "company.thebrowser.dia")
            let cdn = try FlowDestination(hostname: "d1--ov-gotcha207b.bilivideo.com", port: 443)
            let other = try FlowDestination(hostname: "example.com", port: 443)
            let capture = try engine(rules: [bilibili, appProxy])
            try expectEqual(capture.evaluate(context(source: source, destination: cdn)).action, .direct, "Bilibili CDN route")
            try expectEqual(capture.evaluate(context(source: source, destination: other)).action, .mihomo(.group("Default")), "other Dia route")
        }

        run.test("capture_name_wildcard_matches_electron_helper") {
            let rule = try CaptureRule(
                id: "t3-helper",
                priority: 10,
                sources: [
                    .applicationIdentifierPattern(
                        try ApplicationIdentifierPatternMatcher(pattern: "T3 Code*")
                    ),
                ],
                action: .mihomo(.group("PROXY"))
            )
            let engine = try engine(rules: [rule])
            let decision = engine.evaluate(
                context(
                    source: flowSource(
                        executablePath:
                            "/Applications/T3 Code (Nightly).app/Contents/Frameworks/"
                            + "T3 Code (Nightly) Helper"
                    ),
                    destination: try FlowDestination(hostname: "api.example.com", port: 443)
                )
            )
            try expectEqual(decision.cause, .matchedRule("t3-helper"), "wildcard cause")
            try expectEqual(decision.action, .mihomo(.group("PROXY")), "wildcard action")
            try expectEqual(
                decision.evidence?.source,
                .applicationIdentifierPattern(
                    RuleApplicationPatternEvidence(
                        pattern: "t3 code*",
                        matchedField: .executableName
                    )
                ),
                "wildcard evidence"
            )
        }

        run.test("capture_bundle_id_match") {
            let rule = try CaptureRule(
                id: "bundle",
                priority: 10,
                sources: [
                    .applicationIdentifierPattern(
                        try ApplicationIdentifierPatternMatcher(pattern: "com.t3tools.t3code")
                    ),
                ],
                action: .reject
            )
            let engine = try engine(rules: [rule])
            let hit = engine.evaluate(
                context(
                    source: flowSource(bundleIdentifier: "com.t3tools.t3code"),
                    destination: try FlowDestination(hostname: "example.com", port: 443)
                )
            )
            try expectEqual(hit.cause, .matchedRule("bundle"), "bundle hit")

            let miss = engine.evaluate(
                context(
                    source: flowSource(bundleIdentifier: "com.other.app"),
                    destination: try FlowDestination(hostname: "example.com", port: 443)
                )
            )
            try expectEqual(miss.cause, .defaultDirect, "bundle miss")
        }

        run.test("capture_host_patterns_loose_and_general") {
            let loose = try CaptureRule(
                id: "loose",
                priority: 10,
                destinations: [.hostPattern(try HostPatternMatcher(pattern: "*GitHub.com"))],
                action: .reject
            )
            let general = try CaptureRule(
                id: "general",
                priority: 20,
                destinations: [.hostPattern(try HostPatternMatcher(pattern: "api.*.example?com"))],
                action: .reject
            )
            let engine = try engine(rules: [loose, general])
            func cause(_ host: String) throws -> RuleDecisionCause {
                engine.evaluate(context(
                    source: flowSource(),
                    destination: try FlowDestination(hostname: host, port: 443)
                )).cause
            }
            try expectEqual(try cause("Raw.GITHUB.com."), .matchedRule("loose"), "loose suffix")
            try expectEqual(try cause("notgithub.com"), .matchedRule("loose"), "loose is not label-bound")
            try expectEqual(try cause("api.v2.example-com"), .matchedRule("general"), "general wildcard")
            try expectEqual(try cause("github.org"), .defaultDirect, "pattern miss")
            try expectEqual(
                try HostPatternMatcher(pattern: "*a.com"),
                try HostPatternMatcher(pattern: " *A.COM "),
                "pattern equality follows normalized text"
            )
        }

        run.test("capture_domain_exact_vs_suffix") {
            let exact = try CaptureRule(
                id: "exact-host",
                priority: 10,
                destinations: [.host(try HostMatcher(kind: .exact, value: "telegram.org"))],
                action: .reject
            )
            let suffix = try CaptureRule(
                id: "suffix-host",
                priority: 20,
                destinations: [.host(try HostMatcher(kind: .suffix, value: "telegram.org"))],
                action: .mihomo(.group("Telegram"))
            )
            let engine = try engine(rules: [exact, suffix])

            let exactHit = engine.evaluate(
                context(
                    source: flowSource(),
                    destination: try FlowDestination(hostname: "telegram.org", port: 443)
                )
            )
            try expectEqual(exactHit.cause, .matchedRule("exact-host"), "exact host")

            let suffixHit = engine.evaluate(
                context(
                    source: flowSource(),
                    destination: try FlowDestination(hostname: "api.telegram.org", port: 443)
                )
            )
            try expectEqual(suffixHit.cause, .matchedRule("suffix-host"), "suffix host")
            try expectEqual(suffixHit.action, .mihomo(.group("Telegram")), "suffix action")

            let nonMatch = engine.evaluate(
                context(
                    source: flowSource(),
                    destination: try FlowDestination(hostname: "nottelegram.org", port: 443)
                )
            )
            try expectEqual(nonMatch.cause, .defaultDirect, "nottelegram.org must miss")
        }

        run.test("ordered application rules preserve field, priority and hostname boundaries") {
            func app(_ pattern: String, id: String? = nil) throws -> CaptureRule {
                try CaptureRule(
                    id: id ?? pattern, priority: 10,
                    sources: [.applicationIdentifierPattern(try ApplicationIdentifierPatternMatcher(pattern: pattern))],
                    action: .reject
                )
            }
            let rules = try (0..<64).map { try app("client-\($0)") } + [
                app("Editor*"),
                CaptureRule(id: "host", priority: 10, destinations: [
                    .host(try HostMatcher(kind: .exact, value: "first.test"))
                ], action: .direct),
                app("com.example.client"),
                app("editor helper"),
                app("EDITOR*", id: "duplicate"),
                app("应用*"),
                app("other-?"),
            ]
            let combined = try engine(rules: rules)
            for (name, bundle, signing, host, winner) in [
                ("Editor Helper", "com.example.client", nil, "first.test", 64),
                ("Agent", "com.example.client", nil, "first.test", 65),
                ("Agent", nil, "COM.example.client", "other.test", 66),
                ("应用助手", nil, nil, "other.test", 69),
                ("Other-X", nil, nil, "other.test", 70),
                ("client-63", "CLIENT-4", "client-3", "other.test", 3),
            ] as [(String, String?, String?, String, Int)] {
                let flow = context(
                    source: flowSource(executablePath: "/" + name, signingIdentifier: signing, bundleIdentifier: bundle),
                    destination: try FlowDestination(hostname: host, port: 443)
                )
                let expected = try engine(rules: [rules[winner]]).evaluate(flow)
                try expectEqual(expected.cause, .matchedRule(rules[winner].id), name)
                try expectEqual(combined.evaluate(flow), expected, name)
            }
        }

        run.test("ordered hostname rules preserve priority, constraints and evidence") {
            let suffix = DestinationMatcher.host(try HostMatcher(kind: .suffix, value: "example.org"))
            let exact = DestinationMatcher.host(try HostMatcher(kind: .exact, value: "api.example.org"))
            let rules = [
                try CaptureRule(id: "later", priority: 30, destinations: [exact], action: .direct),
                try CaptureRule(id: "disabled", enabled: false, priority: 0, destinations: [suffix], action: .direct),
                try CaptureRule(id: "udp", priority: 10, destinations: [exact], protocols: [.udp], action: .direct),
                try CaptureRule(id: "first", priority: 20, destinations: [suffix, exact], action: .reject),
                try CaptureRule(id: "tie", priority: 20, destinations: [exact], action: .direct),
                try CaptureRule(id: "port", priority: 5, portRanges: [try PortRange(80)], action: .direct),
            ]
            let combined = try engine(rules: rules)
            for (host, port, proto, winner) in [
                ("API.Example.org.", 443, TransportProtocol.tcp, 3),
                ("api.example.org", 443, .udp, 2),
                ("api.example.org", 80, .tcp, 5),
                ("example.org", 443, .udp, 3),
            ] {
                let flow = context(
                    source: flowSource(),
                    destination: try FlowDestination(hostname: host, port: UInt16(port)),
                    transportProtocol: proto
                )
                let expected = try engine(rules: [rules[winner]]).evaluate(flow)
                try expectEqual(expected.cause, .matchedRule(rules[winner].id), host)
                try expectEqual(combined.evaluate(flow), expected, host)
            }
        }

        run.test("address rules preserve first match across prefixes, hosts and constraints") {
            let prefix = try (0..<64).map { i in
                try CaptureRule(id: "skip-\(i)", priority: 0, destinations: [
                    .network(try IPNetwork("203.0.113.\(i)/32"))
                ], action: .reject)
            }
            let broad = DestinationMatcher.network(try IPNetwork("8.9.10.11/8"))
            let narrow = DestinationMatcher.network(try IPNetwork("8.9.10.0/24"))
            let host = DestinationMatcher.host(try HostMatcher(kind: .exact, value: "first.test"))
            let rules = [
                try CaptureRule(id: "port", priority: 1, destinations: [narrow],
                                portRanges: [try PortRange(80)], action: .direct),
                try CaptureRule(id: "name", priority: 1, destinations: [host], action: .reject),
                try CaptureRule(id: "broad", priority: 1, destinations: [broad], action: .direct),
                try CaptureRule(id: "duplicate", priority: 1, destinations: [broad], action: .reject),
                try CaptureRule(id: "narrow", priority: 1, destinations: [narrow], action: .reject),
                try CaptureRule(id: "v6", priority: 1, destinations: [
                    .network(try IPNetwork("2001:db8::/65"))
                ], action: .reject),
                try CaptureRule(id: "rest-v6", priority: 1, destinations: [
                    .network(try IPNetwork("::/0"))
                ], action: .direct),
                try CaptureRule(id: "rest-v4", priority: 1, destinations: [
                    .network(try IPNetwork("0.0.0.0/0"))
                ], action: .direct),
                try CaptureRule(id: "late", priority: 2, destinations: [
                    .host(try HostMatcher(kind: .exact, value: "late.test"))
                ], action: .reject),
            ]
            let combined = try engine(rules: prefix + rules)
            for (address, name, port, winner) in [
                ("8.9.10.11", "first.test", 80, 0),
                ("8.9.10.11", "first.test", 443, 1),
                ("8.9.10.11", nil, 443, 2),
                ("8.9.10.11", "late.test", 443, 2),
                ("2001:db8::1", nil, 443, 5),
                ("2001:db8:0:0:8000::1", nil, 443, 6),
                ("2001:db9::1", nil, 443, 6),
                ("9.9.9.9", nil, 443, 7),
            ] as [(String, String?, UInt16, Int)] {
                let flow = context(source: flowSource(), destination: try FlowDestination(
                    hostname: name, ipAddress: IPAddress(address), port: port
                ))
                let expected = try engine(rules: [rules[winner]]).evaluate(flow)
                try expectEqual(expected.cause, .matchedRule(rules[winner].id), address)
                try expectEqual(combined.evaluate(flow), expected, address)
            }
        }

        run.test("capture_cidr_ipv4_and_ipv6") {
            let v4 = try CaptureRule(
                id: "cidr-v4",
                priority: 10,
                destinations: [.network(try IPNetwork("8.8.8.0/24"))],
                action: .reject
            )
            let v6 = try CaptureRule(
                id: "cidr-v6",
                priority: 20,
                destinations: [.network(try IPNetwork("2001:db8::/32"))],
                action: .mihomo(.group("PROXY"))
            )
            let engine = try engine(rules: [v4, v6])

            let ipv4Hit = engine.evaluate(
                context(
                    source: flowSource(),
                    destination: try FlowDestination(ipAddress: try IPAddress("8.8.8.8"), port: 53)
                )
            )
            try expectEqual(ipv4Hit.cause, .matchedRule("cidr-v4"), "ipv4 cidr")

            let ipv4Miss = engine.evaluate(
                context(
                    source: flowSource(),
                    destination: try FlowDestination(ipAddress: try IPAddress("8.8.4.4"), port: 53)
                )
            )
            try expectEqual(ipv4Miss.cause, .defaultDirect, "ipv4 cidr miss")

            let ipv6Hit = engine.evaluate(
                context(
                    source: flowSource(),
                    destination: try FlowDestination(
                        ipAddress: try IPAddress("2001:db8::abcd"),
                        port: 443
                    )
                )
            )
            try expectEqual(ipv6Hit.cause, .matchedRule("cidr-v6"), "ipv6 cidr")
        }

        run.test("capture_first_match_wins_by_priority") {
            let first = try CaptureRule(
                id: "first",
                priority: 1,
                destinations: [.host(try HostMatcher(kind: .suffix, value: "example.com"))],
                action: .reject
            )
            let second = try CaptureRule(
                id: "second",
                priority: 50,
                destinations: [.host(try HostMatcher(kind: .suffix, value: "example.com"))],
                action: .mihomo(.group("PROXY"))
            )
            let engine = try engine(rules: [second, first])
            let decision = engine.evaluate(
                context(
                    source: flowSource(),
                    destination: try FlowDestination(hostname: "www.example.com", port: 443)
                )
            )
            try expectEqual(decision.cause, .matchedRule("first"), "priority order")
            try expectEqual(decision.action, .reject, "priority action")
        }

        run.test("capture_no_match_defaults_to_direct") {
            let rule = try CaptureRule(
                id: "only-google",
                priority: 10,
                destinations: [.host(try HostMatcher(kind: .exact, value: "google.com"))],
                action: .reject
            )
            let engine = try engine(rules: [rule])
            let decision = engine.evaluate(
                context(
                    source: flowSource(),
                    destination: try FlowDestination(hostname: "example.org", port: 443)
                )
            )
            try expectEqual(decision.cause, .defaultDirect, "no match cause")
            try expectEqual(decision.action, .direct, "no match action")
            try expectEqual(
                decision.evidence?.outcome,
                .defaultDirect,
                "no match evidence"
            )
        }

        run.test("capture_trusted_component_bypasses_matching_rule") {
            let rule = try CaptureRule(
                id: "all-example",
                priority: 10,
                destinations: [.host(try HostMatcher(kind: .suffix, value: "example.com"))],
                action: .mihomo(.group("PROXY"))
            )
            let decision = try engine(rules: [rule]).evaluate(
                context(
                    source: flowSource(isTrustedMyproxyComponent: true),
                    destination: try FlowDestination(hostname: "www.example.com", port: 443)
                )
            )
            try expectEqual(decision.cause, .builtInBypass(.trustedmyproxyComponent), "trusted cause")
            try expectEqual(decision.action, .direct, "trusted action")
        }

        run.test("capture_local_destinations_bypass_rules") {
            let rules = [
                try CaptureRule(
                    id: "loopback",
                    priority: 10,
                    destinations: [.network(try IPNetwork("127.0.0.0/8"))],
                    action: .reject
                ),
                try CaptureRule(
                    id: "lan",
                    priority: 20,
                    destinations: [.network(try IPNetwork("192.168.0.0/16"))],
                    action: .reject
                ),
                try CaptureRule(
                    id: "local-suffix",
                    priority: 30,
                    destinations: [.host(try HostMatcher(kind: .suffix, value: "local"))],
                    action: .reject
                ),
            ]
            let lan = try FlowDestination(ipAddress: try IPAddress("192.168.1.10"), port: 80)
            let defaults = try engine(rules: rules)
            try expectEqual(
                defaults.evaluate(context(
                    source: flowSource(),
                    destination: try FlowDestination(ipAddress: try IPAddress("127.0.0.1"), port: 7890)
                )).cause,
                .builtInBypass(.loopback),
                "loopback"
            )
            try expectEqual(
                defaults.evaluate(context(source: flowSource(), destination: lan)).cause,
                .builtInBypass(.privateNetwork),
                "private network by default"
            )
            try expectEqual(
                defaults.evaluate(context(
                    source: flowSource(),
                    destination: try FlowDestination(hostname: "printer.local", port: 631)
                )).cause,
                .builtInBypass(.localHostname),
                "local hostname"
            )
            let lanCapture = try engine(rules: rules, capturePrivateNetworks: true)
            try expectEqual(
                lanCapture.evaluate(context(source: flowSource(), destination: lan)).cause,
                .matchedRule("lan"),
                "private network when LAN capture is on"
            )
        }

        run.test("scoped_ipv6_local_and_multicast_flows_bypass_default_profile_rules") {
            let catchAll = try CaptureRule(
                id: "default-profile-rules",
                priority: 0,
                action: .mihomo(.profileRules),
                unavailableFallback: .direct
            )
            let prepared = PreparedCaptureConfiguration(
                .loaded(try CaptureConfigurationSnapshot(revision: 1, rules: [catchAll]))
            )
            let builder = FlowContextBuilder()
            let adapter = FlowTrafficDecisionAdapter()
            let metadata = FlowApplicationMetadata(
                sourceAppAuditToken: nil,
                sourceAppUniqueIdentifier: Data(),
                sourceAppSigningIdentifier: "com.example.peer"
            )

            func decide(
                host: String,
                port: UInt16,
                transportProtocol: TransportProtocol
            ) -> (resolution: FlowContextResolution, decision: FlowTrafficDecision) {
                let resolution = builder.resolve(
                    endpoint: FlowRemoteEndpoint(host: host, port: port),
                    metadata: metadata,
                    identityResolution: .unavailable(.processNoLongerExists),
                    transportProtocol: transportProtocol
                )
                let decision = adapter.decide(
                    preparedConfiguration: prepared,
                    context: resolution,
                    captureEnabled: true,
                    mihomoAvailable: true
                )
                return (resolution, decision)
            }

            let linkLocalTCP = decide(host: "fe80::1%awdl0", port: 5900, transportProtocol: .tcp).decision
            try expectEqual(linkLocalTCP.disposition, .direct, "link-local TCP %awdl0 native outcome")
            try expectEqual(linkLocalTCP.reason, .rule(.builtInBypass(.linkLocal)), "link-local TCP %awdl0 reason")

            let linkLocalUDP = decide(host: "[fe80::1%12]", port: 5353, transportProtocol: .udp).decision
            try expectEqual(linkLocalUDP.disposition, .direct, "bracketed link-local UDP numeric zone native outcome")
            try expectEqual(linkLocalUDP.reason, .rule(.builtInBypass(.linkLocal)), "bracketed link-local UDP numeric zone reason")

            let multicastUDP = decide(host: "ff02::fb%en0", port: 5353, transportProtocol: .udp).decision
            try expectEqual(multicastUDP.disposition, .direct, "scoped mDNS multicast native outcome")
            try expectEqual(multicastUDP.reason, .rule(.builtInBypass(.multicast)), "scoped mDNS multicast reason")

            for (label, host) in [
                ("public IPv6", "2001:4860:4860::8888"),
                ("public IPv6 global scope", "2001:4860:4860::8888%en0"),
            ] {
                let result = decide(host: host, port: 443, transportProtocol: .tcp).decision
                try expectEqual(result.disposition, .mihomo(.profileRules), "\(label) hits profile-rules")
                try expectEqual(result.reason, .rule(.matchedRule("default-profile-rules")), "\(label) reason")
            }

            let percentHost = decide(host: "host%en0.example.com", port: 443, transportProtocol: .tcp)
            try expectEqual(percentHost.resolution.context?.destination.ipAddress, nil, "percent hostname is not an IP")
            try expectEqual(percentHost.decision.disposition, .mihomo(.profileRules), "percent hostname hits profile-rules")
            try expectEqual(
                percentHost.decision.reason,
                .rule(.matchedRule("default-profile-rules")),
                "percent hostname reason"
            )
        }

        run.test("tailscale_ula_skips_private_bypass_only_with_tailnet") {
            let ula = try IPAddress("fd7a:115c:a1e0::1")
            let neighbour = try IPAddress("fd7a:115c:a1e1::1")
            try expect(ula.isTailnetULA, "tailnet ULA")
            try expect(!neighbour.isTailnetULA, "neighbouring /48")
            let rules = [try CaptureRule(
                id: "all",
                priority: 0,
                destinations: [.network(try IPNetwork("fc00::/7"))],
                action: .reject
            )]
            let peer = try FlowDestination(ipAddress: try IPAddress("fd7a:115c:a1e0::1"), port: 22)
            let lan = try FlowDestination(ipAddress: try IPAddress("fd00::1"), port: 22)
            try expectEqual(
                try engine(rules: rules).evaluate(context(source: flowSource(), destination: peer)).cause,
                .builtInBypass(.privateNetwork),
                "tailnet ULA stays private without the embedded node"
            )
            let tailnet = try engine(rules: rules, tailnet: true)
            try expectEqual(
                tailnet.evaluate(context(source: flowSource(), destination: peer)).cause,
                .matchedRule("all"),
                "tailnet ULA reaches rules with the embedded node"
            )
            try expectEqual(
                tailnet.evaluate(context(source: flowSource(), destination: lan)).cause,
                .builtInBypass(.privateNetwork),
                "other ULA stays private"
            )
        }

        run.test("tailscaled_is_a_trusted_myproxy_component") {
            let policy = TrustedMyproxyComponentPolicy()
            try expect(
                policy.contains(metadataSigningIdentifier: "local.harry.myproxy.tailscaled"),
                "kernel metadata identifier"
            )
            try expect(
                !policy.contains(metadataSigningIdentifier: "local.harry.myproxy.tailscale-cli"),
                "the CLI only talks to the local socket"
            )
            func resolved(team: String) throws -> ProcessIdentityResolution {
                .resolved(ResolvedProcessIdentity(
                    auditToken: try SourceAppAuditToken(emptyAuditToken()),
                    processIdentifier: 4242,
                    processVersion: 1,
                    effectiveUserID: 501,
                    auditUserID: 501,
                    executablePath: "/Applications/myproxy.app/Contents/MacOS/tailscaled",
                    codeSigning: .signed(SignedCodeIdentity(
                        signingIdentifier: "local.harry.myproxy.tailscaled",
                        teamIdentifier: team,
                        designatedRequirement: "identifier \"local.harry.myproxy.tailscaled\"",
                        codeDirectoryHash: nil,
                        securedBundleIdentifier: nil,
                        mainExecutablePath: nil,
                        isApplePlatformCode: false
                    ))
                ))
            }
            let ours = try resolved(team: TrustedMyproxyComponentPolicy.teamIdentifier)
            let foreign = try resolved(team: "OTHERTEAM1")
            try expect(policy.contains(ours), "signed by the myproxy team")
            try expect(!policy.contains(foreign), "another team")
        }

        run.test("tailnet_rule_precedes_a_user_direct_rule") {
            let userDirect = try CaptureRule(
                id: "dest-0",
                priority: 2,
                destinations: [
                    .network(try IPNetwork("100.64.0.0/10")),
                    .network(try IPNetwork("fd7a:115c:a1e0::/48")),
                    .host(try HostMatcher(kind: .suffix, value: "ts.net")),
                ],
                action: .direct
            )
            let rules = try engine(
                rules: BuiltInTailnetCaptureRule.rules(priority: 0) + [userDirect],
                tailnet: true
            )
            for destination in [
                try FlowDestination(ipAddress: try IPAddress("100.101.102.103"), port: 22),
                try FlowDestination(ipAddress: try IPAddress("fd7a:115c:a1e0::9"), port: 22),
                try FlowDestination(hostname: "nas.tail1234.ts.net", port: 443),
                try FlowDestination(ipAddress: try IPAddress("100.100.100.100"), port: 53),
            ] {
                let decision = rules.evaluate(context(source: flowSource(), destination: destination))
                try expectEqual(decision.action, .mihomo(.profileRules), "tailnet action")
                try expectEqual(
                    decision.cause,
                    .matchedRule("builtin-tailnet-profile-rules"),
                    "tailnet cause"
                )
            }
            let lan = rules.evaluate(context(
                source: flowSource(),
                destination: try FlowDestination(ipAddress: try IPAddress("fd00::1"), port: 22)
            ))
            try expectEqual(lan.cause, .builtInBypass(.privateNetwork), "other ULA stays native")
        }

        run.test("tailnet_name_lookup_stays_with_the_dns_provider") {
            let rules = try engine(rules: BuiltInTailnetCaptureRule.rules(priority: 0))
            // A system-resolver lookup reaches the transparent proxy as
            // `<name>:53`; DIRECT leaves it to the DNS provider's fake-ip answer.
            for transportProtocol in [TransportProtocol.udp, .tcp] {
                let lookup = rules.evaluate(context(
                    source: flowSource(),
                    destination: try FlowDestination(hostname: "nas.tail1234.ts.net", port: 53),
                    transportProtocol: transportProtocol
                ))
                try expectEqual(lookup.action, .direct, "lookup action")
                try expectEqual(
                    lookup.cause,
                    .matchedRule("builtin-tailnet-dns-direct"),
                    "lookup cause"
                )
            }
            // A port 53 connection to the name's fake-ip still reaches Mihomo.
            let fakeIP = rules.evaluate(context(
                source: flowSource(),
                destination: try FlowDestination(
                    hostname: "nas.tail1234.ts.net",
                    ipAddress: try IPAddress("198.18.0.17"),
                    port: 53
                ),
                transportProtocol: .udp
            ))
            try expectEqual(fakeIP.action, .mihomo(.profileRules), "fake-ip action")
        }

        run.test("capture_rule_carries_profile_rules_fallback") {
            let rule = try CaptureRule(
                id: "group-pin",
                priority: 10,
                destinations: [.host(try HostMatcher(kind: .suffix, value: "example.com"))],
                action: .mihomo(.group("Telegram")),
                unavailableFallback: .profileRules
            )
            let decision = try engine(rules: [rule]).evaluate(
                context(
                    source: flowSource(),
                    destination: try FlowDestination(hostname: "api.example.com", port: 443)
                )
            )
            try expectEqual(decision.unavailableFallback, .profileRules, "fallback carried")
        }

        run.test("capture_direct_to_fake_ip_relays_through_mihomo") {
            let rule = try CaptureRule(
                id: "direct-host",
                priority: 0,
                destinations: [.host(try HostMatcher(kind: .suffix, value: "example.cn"))],
                action: .direct,
                unavailableFallback: .direct
            )
            let rules = try engine(rules: [rule])
            let fake = try rules.evaluate(
                context(
                    source: flowSource(),
                    destination: try FlowDestination(
                        hostname: "www.example.cn",
                        ipAddress: try IPAddress("198.18.0.7"),
                        port: 443
                    )
                )
            )
            try expectEqual(fake.action, .mihomo(.profileRules), "fake-ip never passes natively")
            try expectEqual(fake.cause, .matchedRule("direct-host"), "cause kept")
            let real = try rules.evaluate(
                context(
                    source: flowSource(),
                    destination: try FlowDestination(
                        hostname: "www.example.cn",
                        ipAddress: try IPAddress("110.242.68.66"),
                        port: 443
                    )
                )
            )
            try expectEqual(real.action, .direct, "real address stays direct")
        }

        run.test("bare_fake_ip_precedes_application_proxy") {
            let appProxy = try CaptureRule(
                id: "dia-default",
                priority: 0,
                sources: [
                    .applicationIdentifierPattern(
                        try ApplicationIdentifierPatternMatcher(pattern: "company.thebrowser.dia")
                    )
                ],
                action: .mihomo(.group("Default")),
                unavailableFallback: .profileRules
            )
            let decision = try engine(rules: [appProxy]).evaluate(
                context(
                    source: flowSource(bundleIdentifier: "company.thebrowser.dia"),
                    destination: try FlowDestination(
                        ipAddress: try IPAddress("198.18.0.4"),
                        port: 443
                    )
                )
            )
            try expectEqual(decision.action, .mihomo(.profileRules), "bare fake-ip route")
            try expectEqual(decision.cause, .matchedRule("builtin-fake-ip-profile-rules"), "bare fake-ip cause")
        }

        run.test("trusted_component_bypasses_bare_fake_ip") {
            let decision = try engine(rules: []).evaluate(
                context(
                    source: flowSource(isTrustedMyproxyComponent: true),
                    destination: try FlowDestination(
                        ipAddress: try IPAddress("198.18.0.4"),
                        port: 53
                    )
                )
            )
            try expectEqual(decision.action, .direct, "trusted fake-ip route")
            try expectEqual(
                decision.cause,
                .builtInBypass(.trustedmyproxyComponent),
                "trusted fake-ip cause"
            )
        }

        func dnsQuery(_ labels: [String]) -> Data {
            var bytes: [UInt8] = [0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
            for label in labels {
                bytes.append(UInt8(label.utf8.count))
                bytes.append(contentsOf: label.utf8)
            }
            bytes.append(contentsOf: [0x00, 0x00, 0x01, 0x00, 0x01])
            return Data(bytes)
        }

        run.test("dns_query_scope_from_message") {
            func scope(_ message: Data) -> DNSQueryScope? {
                DNSQueryScope.questionName(in: message).map { DNSQueryScope(name: $0) }
            }
            try expectEqual(
                DNSQueryScope.questionName(in: dnsQuery(["www", "youtube", "com"])),
                "www.youtube.com",
                "question name"
            )
            try expectEqual(scope(dnsQuery(["www", "youtube", "com"])), .remote, "public name")
            try expectEqual(scope(dnsQuery(["nas", "lan"])), .local, ".lan")
            try expectEqual(scope(dnsQuery(["printer", "local"])), .local, ".local")
            try expectEqual(scope(dnsQuery(["router", "home", "arpa"])), .local, ".home.arpa")
            try expectEqual(scope(dnsQuery(["nas"])), .local, "single label")
            try expectEqual(
                scope(dnsQuery(["1", "0", "168", "192", "in-addr", "arpa"])),
                .local,
                "reverse lookup"
            )
            try expectEqual(scope(Data([0x12, 0x34])), nil, "truncated")
            var noQuestion = [UInt8](dnsQuery(["example", "com"]))
            noQuestion[5] = 0
            try expectEqual(scope(Data(noQuestion)), nil, "no question")
            var overrun = [UInt8](dnsQuery(["example", "com"]))
            overrun[12] = 40
            try expectEqual(scope(Data(overrun)), nil, "label overruns message")
        }

        run.test("dns_route_sends_public_queries_to_mihomo") {
            let router = SOCKS5Endpoint(address: SOCKS5Address(ipAddress: try IPAddress("192.168.0.1")), port: 53)
            let google = SOCKS5Endpoint(address: SOCKS5Address(ipAddress: try IPAddress("8.8.8.8")), port: 53)
            func route(
                _ destination: SOCKS5Endpoint,
                trusted: Bool = false,
                scope: DNSQueryScope?,
                mihomoAvailable: Bool = true
            ) -> DNSRelayRoute {
                DNSRelayRoutingPolicy.route(
                    destination: destination,
                    isTrustedMyproxyComponent: trusted,
                    queryScope: scope,
                    mihomoAvailable: mihomoAvailable
                )
            }
            try expectEqual(route(router, scope: .remote), .mihomo, "public name to router")
            try expectEqual(route(router, scope: .local), .directLocalResolver, "LAN name to router")
            try expectEqual(route(router, scope: nil), .directLocalResolver, "unparsed query to router")
            try expectEqual(route(google, scope: .remote), .mihomo, "public resolver")
            try expectEqual(route(google, scope: nil), .mihomo, "public resolver before first datagram")
            try expectEqual(route(google, scope: .native), .directNativeFlow, "DIRECT app lookup")
            try expectEqual(
                route(router, scope: .remote, mihomoAvailable: false),
                .directMihomoUnavailable,
                "Mihomo down"
            )
            try expectEqual(
                DNSRelayRoute.directMihomoUnavailable.target(for: router, resolvers: []),
                router,
                "Mihomo down keeps the addressed resolver"
            )
            try expectEqual(route(router, scope: .native), .directNativeFlow, "DIRECT app lookup via router")
            try expectEqual(
                route(google, trusted: true, scope: .remote),
                .directTrustedComponent,
                "Mihomo's own upstream lookup"
            )
            try expectEqual(
                route(SOCKS5Endpoint(address: try SOCKS5Address(domain: "nas.lan"), port: 53), scope: nil),
                .directLocalResolver,
                "LAN name endpoint"
            )
            try expectEqual(
                route(SOCKS5Endpoint(address: try SOCKS5Address(domain: "www.youtube.com"), port: 53), scope: nil),
                .mihomo,
                "public name endpoint"
            )
        }

        run.test("dns_route_target") {
            let router = SOCKS5Endpoint(address: SOCKS5Address(ipAddress: try IPAddress("192.168.0.1")), port: 53)
            let cloudflare = SOCKS5Endpoint(address: SOCKS5Address(ipAddress: try IPAddress("1.1.1.1")), port: 53)
            let mihomo = SOCKS5Endpoint(address: SOCKS5Address(ipAddress: try IPAddress("127.0.0.1")), port: 1053)
            let lanName = SOCKS5Endpoint(address: try SOCKS5Address(domain: "nas.lan"), port: 53)
            try expectEqual(DNSRelayRoute.mihomo.target(for: router, resolvers: [cloudflare]), mihomo, "Mihomo fake-ip DNS")
            try expectEqual(
                DNSRelayRoute.directLocalResolver.target(for: router, resolvers: [cloudflare]),
                router,
                "LAN resolver kept"
            )
            try expectEqual(
                DNSRelayRoute.directNativeFlow.target(for: router, resolvers: [cloudflare]),
                router,
                "DIRECT app keeps its resolver"
            )
            try expectEqual(
                DNSRelayRoute.directLocalResolver.target(for: lanName, resolvers: [cloudflare]),
                cloudflare,
                "name endpoint dials a resolver address"
            )
        }

        run.test("dns_conversation_key_health_transitions_and_initial_plan_reuse") {
            let router = SOCKS5Endpoint(address: SOCKS5Address(ipAddress: try IPAddress("192.168.0.1")), port: 53)
            let google = SOCKS5Endpoint(address: SOCKS5Address(ipAddress: try IPAddress("8.8.8.8")), port: 53)
            let cloudflare = SOCKS5Endpoint(address: SOCKS5Address(ipAddress: try IPAddress("1.1.1.1")), port: 53)
            let quad9 = SOCKS5Endpoint(address: SOCKS5Address(ipAddress: try IPAddress("9.9.9.9")), port: 53)
            let mihomo = SOCKS5Endpoint(address: SOCKS5Address(ipAddress: try IPAddress("127.0.0.1")), port: 1053)
            let named = SOCKS5Endpoint(address: try SOCKS5Address(domain: "dns.example"), port: 53)

            func dnsKey(
                _ destination: SOCKS5Endpoint,
                revision: UInt64 = 7,
                trusted: Bool = false,
                scope: DNSQueryScope?,
                healthy: Bool,
                resolvers: [SOCKS5Endpoint] = [cloudflare]
            ) -> UDPConversationKey {
                DNSRelayRoutingPolicy.conversationKey(
                    destination: destination,
                    revision: revision,
                    isTrustedMyproxyComponent: trusted,
                    queryScope: scope,
                    mihomoAvailable: healthy,
                    resolvers: resolvers
                )
            }

            // Failure splits by effective upstream while preserving original endpoint. Recovery reuses it.
            let healthyRouter = dnsKey(router, scope: .remote, healthy: true)
            let failedRouter = dnsKey(router, scope: .remote, healthy: false)
            try expectEqual(healthyRouter.destination, router, "healthy endpoint preserved")
            try expectEqual(failedRouter.destination, router, "fallback endpoint preserved")
            try expectEqual(healthyRouter.effectiveUpstream, mihomo, "healthy targets mihomo")
            try expectEqual(failedRouter.effectiveUpstream, router, "unhealthy targets router")
            try expect(healthyRouter != failedRouter, "health failure splits key")
            try expectEqual(dnsKey(router, scope: .remote, healthy: true), healthyRouter, "recovery reuses key")

            let toggled = Set((0..<20).map { dnsKey(google, scope: .remote, healthy: $0.isMultiple(of: 2)) })
            try expectEqual(toggled.count, 2, "toggles stay bounded to two upstream keys")

            // Named endpoints keep the domain destination and react to resolver updates.
            let failedCF = dnsKey(named, scope: .remote, healthy: false, resolvers: [cloudflare])
            let failedQ9 = dnsKey(named, scope: .remote, healthy: false, resolvers: [quad9])
            try expectEqual(failedCF.destination, named, "named destination preserved")
            try expectEqual(failedCF.effectiveUpstream, cloudflare, "named fallback uses configured resolver")
            try expect(failedCF != failedQ9, "resolver update changes key")

            // Native, LAN, trusted, and unparsed-LAN queries stay stable across health toggles.
            for (label, dest, trusted, scope) in [
                ("native", router, false, DNSQueryScope?.some(.native)),
                ("local", router, false, DNSQueryScope?.some(.local)),
                ("trusted", google, true, DNSQueryScope?.some(.remote)),
                ("unparsed-lan", router, false, nil),
            ] {
                try expectEqual(
                    dnsKey(dest, trusted: trusted, scope: scope, healthy: true),
                    dnsKey(dest, trusted: trusted, scope: scope, healthy: false),
                    "\(label) key stays stable across health toggle"
                )
            }

            // Obsolete-upstream eviction matches only same destination/revision/scope with different upstream.
            try expect(healthyRouter.isObsoleteUpstream(for: failedRouter), "different upstream is obsolete")
            try expect(!healthyRouter.isObsoleteUpstream(for: healthyRouter), "same upstream is not obsolete")
            try expect(!healthyRouter.isObsoleteUpstream(for: dnsKey(google, scope: .remote, healthy: false)), "other destination")
            try expect(!healthyRouter.isObsoleteUpstream(for: dnsKey(router, scope: .native, healthy: false)), "other scope")
            try expect(!healthyRouter.isObsoleteUpstream(for: dnsKey(router, revision: 8, scope: .remote, healthy: false)), "other revision")

            // Initial nil-scope plan reuse respects effectiveUpstream while keeping transparent UDP unchanged.
            try expect(UDPConversationKey(destination: google, revision: 3).canReuseInitialPlan(directDestination: nil), "transparent")
            let healthyNil = dnsKey(google, scope: nil, healthy: true)
            let failedNil = dnsKey(google, scope: nil, healthy: false)
            try expect(healthyNil.canReuseInitialPlan(directDestination: mihomo), "healthy nil matches mihomo")
            try expect(!failedNil.canReuseInitialPlan(directDestination: mihomo), "failed nil rejects stale mihomo")
            try expect(failedNil.canReuseInitialPlan(directDestination: google), "failed nil matches fallback")
            try expect(!healthyNil.canReuseInitialPlan(directDestination: google), "recovered nil rejects stale fallback")
            try expect(!dnsKey(google, scope: .remote, healthy: true).canReuseInitialPlan(directDestination: mihomo), "non-nil scope")
        }

        run.test("dns_transaction_tracker_handles_overlapping_duplicate_ambiguous_and_invalid_packets") {
            func dnsPacket(
                id: UInt16,
                labels: [String] = ["a", "test"],
                qtype: UInt16 = 1,
                qclass: UInt16 = 1,
                qdCount: UInt16 = 1,
                response: Bool
            ) -> Data {
                var bytes: [UInt8] = [
                    UInt8(id >> 8), UInt8(id & 0xFF),
                    response ? 0x81 : 0x01, 0x00,
                    UInt8(qdCount >> 8), UInt8(qdCount & 0xFF),
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                ]
                for label in labels {
                    let utf8 = Array(label.utf8)
                    bytes.append(UInt8(utf8.count))
                    bytes.append(contentsOf: utf8)
                }
                bytes.append(0x00)
                bytes.append(contentsOf: [
                    UInt8(qtype >> 8), UInt8(qtype & 0xFF),
                    UInt8(qclass >> 8), UInt8(qclass & 0xFF),
                ])
                return Data(bytes)
            }

            // Overlapping A and B: two replies for A must not settle while B is still unresolved.
            var tracker = DNSTransactionTracker()
            try expect(!tracker.isSettled, "empty tracker is not settled")
            tracker.recordQuery(dnsPacket(id: 0x1111, labels: ["a", "test"], response: false))
            tracker.recordQuery(dnsPacket(id: 0x2222, labels: ["b", "test"], response: false))
            try expect(!tracker.isSettled, "two pending queries")
            tracker.recordDeliveredResponse(dnsPacket(id: 0x1111, labels: ["A", "TEST"], response: true))
            tracker.recordDeliveredResponse(dnsPacket(id: 0x1111, labels: ["a", "test"], response: true))
            try expect(!tracker.isSettled, "duplicate reply for A cannot retire B")
            tracker.recordDeliveredResponse(dnsPacket(id: 0x2222, labels: ["b", "test"], response: true))
            try expect(tracker.isSettled, "settled once both A and B are delivered")

            // Sequential A then B with the same TXID: A's late duplicate cannot retire B (QNAME or QTYPE).
            tracker.recordQuery(dnsPacket(id: 0x1111, labels: ["b", "test"], response: false))
            tracker.recordDeliveredResponse(dnsPacket(id: 0x1111, labels: ["a", "test"], response: true))
            try expect(!tracker.isSettled, "late duplicate for A with same TXID cannot retire B")
            tracker.recordDeliveredResponse(dnsPacket(id: 0x1111, labels: ["b", "test"], qtype: 28, response: true))
            try expect(!tracker.isSettled, "reply with different QTYPE cannot retire B")
            tracker.recordDeliveredResponse(dnsPacket(id: 0x1111, labels: ["b", "test"], response: true))
            try expect(tracker.isSettled, "matching ID and question settles B")

            // Ambiguous overlapping (ID, question) disables replacement permanently.
            var ambiguous = DNSTransactionTracker()
            ambiguous.recordQuery(dnsPacket(id: 0x3333, response: false))
            ambiguous.recordQuery(dnsPacket(id: 0x3333, response: false))
            ambiguous.recordDeliveredResponse(dnsPacket(id: 0x3333, response: true))
            try expect(!ambiguous.isSettled, "ambiguous overlapping query stays conservative")

            var overflow = DNSTransactionTracker()
            for id: UInt16 in 0...32 { overflow.recordQuery(dnsPacket(id: id, response: false)) }
            for id: UInt16 in 0...32 { overflow.recordDeliveredResponse(dnsPacket(id: id, response: true)) }
            try expect(!overflow.isSettled, "overflow stays conservative")

            // Malformed, compressed QNAME, QDCOUNT != 1, or wrong QR flag stay conservative.
            var invalid = DNSTransactionTracker()
            invalid.recordQuery(Data([0x12, 0x34]))
            try expect(!invalid.isSettled, "truncated query stays conservative")

            var compressed = DNSTransactionTracker()
            compressed.recordQuery(Data([0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]))
            try expect(!compressed.isSettled, "compressed QNAME stays conservative")

            var multiQuestion = DNSTransactionTracker()
            multiQuestion.recordQuery(dnsPacket(id: 0x5555, qdCount: 2, response: false))
            try expect(!multiQuestion.isSettled, "QDCOUNT != 1 stays conservative")

            var wrongQR = DNSTransactionTracker()
            wrongQR.recordQuery(dnsPacket(id: 0x6666, response: false))
            wrongQR.recordDeliveredResponse(dnsPacket(id: 0x6666, response: false))
            try expect(!wrongQR.isSettled, "query-flagged reply stays conservative")
        }

        run.test("settled_dns_conversations_leave_room_for_concurrent_flows") {
            let retire = NetworkRelayLimits.shouldRetireSettledDNSConversation
            let limit = NetworkRelayLimits.maximumActiveUDPConversations
            try expect(!retire(64, 1), "ordinary DNS sockets stay reusable")
            try expect(!retire(limit - 32, 32), "one free slot per flow is enough")
            try expect(retire(limit - 31, 32), "concurrent flows need more than one free slot")
            try expect(retire(limit, 32), "settled sockets yield at the shared limit")
        }

        run.test("network_relay_limits_leave_capacity_above_previous_guard") {
            try expect(
                NetworkRelayLimits.defaultMaximumActiveRelays >= 4_096,
                "default relay capacity must be at least 4096"
            )
            try expect(
                NetworkRelayLimits.maximumActiveRelays > 0,
                "configured relay capacity must be positive"
            )
            try expectEqual(
                NetworkRelayLimits.estimatedFileDescriptorsPerRelay,
                2,
                "descriptor estimate"
            )
            try expectEqual(
                NetworkRelayLimits.estimatedRelayKinds,
                2,
                "TCP and UDP relay kinds share the descriptor budget"
            )
            try expectEqual(
                NetworkRelayLimits.maximumActiveUDPConversations,
                1_024,
                "UDP conversation limit"
            )
            try expectEqual(
                NetworkRelayLimits.estimatedFileDescriptorsPerUDPConversation,
                2,
                "UDP conversation descriptor estimate"
            )
            try expect(
                NetworkRelayLimits.tcpIdleTimeoutSeconds > NetworkRelayLimits.udpIdleTimeoutSeconds,
                "TCP idle timeout keeps normal long-lived streams usable"
            )
            try expect(
                NetworkRelayLimits.dnsTCPIdleTimeoutSeconds > 0
                    && NetworkRelayLimits.dnsTCPIdleTimeoutSeconds < NetworkRelayLimits.udpIdleTimeoutSeconds,
                "DNS TCP idle timeout bounds unresponsive port 53 relays"
            )
            try expect(
                NetworkRelayLimits.dnsTCPConnectTimeoutSeconds > 0
                    && NetworkRelayLimits.dnsTCPConnectTimeoutSeconds <= NetworkRelayLimits.dnsTCPIdleTimeoutSeconds,
                "DNS TCP connect timeout is bounded"
            )
        }

        run.test("builtin_dns_port_direct_keeps_port53_for_dns_provider_without_breaking_tailnet_or_fakeip") {
            let tailnetRules = try BuiltInTailnetCaptureRule.rules(priority: 0)
            let dnsPort = try BuiltInDirectCaptureRules.dnsPort(priority: tailnetRules.count)
            let appProxy = try CaptureRule(
                id: "app-ai-proxy",
                priority: tailnetRules.count + 1,
                sources: [
                    .applicationIdentifierPattern(
                        try ApplicationIdentifierPatternMatcher(pattern: "com.example.editor")
                    )
                ],
                action: .mihomo(.group("AI Proxy")),
                unavailableFallback: .profileRules
            )
            let domainProxy = try CaptureRule(
                id: "domain-google",
                priority: tailnetRules.count + 2,
                destinations: [.host(try HostMatcher(kind: .suffix, value: "google.com"))],
                action: .mihomo(.group("Default")),
                unavailableFallback: .profileRules
            )
            let catchAll = try CaptureRule(
                id: "default-profile-rules",
                priority: tailnetRules.count + 3,
                action: .mihomo(.profileRules),
                unavailableFallback: .direct
            )
            let rules = try engine(
                rules: tailnetRules + [dnsPort, appProxy, domainProxy, catchAll],
                tailnet: true
            )

            for transportProtocol in [TransportProtocol.udp, .tcp] {
                let publicResolver = rules.evaluate(context(
                    source: flowSource(bundleIdentifier: "com.example.editor"),
                    destination: try FlowDestination(ipAddress: try IPAddress("223.5.5.5"), port: 53),
                    transportProtocol: transportProtocol
                ))
                try expectEqual(publicResolver.action, .direct, "public DNS resolver stays direct")
                try expectEqual(publicResolver.cause, .matchedRule("builtin-dns-port-direct"), "public DNS cause")

                let hostnameLookup = rules.evaluate(context(
                    source: flowSource(bundleIdentifier: "com.example.editor"),
                    destination: try FlowDestination(hostname: "www.google.com", port: 53),
                    transportProtocol: transportProtocol
                ))
                try expectEqual(hostnameLookup.action, .direct, "hostname port 53 lookup stays direct")
                try expectEqual(hostnameLookup.cause, .matchedRule("builtin-dns-port-direct"), "hostname DNS cause")
            }

            // Tailnet MagicDNS IP still reaches Mihomo via BuiltInTailnetCaptureRule.
            let magicDNS = rules.evaluate(context(
                source: flowSource(),
                destination: try FlowDestination(ipAddress: try IPAddress("100.100.100.100"), port: 53),
                transportProtocol: .udp
            ))
            try expectEqual(magicDNS.action, .mihomo(.profileRules), "tailnet MagicDNS stays on Mihomo")

            // Port 53 aimed at a Mihomo fake-IP still reaches Mihomo.
            let fakeIP = rules.evaluate(context(
                source: flowSource(),
                destination: try FlowDestination(
                    hostname: "dns.example.com",
                    ipAddress: try IPAddress("198.18.0.17"),
                    port: 53
                ),
                transportProtocol: .udp
            ))
            try expectEqual(fakeIP.action, .mihomo(.profileRules), "fake-IP port 53 stays on Mihomo")

            // Non-53 ports continue to match their app/domain proxy rules.
            let https = rules.evaluate(context(
                source: flowSource(bundleIdentifier: "com.example.editor"),
                destination: try FlowDestination(hostname: "www.google.com", port: 443),
                transportProtocol: .tcp
            ))
            try expectEqual(https.action, .mihomo(.group("AI Proxy")), "HTTPS still hits proxy rule")
        }

        func bindLoopbackListener(family: Int32, type: Int32) throws -> (fd: Int32, port: UInt16) {
            let fd = Darwin.socket(family, type, 0)
            guard fd >= 0 else {
                throw ExpectationFailure.message("socket failed errno=\(errno)")
            }
            var one: Int32 = 1
            _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
            let bindResult: Int32
            if family == AF_INET {
                var addr = sockaddr_in()
                addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
                addr.sin_family = sa_family_t(AF_INET)
                addr.sin_port = 0
                addr.sin_addr.s_addr = in_addr_t(UInt32(0x7F000001).bigEndian)
                bindResult = withUnsafePointer(to: &addr) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                    }
                }
            } else {
                var addr = sockaddr_in6()
                addr.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
                addr.sin6_family = sa_family_t(AF_INET6)
                addr.sin6_port = 0
                addr.sin6_addr = in6addr_loopback
                bindResult = withUnsafePointer(to: &addr) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
                    }
                }
            }
            guard bindResult == 0 else {
                let code = errno
                Darwin.close(fd)
                throw ExpectationFailure.message("bind failed errno=\(code)")
            }
            if type == SOCK_STREAM {
                guard Darwin.listen(fd, 128) == 0 else {
                    let code = errno
                    Darwin.close(fd)
                    throw ExpectationFailure.message("listen failed errno=\(code)")
                }
            }
            var storage = sockaddr_storage()
            var len = socklen_t(MemoryLayout<sockaddr_storage>.size)
            let nameResult = withUnsafeMutablePointer(to: &storage) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.getsockname(fd, $0, &len)
                }
            }
            guard nameResult == 0 else {
                let code = errno
                Darwin.close(fd)
                throw ExpectationFailure.message("getsockname failed errno=\(code)")
            }
            let port: UInt16
            if family == AF_INET {
                port = withUnsafePointer(to: &storage) { ptr in
                    ptr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
                        UInt16(bigEndian: $0.pointee.sin_port)
                    }
                }
            } else {
                port = withUnsafePointer(to: &storage) { ptr in
                    ptr.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) {
                        UInt16(bigEndian: $0.pointee.sin6_port)
                    }
                }
            }
            return (fd, port)
        }

        run.test("loopback_socket_rejects_non_loopback_and_zero_port") {
            let queue = DispatchQueue(label: "test.loopback.reject")
            let publicIP = try IPAddress("8.8.8.8")
            let loopbackIP = try IPAddress("127.0.0.1")

            let tcpNonLoopback = LoopbackTCPSocket(address: publicIP, port: 7892, queue: queue)
            let tcpDone = DispatchSemaphore(value: 0)
            final class ErrorBox: @unchecked Sendable { var error: Error? }
            let box = ErrorBox()
            queue.async {
                tcpNonLoopback.start(
                    onReady: { _ in tcpDone.signal() },
                    onFailure: { err in
                        box.error = err
                        tcpDone.signal()
                    }
                )
            }
            try expect(tcpDone.wait(timeout: .now() + 2) == .success, "tcp reject completed")
            try expectEqual(
                box.error as? LoopbackSocketError,
                .nonLoopbackAddress("8.8.8.8"),
                "tcp non-loopback rejected"
            )

            let udpNonLoopback = LoopbackUDPSocket(address: publicIP, port: 53, queue: queue)
            try expectThrows(LoopbackSocketError.nonLoopbackAddress("8.8.8.8"), "udp non-loopback") {
                try queue.sync { _ = try udpNonLoopback.start() }
            }

            let udpZeroPort = LoopbackUDPSocket(address: loopbackIP, port: 0, queue: queue)
            try expectThrows(LoopbackSocketError.invalidPort, "udp zero port") {
                try queue.sync { _ = try udpZeroPort.start() }
            }
        }

        run.test("loopback_tcp_socket_round_trip_and_half_close") {
            let server = try bindLoopbackListener(family: AF_INET, type: SOCK_STREAM)
            defer { Darwin.close(server.fd) }

            let payload = Data((0 ..< 131_072).map { UInt8($0 & 0xFF) })
            let serverQueue = DispatchQueue(label: "test.loopback.tcp.server")
            serverQueue.async {
                let clientFD = Darwin.accept(server.fd, nil, nil)
                guard clientFD >= 0 else { return }
                defer { Darwin.close(clientFD) }
                var received = Data()
                var buf = [UInt8](repeating: 0, count: 16_384)
                while true {
                    let n = Darwin.recv(clientFD, &buf, buf.count, 0)
                    if n > 0 {
                        received.append(contentsOf: buf[0 ..< n])
                    } else {
                        break
                    }
                }
                var sent = 0
                received.withUnsafeBytes { raw in
                    guard let base = raw.baseAddress else { return }
                    while sent < received.count {
                        let n = Darwin.send(clientFD, base.advanced(by: sent), received.count - sent, 0)
                        if n > 0 { sent += n } else { break }
                    }
                }
                Darwin.shutdown(clientFD, SHUT_WR)
            }

            let clientQueue = DispatchQueue(label: "test.loopback.tcp.client")
            let socket = LoopbackTCPSocket(
                address: try IPAddress("127.0.0.1"),
                port: server.port,
                queue: clientQueue
            )
            final class ResultBox: @unchecked Sendable {
                var localPort: UInt16?
                var echoed = Data()
                var sawEOF = false
                var error: Error?
            }
            let result = ResultBox()
            let done = DispatchSemaphore(value: 0)

            @Sendable func readLoop() {
                socket.receive(maximumLength: 16_384) { data, isComplete, error in
                    if let error {
                        result.error = error
                        socket.cancel()
                        done.signal()
                        return
                    }
                    if let data, !data.isEmpty {
                        result.echoed.append(data)
                        readLoop()
                    } else if isComplete {
                        result.sawEOF = true
                        socket.cancel()
                        done.signal()
                    }
                }
            }

            clientQueue.async {
                socket.start(
                    onReady: { localPort in
                        result.localPort = localPort
                        readLoop()
                        socket.send(payload) { sendError in
                            if let sendError {
                                result.error = sendError
                                socket.cancel()
                                done.signal()
                                return
                            }
                            socket.sendEOF { eofError in
                                if let eofError {
                                    result.error = eofError
                                    socket.cancel()
                                    done.signal()
                                }
                            }
                        }
                    },
                    onFailure: { error in
                        result.error = error
                        done.signal()
                    }
                )
            }

            try expect(done.wait(timeout: .now() + 5) == .success, "tcp echo finished")
            try expect(result.error == nil, "no tcp error: \(String(describing: result.error))")
            try expect((result.localPort ?? 0) > 0, "local port captured")
            try expect(result.sawEOF, "received peer EOF")
            try expectEqual(result.echoed, payload, "full 128 KiB payload echoed")
        }

        run.test("loopback_tcp_socket_reports_connection_refused") {
            let unused = try bindLoopbackListener(family: AF_INET, type: SOCK_STREAM)
            let closedPort = unused.port
            Darwin.close(unused.fd)

            let queue = DispatchQueue(label: "test.loopback.tcp.refused")
            let socket = LoopbackTCPSocket(
                address: try IPAddress("127.0.0.1"),
                port: closedPort,
                queue: queue
            )
            final class ErrorBox: @unchecked Sendable { var error: Error? }
            let box = ErrorBox()
            let done = DispatchSemaphore(value: 0)
            queue.async {
                socket.start(
                    onReady: { _ in
                        socket.cancel()
                        done.signal()
                    },
                    onFailure: { error in
                        box.error = error
                        done.signal()
                    }
                )
            }
            try expect(done.wait(timeout: .now() + 2) == .success, "refused connect finished")
            guard case let .posix(code, operation)? = box.error as? LoopbackSocketError else {
                throw ExpectationFailure.message("expected posix error, got \(String(describing: box.error))")
            }
            try expectEqual(operation, "connect", "connect op")
            try expectEqual(code, ECONNREFUSED, "ECONNREFUSED")
        }

        run.test("loopback_udp_socket_round_trip_ipv4_and_ipv6") {
            for (family, host) in [(AF_INET, "127.0.0.1"), (AF_INET6, "::1")] {
                let server = try bindLoopbackListener(family: family, type: SOCK_DGRAM)
                defer { Darwin.close(server.fd) }

                let serverQueue = DispatchQueue(label: "test.loopback.udp.server.\(host)")
                serverQueue.async {
                    var buf = [UInt8](repeating: 0, count: 2_048)
                    var peer = sockaddr_storage()
                    var peerLen = socklen_t(MemoryLayout<sockaddr_storage>.size)
                    let n = withUnsafeMutablePointer(to: &peer) { ptr in
                        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                            Darwin.recvfrom(server.fd, &buf, buf.count, 0, $0, &peerLen)
                        }
                    }
                    guard n > 0 else { return }
                    _ = withUnsafePointer(to: &peer) { ptr in
                        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                            Darwin.sendto(server.fd, &buf, n, 0, $0, peerLen)
                        }
                    }
                }

                let clientQueue = DispatchQueue(label: "test.loopback.udp.client.\(host)")
                let socket = LoopbackUDPSocket(
                    address: try IPAddress(host),
                    port: server.port,
                    queue: clientQueue
                )
                let request = Data("hello-loopback-\(host)".utf8)
                final class UDPResultBox: @unchecked Sendable {
                    var localPort: UInt16?
                    var reply: Data?
                    var error: Error?
                }
                let result = UDPResultBox()
                let done = DispatchSemaphore(value: 0)
                clientQueue.async {
                    do {
                        result.localPort = try socket.start()
                        socket.receiveMessage(maximumLength: 2_048) { data, error in
                            result.reply = data
                            result.error = error
                            socket.cancel()
                            done.signal()
                        }
                        socket.send(request) { error in
                            if let error {
                                result.error = error
                                socket.cancel()
                                done.signal()
                            }
                        }
                    } catch {
                        result.error = error
                        done.signal()
                    }
                }
                try expect(done.wait(timeout: .now() + 2) == .success, "udp echo \(host) finished")
                try expect(result.error == nil, "no udp error: \(String(describing: result.error))")
                try expect((result.localPort ?? 0) > 0, "udp local port captured")
                try expectEqual(result.reply, request, "udp payload echoed \(host)")
            }
        }

        run.test("loopback_sockets_deinit_safely_without_explicit_cancel") {
            let udpServer = try bindLoopbackListener(family: AF_INET, type: SOCK_DGRAM)
            defer { Darwin.close(udpServer.fd) }
            let tcpServer = try bindLoopbackListener(family: AF_INET, type: SOCK_STREAM)
            defer { Darwin.close(tcpServer.fd) }

            let queue = DispatchQueue(label: "test.loopback.deinit")
            let loopback = try IPAddress("127.0.0.1")
            try queue.sync {
                let udp = LoopbackUDPSocket(address: loopback, port: udpServer.port, queue: queue)
                _ = try udp.start()
                // Intentionally drop `udp` without calling `cancel()`.
            }
            final class TCPHolder: @unchecked Sendable { var tcp: LoopbackTCPSocket? }
            let holder = TCPHolder()
            let connected = DispatchSemaphore(value: 0)
            queue.async {
                let tcp = LoopbackTCPSocket(
                    address: loopback,
                    port: tcpServer.port,
                    queue: queue
                )
                holder.tcp = tcp
                tcp.start(
                    onReady: { _ in
                        // Drop `tcp` without explicit `cancel()`; `deinit` must tear down
                        // suspended DispatchSources cleanly without libdispatch aborting.
                        holder.tcp = nil
                        connected.signal()
                    },
                    onFailure: { _ in
                        holder.tcp = nil
                        connected.signal()
                    }
                )
            }
            try expect(connected.wait(timeout: .now() + 2) == .success, "tcp deinit test completed")
            queue.sync {}
        }

        run.test("ip_address_parse_and_network_bitmask_edges") {
            try expect(IPAddress.parse("01.2.3.4") == nil, "leading zero octet rejected")
            try expect(IPAddress.parse("256.0.0.1") == nil, "overflow octet rejected")
            try expect(IPAddress.parse("stun.chat.bilibili.com") == nil, "hostname rejected")
            guard let v4 = IPAddress.parse("192.168.1.42") else {
                throw ExpectationFailure.message("valid v4")
            }
            try expect(v4.isPrivate, "v4 private")
            try expectEqual(v4.presentation, "192.168.1.42", "v4 presentation")
            guard let mapped = IPAddress.parse("::ffff:192.168.1.42") else {
                throw ExpectationFailure.message("v4-mapped v6")
            }
            try expect(mapped.isPrivate, "v4-mapped v6 private")
            guard let ula = IPAddress.parse("fd7a:115c:a1e0::1") else {
                throw ExpectationFailure.message("tailscale ULA")
            }
            try expect(ula.isTailnetULA, "tailscale ULA detected")
            let allV4 = try IPNetwork("0.0.0.0/0")
            try expect(allV4.contains(v4), "/0 matches v4")
            try expect(!allV4.contains(ula), "/0 v4 rejects v6")
            let exactV4 = try IPNetwork("192.168.1.42/32")
            try expect(exactV4.contains(v4), "/32 exact match")
            let v6_64 = try IPNetwork("2001:db8:1:2::/64")
            let v6_65 = try IPNetwork("2001:db8:1:2:8000::/65")
            let v6Hit = try IPAddress("2001:db8:1:2:8000::1")
            let v6Miss = try IPAddress("2001:db8:1:2:7fff::1")
            try expect(v6_64.contains(v6Hit) && v6_64.contains(v6Miss), "/64 covers both halves")
            try expect(v6_65.contains(v6Hit) && !v6_65.contains(v6Miss), "/65 splits boundary")
        }

        run.test("late callbacks cannot reactivate a finished relay") {
            for terminal in [AppRoutingRelayState.failed, .completed] {
                var limiter = AppRoutingRelayReportLimiter()
                try expectEqual(limiter.decision(for: .relaying, nowNanoseconds: 1), .emit, "first sample")
                try expectEqual(
                    limiter.decision(for: .relaying, nowNanoseconds: 2),
                    .schedule(afterNanoseconds: AppRoutingRelayReportLimiter.defaultMinimumIntervalNanoseconds - 1),
                    "trailing sample"
                )
                try expectEqual(limiter.decision(for: terminal, nowNanoseconds: 3), .emit, "terminal")
                try expect(!limiter.shouldEmitScheduledReport(nowNanoseconds: .max), "cancel trailing sample")
                for state in [AppRoutingRelayState.ready, .relaying, .connecting, .completed, .failed] {
                    try expectEqual(limiter.decision(for: state, nowNanoseconds: .max), .suppress, "late callback")
                }
            }
        }

        run.test("activity_ring_in_place_update_and_cursor_batch_ordering") {
            let ring = BoundedAppRoutingActivityRing(capacity: 64)
            let now = Date()
            let src = AppRoutingActivitySource(processIdentifier: 42, userIdentifier: 501, signingIdentifier: "com.example.app")
            let dst = AppRoutingActivityDestination(hostname: "example.com", ipAddress: "93.184.216.34", port: 443)
            let dec = FlowTrafficDecision(disposition: .mihomo(.profileRules), reason: .rule(.matchedRule("r1")))
            let id1 = UUID()
            let id2 = UUID()
            let id3 = UUID()
            for (idx, id) in [id1, id2, id3].enumerated() {
                ring.upsert(AppRoutingActivity(
                    flowIdentifier: id,
                    configurationRevision: 1,
                    startedAt: now,
                    source: src,
                    destination: dst,
                    transportProtocol: .tcp,
                    decision: dec,
                    configuredAction: .mihomo(.profileRules),
                    effectiveAction: .mihomo(.profileRules),
                    relayState: idx == 0 ? .completed : .relaying,
                    uploadBytes: UInt64(idx * 10)
                ))
            }
            let beforeUpdateCursor = ring.latestSequence
            let updated = ring.update(flowIdentifier: id2) { act in
                act.uploadBytes = 999
            }
            try expectEqual(updated?.uploadBytes, 999, "live in-place update applied")
            try expectEqual(ring.activeCount, 2, "live flow stays active")
            let batch1 = ring.batch(after: beforeUpdateCursor, limit: 10)
            try expectEqual(batch1.activities.map(\.flowIdentifier), [id2], "cursor returns only updated active")
            let finished = ring.update(flowIdentifier: id2) { act in
                act.relayState = .completed
                act.endedAt = now
            }
            try expectEqual(finished?.relayState, .completed, "transition to history")
            try expectEqual(ring.activeCount, 1, "active count decremented")
            try expectEqual(ring.historyCount, 2, "history count incremented")
            let batch2 = ring.batch(after: batch1.nextCursor, limit: 10)
            try expectEqual(batch2.activities.map(\.flowIdentifier), [id2], "cursor sees history transition")

            ring.update(flowIdentifier: id1) { $0.relayLocalPort = 31001 }
            ring.update(flowIdentifier: id3) { $0.relayLocalPort = 31003 }
            ring.update(flowIdentifier: id2) { $0.relayLocalPort = 0 }
            try expectEqual(batch2.activities.first?.relayLocalPort, nil, "returned snapshot stays unchanged")
            let first = ring.portBatch(after: batch2.nextCursor, limit: 1)
            try expectEqual(first.entries.map(\.relayLocalPort), [31001], "history precedes newer live flow")
            try expect(first.hasMore, "live port remains")
            let last = ring.portBatch(after: first.nextCursor, limit: 1)
            try expectEqual(last.entries.map(\.relayLocalPort), [31003], "resume at live port")
            try expect(!last.hasMore, "zero port does not create another page")
            try expectEqual(last.nextCursor, ring.latestSequence, "advance past trailing zero port")
            let full = ring.batch(after: first.nextCursor, limit: 1)
            try expectEqual(full.activities.map(\.flowIdentifier), [id3], "same order for full records")
            try expect(full.hasMore, "full page includes flows without a usable port")
            try expectEqual(ring.portBatch(after: .max, limit: 1).nextCursor, ring.latestSequence, "restart cursor")
        }

        run.test("loopback_udp_scatter_gather_header_payload_and_burst") {
            let server = try bindLoopbackListener(family: AF_INET, type: SOCK_DGRAM)
            defer { Darwin.close(server.fd) }
            let serverQueue = DispatchQueue(label: "test.loopback.udp.sg.server")
            serverQueue.async {
                var buf = [UInt8](repeating: 0, count: 2_048)
                var peer = sockaddr_storage()
                for _ in 0 ..< 8 {
                    var peerLen = socklen_t(MemoryLayout<sockaddr_storage>.size)
                    let n = withUnsafeMutablePointer(to: &peer) { ptr in
                        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                            Darwin.recvfrom(server.fd, &buf, buf.count, 0, sa, &peerLen)
                        }
                    }
                    if n <= 0 { break }
                    _ = withUnsafePointer(to: &peer) { ptr in
                        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                            Darwin.sendto(server.fd, &buf, n, 0, sa, peerLen)
                        }
                    }
                }
            }

            let queue = LoopbackRelayQueuePool.shared.nextQueue()
            let socket = LoopbackUDPSocket(address: try IPAddress("127.0.0.1"), port: server.port, queue: queue)
            let header = try SOCKS5Codec.encodeUDPHeader(
                destination: SOCKS5Endpoint(address: SOCKS5Address(ipAddress: try IPAddress("198.18.0.5")), port: 3478)
            )
            let payload = Data("scatter-gather-payload".utf8)
            let expected = header + payload

            final class BurstBox: @unchecked Sendable {
                var hadWriteSourceAtStart = false
                var monitoredBlockedSends = 0
                var received = 0
                var error: Error?
            }
            let box = BurstBox()
            let done = DispatchSemaphore(value: 0)
            @Sendable func sendNext(_ remaining: Int) {
                if remaining == 0 {
                    socket.cancel()
                    done.signal()
                    return
                }
                // Force two separate waits for writability after the first successful send.
                let block = remaining == 7 || remaining == 5
                socket.blockNextSend = block
                socket.send(header: header, payload: payload) { err in
                    if block && socket.hasWriteSource { box.monitoredBlockedSends += 1 }
                    if let err {
                        box.error = err
                        socket.cancel()
                        done.signal()
                        return
                    }
                    socket.receiveMessage(maximumLength: 2_048) { data, err in
                        if let err {
                            box.error = err
                            socket.cancel()
                            done.signal()
                            return
                        }
                        if data == expected {
                            box.received += 1
                        }
                        sendNext(remaining - 1)
                    }
                }
            }
            queue.async {
                do {
                    _ = try socket.start()
                    box.hadWriteSourceAtStart = socket.hasWriteSource
                    sendNext(8)
                } catch {
                    box.error = error
                    done.signal()
                }
            }
            try expect(done.wait(timeout: .now() + 2) == .success, "scatter-gather burst finished")
            try expect(box.error == nil, "no scatter-gather error: \(String(describing: box.error))")
            try expectEqual(box.received, 8, "all 8 scatter-gather datagrams echoed intact")
            try expect(!box.hadWriteSourceAtStart, "UDP starts without a write source")
            try expectEqual(box.monitoredBlockedSends, 2, "both blocked writes resume with monitoring")
        }

        run.test("socks5_decoder_take_remaining_data_releases_retained_payload") {
            var payload = Data([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x1F, 0x90])
            let tail = Data(repeating: 0x5A, count: 4_096)
            payload.append(tail)
            var decoder = SOCKS5CommandReplyDecoder()
            let reply = try decoder.append(payload)
            try expect(reply != nil, "reply parsed")
            try expectEqual(decoder.remainingData, tail, "coalesced tail present")
            let taken = decoder.takeRemainingData()
            try expectEqual(taken, tail, "taken tail matches")
            try expect(decoder.remainingData.isEmpty, "decoder released retained payload")

            decoder.reset()
            _ = try decoder.append(payload)
            decoder.reset()
            try expect(decoder.takeRemainingData().isEmpty, "cancel before flow open discards early data")
        }

        run.test("dynamic_relay_schedule_adapts_to_pressure_load_and_dns_profile") {
            let normal = DynamicRelaySchedule.resolve(
                memoryPressure: .normal,
                activeRelays: 10,
                maximumActiveRelays: 4_096,
                activeUDPSessions: 4,
                udpProfile: .general
            )
            try expectEqual(normal.effectivePressure, .normal, "normal pressure")
            try expectEqual(normal.tcpIdleTimeoutSeconds, NetworkRelayLimits.tcpIdleTimeoutSeconds, "normal tcp idle")
            try expectEqual(normal.tcpReadChunkBytes, 65_536, "normal chunk")
            try expectEqual(normal.activityReportIntervalNanoseconds, 250_000_000, "low-load 250ms")

            let highLoad = DynamicRelaySchedule.resolve(
                memoryPressure: .normal,
                activeRelays: 3_000,
                maximumActiveRelays: 4_096,
                activeUDPSessions: 64,
                udpProfile: .general
            )
            try expectEqual(highLoad.effectivePressure, .elevated, "70%+ load elevates pressure")
            try expectEqual(highLoad.tcpIdleTimeoutSeconds, NetworkRelayLimits.tcpIdleTimeoutSeconds, "elevated keeps long-idle tcp connections alive")
            try expectEqual(highLoad.tcpReadChunkBytes, 32_768, "elevated chunk")
            try expect(highLoad.udpMaxOutboundBytes < 2 * 1_024 * 1_024, "udp per-session cap scales down")
            try expectEqual(highLoad.activityReportIntervalNanoseconds, 2_000_000_000, "high-load report interval backs off")

            let critical = DynamicRelaySchedule.resolve(
                memoryPressure: .critical,
                activeRelays: 10,
                maximumActiveRelays: 4_096,
                activeUDPSessions: 4,
                udpProfile: .general
            )
            try expectEqual(critical.effectivePressure, .critical, "critical memory pressure")
            try expectEqual(critical.tcpIdleTimeoutSeconds, 300, "critical tcp idle")
            try expectEqual(critical.tcpReadChunkBytes, 16_384, "critical chunk")
            try expectEqual(critical.activityHistoryCap, 64, "critical history cap")

            let dns = DynamicRelaySchedule.resolve(
                memoryPressure: .normal,
                activeRelays: 10,
                maximumActiveRelays: 4_096,
                activeUDPSessions: 1,
                udpProfile: .dns
            )
            try expectEqual(dns.udpMaxOutboundBytes, 128 * 1_024, "dns lightweight outbound budget")
            try expectEqual(dns.udpMaxResponseBytes, 256 * 1_024, "dns burst-safe response budget")
            try expectEqual(dns.udpIdleTimeoutSeconds, 15, "dns short idle timeout")
            try expectEqual(dns.udpEmptyLingerSeconds, 5, "dns short empty linger")
        }

        run.test("global_udp_byte_budget_bounds_and_releases") {
            let budget = GlobalUDPByteBudget(limitBytes: 128 * 1_024)
            try expect(budget.reserve(bytes: 100 * 1_024), "first reserve ok")
            try expect(!budget.reserve(bytes: 40 * 1_024), "exceeding global limit rejected")
            try expectEqual(budget.currentUsedBytes, 100 * 1_024, "used bytes accurate")
            budget.release(bytes: 100 * 1_024)
            try expectEqual(budget.currentUsedBytes, 0, "released back to zero")
            try expect(budget.reserve(bytes: 40 * 1_024), "reserve succeeds after release")
        }

        run.test("tcp_handshake_deadlines_separate_stripes_and_intervals") {
            let first = LoopbackRelayQueuePool.shared.acquireLeastLoadedStripe()
            let second = LoopbackRelayQueuePool.shared.acquireLeastLoadedStripe()
            defer {
                first.release()
                second.release()
            }
            let index = first.stripeIndex
            let short = TCPHandshakeDeadlines.forStripe(index)
            let long = TCPHandshakeDeadlines.forStripe(index, seconds: 30)
            try expect(short === TCPHandshakeDeadlines.forStripe(index, seconds: 10), "share short interval")
            try expect(long === TCPHandshakeDeadlines.forStripe(index, seconds: 30), "share long interval")
            try expect(short !== long, "independent wake for each interval")
            try expect(short !== TCPHandshakeDeadlines.forStripe(second.stripeIndex), "separate short queues")
            try expect(long !== TCPHandshakeDeadlines.forStripe(second.stripeIndex, seconds: 30), "separate long queues")

            let custom = TCPHandshakeDeadlines.forStripe(index, seconds: 0)
            let fired = DispatchSemaphore(value: 0)
            let unexpected = DispatchSemaphore(value: 0)
            let id = UUID()
            first.queue.sync {
                long.schedule(id: id, on: first.queue) { unexpected.signal() }
                custom.schedule(id: id, on: first.queue) { fired.signal() }
                long.cancel(id: id)
            }
            try withExtendedLifetime(custom) {
                try expect(fired.wait(timeout: .now() + 3) == .success, "custom timeout remains independent")
                try expect(unexpected.wait(timeout: .now()) == .timedOut, "no early long timeout")
            }
        }

        run.test("tcp_handshake_cancellation_releases_captures_before_deadline") {
            final class Marker: Sendable {}
            let queue = DispatchQueue(label: "test.handshake.cancel")
            let deadlines = TCPHandshakeDeadlines()
            try queue.sync {
                for _ in 0 ..< 256 {
                    let id = UUID()
                    weak var retained: Marker?
                    do {
                        let marker = Marker()
                        retained = marker
                        deadlines.schedule(id: id, on: queue) { withExtendedLifetime(marker) {} }
                    }
                    try expect(retained != nil, "pending handshake holds its callback")
                    deadlines.cancel(id: id)
                    try expect(retained == nil, "cancel releases the callback immediately")
                }
            }
        }

        run.test("tcp_handshake_deadlines_survive_cancellation_and_reentrant_registration") {
            let queue = DispatchQueue(label: "test.handshake.expiry")
            let interval = DispatchTimeInterval.milliseconds(50)
            let deadlines = TCPHandshakeDeadlines(interval: interval)
            let first = DispatchSemaphore(value: 0)
            let second = DispatchSemaphore(value: 0)
            let unexpected = DispatchSemaphore(value: 0)
            let cancelled = (0 ..< 256).map { _ in UUID() }
            try queue.sync {
                for id in cancelled {
                    deadlines.schedule(id: id, on: queue) { unexpected.signal() }
                }
                try expect(deadlines.pendingCapacity >= cancelled.count, "burst grew the table")
                for id in cancelled { deadlines.cancel(id: id) }
            }
            let firstDue = DispatchTime.now() + interval
            queue.async {
                deadlines.schedule(id: UUID(), on: queue) {
                    if DispatchTime.now() < firstDue { unexpected.signal() }
                    let nextDue = DispatchTime.now() + interval
                    deadlines.schedule(id: UUID(), on: queue) {
                        if DispatchTime.now() < nextDue { unexpected.signal() }
                        second.signal()
                    }
                    first.signal()
                }
            }
            try withExtendedLifetime(deadlines) {
                try expect(first.wait(timeout: .now() + 3) == .success, "first handshake expired")
                try expect(second.wait(timeout: .now() + 3) == .success, "nested handshake expired")
                try queue.sync {
                    try expect(deadlines.pendingCapacity <= 64, "idle wake released burst storage")
                }
                try expect(unexpected.wait(timeout: .now()) == .timedOut, "no early or cancelled callback")
                try expect(first.wait(timeout: .now()) == .timedOut, "first deadline fired once")
                try expect(second.wait(timeout: .now()) == .timedOut, "nested deadline fired once")
            }
        }

        run.test("loopback_queue_pool_least_loaded_and_coalesced_idle_sweeper") {
            let pool = LoopbackRelayQueuePool(stripeCount: 4, labelPrefix: "test.pool.dynamic")
            let lease0 = pool.acquireLeastLoadedStripe()
            let lease1 = pool.acquireLeastLoadedStripe()
            let lease2 = pool.acquireLeastLoadedStripe()
            let lease3 = pool.acquireLeastLoadedStripe()
            try expectEqual(
                Set([lease0.stripeIndex, lease1.stripeIndex, lease2.stripeIndex, lease3.stripeIndex]).count,
                4,
                "first 4 leases spread across all 4 stripes"
            )
            // Release stripe of lease1; next lease must pick that freed stripe (load 0 vs 1).
            let freed = lease1.stripeIndex
            lease1.release()
            let lease4 = pool.acquireLeastLoadedStripe()
            try expectEqual(lease4.stripeIndex, freed, "picks least-loaded stripe")

            // Coalesced idle sweeper fires and suspends cleanly when empty.
            let fired = DispatchSemaphore(value: 0)
            let relayID = UUID()
            let stripe = lease0.stripeIndex
            let startNs = DispatchTime.now().uptimeNanoseconds
            lease0.queue.async {
                pool.registerIdleCheck(
                    stripeIndex: stripe,
                    id: relayID,
                    sweepIntervalNanoseconds: 50_000_000,
                    lastActivity: { startNs },
                    timeoutNanoseconds: { 80_000_000 },
                    onTimeout: { fired.signal() }
                )
            }
            try expect(fired.wait(timeout: .now() + 2) == .success, "coalesced sweeper expired idle relay")
            try expectEqual(pool.activeTimerStripeCount(), 0, "timer suspends when stripe empties")
            lease0.release()
            lease2.release()
            lease3.release()
            lease4.release()
        }

        run.test("activity_ring_port_batch_and_pressure_trim") {
            let ring = BoundedAppRoutingActivityRing(capacity: 100)
            let decision = FlowTrafficDecision(
                disposition: .mihomo(.profileRules),
                reason: .rule(.matchedRule("default-profile-rules"))
            )
            let source = AppRoutingActivitySource(
                processIdentifier: 100,
                userIdentifier: 501,
                executablePath: "/Applications/Safari.app/Contents/MacOS/Safari",
                bundleIdentifier: "com.apple.Safari"
            )
            let dest = AppRoutingActivityDestination(hostname: "example.com", ipAddress: "93.184.216.34", port: 443)
            for idx in 0..<20 {
                let state: AppRoutingRelayState = idx < 10 ? .completed : .relaying
                let activity = AppRoutingActivity(
                    configurationRevision: 1,
                    startedAt: Date(),
                    endedAt: state == .completed ? Date() : nil,
                    source: source,
                    destination: dest,
                    transportProtocol: .tcp,
                    decision: decision,
                    configuredAction: .mihomo(.profileRules),
                    effectiveAction: .mihomo(.profileRules),
                    relayState: state,
                    relayLocalPort: UInt16(30_000 + idx)
                )
                _ = ring.upsert(activity)
            }
            let page1 = ring.portBatch(after: 0, limit: 8)
            try expectEqual(page1.entries.count, 8, "page1 limit")
            try expect(page1.hasMore, "page1 hasMore")
            try expectEqual(page1.entries[0].process, "Safari", "exec basename")
            try expectEqual(page1.entries[0].matcher, "com.apple.Safari", "bundle matcher")
            for pair in zip(page1.entries, page1.entries.dropFirst()) {
                try expect(pair.0.sequence < pair.1.sequence, "ascending sequence")
            }
            let page2 = ring.portBatch(after: page1.nextCursor, limit: 20)
            try expectEqual(page2.entries.count, 12, "page2 remaining entries")
            try expect(!page2.hasMore, "page2 complete")

            ring.trimHistory(maximumEntries: 3, compactBacking: true)
            try expectEqual(ring.count, 13, "10 active preserved + 3 history retained")
        }

        let total = run.passed + run.failed
        print("\(run.passed) passed, \(run.failed) failed, \(total) total")
        if run.failed > 0 {
            exit(1)
        }
    }
}
