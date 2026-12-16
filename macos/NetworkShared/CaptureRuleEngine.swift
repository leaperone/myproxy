import Foundation

public enum BuiltInBypassReason: String, Codable, Hashable, Sendable {
    case trustedmyproxyComponent
    case privateNetwork
    case loopback
    case linkLocal
    case localHostname
    case multicast
    case unspecifiedAddress
}

public enum RuleDecisionCause: Codable, Hashable, Sendable {
    case builtInBypass(BuiltInBypassReason)
    case matchedRule(String)
    case defaultDirect
}

/// The strength of the identity check that selected a source matcher.
///
/// This deliberately describes the check without exporting the audit token,
/// designated-requirement text, or executable hash used to perform it.
public enum RuleSourceIdentityAssurance: String, Codable, Hashable, Sendable {
    case verifiedCodeSignatureRequirement
    case identifierPattern
    case exactExecutablePath
    case exactExecutablePathAndCodeSignatureRequirement
    case exactExecutablePathAndSHA256
    case exactExecutablePathCodeSignatureRequirementAndSHA256
    case exactAuditToken
    case exactProcessStartTimeAndExecutablePath
    case exactUserIdentifier
}

public enum RuleApplicationIdentifierField: String, Codable, Hashable, Sendable {
    case bundleIdentifier
    case signingIdentifier
    case executableName
}

/// Privacy-bounded, display-safe details for an application matcher.
public struct RuleApplicationSourceEvidence: Codable, Hashable, Sendable {
    public static let maximumIdentifierLength = 255

    public let signingIdentifier: String?
    public let teamIdentifier: String?
    public let bundleIdentifier: String?

    public init(
        signingIdentifier: String?,
        teamIdentifier: String?,
        bundleIdentifier: String?
    ) {
        self.signingIdentifier = Self.bounded(signingIdentifier)
        self.teamIdentifier = Self.bounded(teamIdentifier)
        self.bundleIdentifier = Self.bounded(bundleIdentifier)
    }

    private enum CodingKeys: String, CodingKey {
        case signingIdentifier
        case teamIdentifier
        case bundleIdentifier
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            signingIdentifier: try container.decodeIfPresent(String.self, forKey: .signingIdentifier),
            teamIdentifier: try container.decodeIfPresent(String.self, forKey: .teamIdentifier),
            bundleIdentifier: try container.decodeIfPresent(String.self, forKey: .bundleIdentifier)
        )
    }

    private static func bounded(_ value: String?) -> String? {
        value.map { String($0.prefix(maximumIdentifierLength)) }
    }
}

public struct RuleApplicationPatternEvidence: Codable, Hashable, Sendable {
    public static let maximumPatternLength = 255

    public let pattern: String
    public let matchedField: RuleApplicationIdentifierField

    public init(pattern: String, matchedField: RuleApplicationIdentifierField) {
        self.pattern = String(pattern.prefix(Self.maximumPatternLength))
        self.matchedField = matchedField
    }

    private enum CodingKeys: String, CodingKey {
        case pattern
        case matchedField
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            pattern: try container.decode(String.self, forKey: .pattern),
            matchedField: try container.decode(RuleApplicationIdentifierField.self, forKey: .matchedField)
        )
    }
}

public struct RuleExecutableSourceEvidence: Codable, Hashable, Sendable {
    public static let maximumPathLength = 1_024

    public let canonicalPath: String
    public let assurance: RuleSourceIdentityAssurance

    public init(canonicalPath: String, assurance: RuleSourceIdentityAssurance) {
        self.canonicalPath = String(canonicalPath.prefix(Self.maximumPathLength))
        self.assurance = assurance
    }

    private enum CodingKeys: String, CodingKey {
        case canonicalPath
        case assurance
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            canonicalPath: try container.decode(String.self, forKey: .canonicalPath),
            assurance: try container.decode(RuleSourceIdentityAssurance.self, forKey: .assurance)
        )
    }
}

public struct RuleProcessInstanceSourceEvidence: Codable, Hashable, Sendable {
    public static let maximumPathLength = 1_024

    public let processIdentifier: Int32
    public let canonicalExecutablePath: String?
    public let assurance: RuleSourceIdentityAssurance

    public init(
        processIdentifier: Int32,
        canonicalExecutablePath: String?,
        assurance: RuleSourceIdentityAssurance
    ) {
        self.processIdentifier = processIdentifier
        self.canonicalExecutablePath = canonicalExecutablePath.map {
            String($0.prefix(Self.maximumPathLength))
        }
        self.assurance = assurance
    }

    private enum CodingKeys: String, CodingKey {
        case processIdentifier
        case canonicalExecutablePath
        case assurance
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            processIdentifier: try container.decode(Int32.self, forKey: .processIdentifier),
            canonicalExecutablePath: try container.decodeIfPresent(
                String.self,
                forKey: .canonicalExecutablePath
            ),
            assurance: try container.decode(RuleSourceIdentityAssurance.self, forKey: .assurance)
        )
    }
}

public enum RuleSourceMatchEvidence: Codable, Hashable, Sendable {
    case unconstrained
    case application(RuleApplicationSourceEvidence)
    case applicationIdentifierPattern(RuleApplicationPatternEvidence)
    case executable(RuleExecutableSourceEvidence)
    case processInstance(RuleProcessInstanceSourceEvidence)
    case userID(UInt32)

    public var identityAssurance: RuleSourceIdentityAssurance? {
        switch self {
        case .unconstrained:
            nil
        case .application:
            .verifiedCodeSignatureRequirement
        case .applicationIdentifierPattern:
            .identifierPattern
        case let .executable(executable):
            executable.assurance
        case let .processInstance(process):
            process.assurance
        case .userID:
            .exactUserIdentifier
        }
    }
}

public struct RuleHostDestinationEvidence: Codable, Hashable, Sendable {
    public static let maximumHostLength = 253

    public let kind: HostMatcher.Kind
    public let value: String

    public init(kind: HostMatcher.Kind, value: String) {
        self.kind = kind
        self.value = String(value.prefix(Self.maximumHostLength))
    }

    private enum CodingKeys: String, CodingKey {
        case kind
        case value
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            kind: try container.decode(HostMatcher.Kind.self, forKey: .kind),
            value: try container.decode(String.self, forKey: .value)
        )
    }
}

public struct RuleHostPatternDestinationEvidence: Codable, Hashable, Sendable {
    public static let maximumPatternLength = 253

    public let pattern: String

    public init(pattern: String) {
        self.pattern = String(pattern.prefix(Self.maximumPatternLength))
    }

    private enum CodingKeys: String, CodingKey {
        case pattern
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.init(pattern: try container.decode(String.self, forKey: .pattern))
    }
}

public enum RuleDestinationMatchEvidence: Codable, Hashable, Sendable {
    case unconstrained
    case ip(IPAddress)
    case network(IPNetwork)
    case host(RuleHostDestinationEvidence)
    case hostPattern(RuleHostPatternDestinationEvidence)
}

public enum RuleProtocolMatchEvidence: Codable, Hashable, Sendable {
    case unconstrained
    case exact(TransportProtocol)
}

public enum RulePortMatchEvidence: Codable, Hashable, Sendable {
    case unconstrained
    case range(PortRange)
}

public enum RuleContextUnavailableReason: String, Codable, Hashable, Sendable {
    case missingSourceApplicationAuditToken
    case sourceIdentityResolutionFailed
    case sourceIdentityAuditTokenMismatch
    case sourceSigningIdentifierMismatch
    case emptyRemoteHost
    case invalidRemotePort
    case unsupportedRemoteEndpoint
}

public enum CaptureRuleEvaluationOutcome: String, Codable, Hashable, Sendable {
    case matchedRule
    case builtInBypass
    case defaultDirect
    case captureDisabled
    case configurationUnavailable
    case contextUnavailable
}

/// Structured evidence explaining why a capture decision was made.
///
/// Matcher fields contain only the selected, user-configured condition. Secret
/// identity material and payload data are never copied into this object. String
/// fields are capped before crossing the Network Extension control channel.
public struct CaptureRuleDecisionEvidence: Codable, Hashable, Sendable {
    public let outcome: CaptureRuleEvaluationOutcome
    public let source: RuleSourceMatchEvidence?
    public let destination: RuleDestinationMatchEvidence?
    public let transportProtocol: RuleProtocolMatchEvidence?
    public let destinationPort: RulePortMatchEvidence?
    public let builtInBypassReason: BuiltInBypassReason?
    public let contextUnavailableReason: RuleContextUnavailableReason?

    public init(
        outcome: CaptureRuleEvaluationOutcome,
        source: RuleSourceMatchEvidence? = nil,
        destination: RuleDestinationMatchEvidence? = nil,
        transportProtocol: RuleProtocolMatchEvidence? = nil,
        destinationPort: RulePortMatchEvidence? = nil,
        builtInBypassReason: BuiltInBypassReason? = nil,
        contextUnavailableReason: RuleContextUnavailableReason? = nil
    ) {
        self.outcome = outcome
        self.source = source
        self.destination = destination
        self.transportProtocol = transportProtocol
        self.destinationPort = destinationPort
        self.builtInBypassReason = builtInBypassReason
        self.contextUnavailableReason = contextUnavailableReason
    }
}

public struct RuleDecision: Codable, Hashable, Sendable {
    public let action: CaptureAction
    public let unavailableFallback: UnavailableFallback
    public let cause: RuleDecisionCause
    public let evidence: CaptureRuleDecisionEvidence?

    public init(
        action: CaptureAction,
        unavailableFallback: UnavailableFallback,
        cause: RuleDecisionCause,
        evidence: CaptureRuleDecisionEvidence? = nil
    ) {
        self.action = action
        self.unavailableFallback = unavailableFallback
        self.cause = cause
        self.evidence = evidence
    }
}

/// Security-critical bypasses are compiled into the engine and are deliberately
/// absent from user configuration snapshots.
public struct BuiltInBypassPolicy: Sendable {
    public let capturePrivateNetworks: Bool
    /// The embedded Tailscale node is on: its IPv6 prefix reaches the rules
    /// that send it to the node instead of the native path.
    public let tailnet: Bool

    public init(capturePrivateNetworks: Bool = false, tailnet: Bool = false) {
        self.capturePrivateNetworks = capturePrivateNetworks
        self.tailnet = tailnet
    }

    public func reason(for context: FlowContext) -> BuiltInBypassReason? {
        if context.source.isTrustedMyproxyComponent {
            return .trustedmyproxyComponent
        }
        if let address = context.destination.ipAddress {
            if address.isPrivate && !capturePrivateNetworks && !(tailnet && address.isTailnetULA) {
                return .privateNetwork
            }
            if address.isLoopback { return .loopback }
            if address.isLinkLocal { return .linkLocal }
            if address.isMulticast { return .multicast }
            if address.isUnspecified { return .unspecifiedAddress }
        }
        if let hostname = context.destination.hostname,
           Self.isLocalHostname(hostname) {
            return .localHostname
        }
        return nil
    }

    static func isLocalNormalizedHostname(_ normalizedUTF8: [UInt8]) -> Bool {
        guard !normalizedUTF8.isEmpty else { return false }
        return equalsLiteral(normalizedUTF8, "localhost")
            || hasLiteralSuffix(normalizedUTF8, ".local")
            || hasLiteralSuffix(normalizedUTF8, ".lan")
            || hasLiteralSuffix(normalizedUTF8, ".localdomain")
            || hasLiteralSuffix(normalizedUTF8, ".home.arpa")
    }

    private static func isLocalHostname(_ hostname: String) -> Bool {
        let normalized = normalizeHostnameBytes(hostname)
        return isLocalNormalizedHostname(normalized.utf8)
    }

    @inline(__always)
    private static func equalsLiteral(_ bytes: [UInt8], _ literal: StaticString) -> Bool {
        let count = literal.utf8CodeUnitCount
        guard bytes.count == count else { return false }
        return literal.withUTF8Buffer { lit in
            for i in 0 ..< count {
                if bytes[i] != lit[i] { return false }
            }
            return true
        }
    }

    @inline(__always)
    private static func hasLiteralSuffix(_ bytes: [UInt8], _ suffix: StaticString) -> Bool {
        let sc = suffix.utf8CodeUnitCount
        guard bytes.count >= sc else { return false }
        let offset = bytes.count - sc
        return suffix.withUTF8Buffer { suf in
            for i in 0 ..< sc {
                if bytes[offset + i] != suf[i] { return false }
            }
            return true
        }
    }

    static func normalizeHostnameBytes(_ hostname: String) -> (utf8: [UInt8], string: String?) {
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
            while end > start {
                let prev = utf8.index(before: end)
                if utf8[prev] == 0x2E { end = prev } else { break }
            }
            let slice = utf8[start ..< end]
            var bytes: [UInt8] = []
            bytes.reserveCapacity(slice.count)
            for b in slice {
                bytes.append((b >= 0x41 && b <= 0x5A) ? (b &+ 32) : b)
            }
            return (bytes, nil)
        }
        var result = hostname.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        while result.last == "." { result.removeLast() }
        return (Array(result.utf8), result)
    }
}

public struct CaptureRuleEngine: Sendable {
    enum SourceEvaluationMode: Sendable {
        case verified
        case kernelMetadataOnly
        case unavailable
    }

    // Trie nodes store three optional references. Keep matcher payloads only at terminals.
    private final class IndexedDestination: Sendable {
        let insertionIndex: Int
        let matcher: DestinationMatcher

        init(insertionIndex: Int, matcher: DestinationMatcher) {
            self.insertionIndex = insertionIndex
            self.matcher = matcher
        }
    }

    /// Reversed UTF-8 suffix trie for O(L) zero-allocation exact, label-suffix,
    /// and loose-suffix hostname lookups.
    private struct ReversedHostTrie: Sendable {
        struct Edge: Sendable {
            let byte: UInt8
            let child: Int
        }

        struct Node: Sendable {
            var edges: [Edge] = []
            var exactMatch: IndexedDestination?
            var domainSuffixMatch: IndexedDestination?
            var looseSuffixMatch: IndexedDestination?
        }

        private var nodes: [Node] = [Node()]
        var isEmpty: Bool { nodes.count == 1 && nodes[0].exactMatch == nil && nodes[0].domainSuffixMatch == nil && nodes[0].looseSuffixMatch == nil }

        mutating func insertExact(_ host: String, indexed: IndexedDestination) {
            let idx = walkOrInsertReversed(host)
            if nodes[idx].exactMatch == nil {
                nodes[idx].exactMatch = indexed
            }
        }

        mutating func insertDomainSuffix(_ suffix: String, indexed: IndexedDestination) {
            let idx = walkOrInsertReversed(suffix)
            if nodes[idx].domainSuffixMatch == nil {
                nodes[idx].domainSuffixMatch = indexed
            }
        }

        mutating func insertLooseSuffix(_ suffix: String, indexed: IndexedDestination) {
            let idx = walkOrInsertReversed(suffix)
            if nodes[idx].looseSuffixMatch == nil {
                nodes[idx].looseSuffixMatch = indexed
            }
        }

        private mutating func walkOrInsertReversed(_ key: String) -> Int {
            var nodeIndex = 0
            for byte in key.utf8.reversed() {
                if let edge = nodes[nodeIndex].edges.first(where: { $0.byte == byte }) {
                    nodeIndex = edge.child
                } else {
                    let nextIndex = nodes.count
                    nodes.append(Node())
                    nodes[nodeIndex].edges.append(Edge(byte: byte, child: nextIndex))
                    nodeIndex = nextIndex
                }
            }
            return nodeIndex
        }

        @inline(__always)
        private func child(of nodeIndex: Int, byte: UInt8) -> Int? {
            let edges = nodes[nodeIndex].edges
            for i in 0 ..< edges.count {
                if edges[i].byte == byte {
                    return edges[i].child
                }
            }
            return nil
        }

        func match(_ normalizedUTF8: [UInt8], best: inout IndexedDestination?) {
            guard !isEmpty else { return }
            let count = normalizedUTF8.count
            var nodeIndex = 0
            var pos = count
            while pos > 0 {
                pos &-= 1
                guard let next = child(of: nodeIndex, byte: normalizedUTF8[pos]) else {
                    return
                }
                nodeIndex = next
                if let loose = nodes[nodeIndex].looseSuffixMatch {
                    if best == nil || loose.insertionIndex < best!.insertionIndex {
                        best = loose
                    }
                }
                if pos == 0 || normalizedUTF8[pos - 1] == 0x2E {
                    if let dom = nodes[nodeIndex].domainSuffixMatch {
                        if best == nil || dom.insertionIndex < best!.insertionIndex {
                            best = dom
                        }
                    }
                }
            }
            if let exact = nodes[nodeIndex].exactMatch {
                if best == nil || exact.insertionIndex < best!.insertionIndex {
                    best = exact
                }
            }
        }
    }

    /// Compiles the common exact/suffix forms into lookup tables. Proxifier
    /// profiles commonly contain thousands of hostname masks in one rule;
    /// evaluating those as a linear wildcard list for every flow causes an
    /// avoidable CPU spike.
    private struct CompiledDestinations: Sendable {
        static let empty = CompiledDestinations([])

        let exactIPs: [IPAddress: IndexedDestination]
        let networks: [IndexedDestination]
        let hostTrie: ReversedHostTrie
        let generalHostPatterns: [IndexedDestination]

        init(_ matchers: [DestinationMatcher]) {
            var exactIPs: [IPAddress: IndexedDestination] = [:]
            var networks: [IndexedDestination] = []
            var hostTrie = ReversedHostTrie()
            var generalHostPatterns: [IndexedDestination] = []

            for (index, matcher) in matchers.enumerated() {
                let indexed = IndexedDestination(insertionIndex: index, matcher: matcher)
                switch matcher {
                case let .ip(address):
                    if exactIPs[address] == nil { exactIPs[address] = indexed }
                case .network:
                    networks.append(indexed)
                case let .host(host):
                    switch host.kind {
                    case .exact:
                        hostTrie.insertExact(host.value, indexed: indexed)
                    case .suffix:
                        hostTrie.insertDomainSuffix(host.value, indexed: indexed)
                    }
                case let .hostPattern(pattern):
                    if let suffix = pattern.indexedLooseSuffix {
                        hostTrie.insertLooseSuffix(suffix, indexed: indexed)
                    } else {
                        generalHostPatterns.append(indexed)
                    }
                }
            }

            self.exactIPs = exactIPs
            self.networks = networks
            self.hostTrie = hostTrie
            self.generalHostPatterns = generalHostPatterns
        }

        func match(_ flow: inout PreparedFlow) -> RuleDestinationMatchEvidence? {
            let destination = flow.context.destination
            var best: IndexedDestination?

            if let address = destination.ipAddress {
                if let exact = exactIPs[address] {
                    best = exact
                }
                for indexed in networks {
                    if let currentBest = best, indexed.insertionIndex >= currentBest.insertionIndex {
                        break
                    }
                    guard case let .network(network) = indexed.matcher,
                          network.contains(address) else { continue }
                    best = indexed
                    break
                }
            }

            if let normalizedUTF8 = flow.normalizedHostnameUTF8 {
                if !hostTrie.isEmpty {
                    hostTrie.match(normalizedUTF8, best: &best)
                }

                if !generalHostPatterns.isEmpty {
                    for indexed in generalHostPatterns {
                        if let currentBest = best, indexed.insertionIndex >= currentBest.insertionIndex {
                            break
                        }
                        guard case let .hostPattern(pattern) = indexed.matcher else { continue }
                        let matched: Bool
                        if flow.hostnameIsASCII, let fast = pattern.matchesNormalizedASCII(normalizedUTF8) {
                            matched = fast
                        } else {
                            matched = pattern.matches(flow.normalizedHostnameString())
                        }
                        if matched {
                            best = indexed
                            break
                        }
                    }
                }
            }

            guard let best else { return nil }
            return CaptureRuleEngine.destinationEvidence(for: best.matcher)
        }
    }

    private struct LowercasedASCIIBuffer {
        var computed = false
        var ascii: [UInt8]?

        mutating func bytes(for source: String?) -> [UInt8]? {
            if computed { return ascii }
            computed = true
            guard let source else {
                ascii = nil
                return nil
            }
            let utf8 = source.utf8
            for b in utf8 where b >= 0x80 {
                ascii = nil
                return nil
            }
            var out: [UInt8] = []
            out.reserveCapacity(utf8.count)
            for b in utf8 {
                out.append((b >= 0x41 && b <= 0x5A) ? (b &+ 32) : b)
            }
            ascii = out
            return out
        }
    }

    /// Values derived from one flow that every rule would otherwise recompute.
    /// Stack-allocated struct; lazy fields are populated on first access.
    private struct PreparedFlow {
        let context: FlowContext
        let normalizedHostnameUTF8: [UInt8]?
        let hostnameIsASCII: Bool
        private var cachedNormalizedHostnameString: String?

        private var executableNameComputed = false
        private var cachedExecutableName: String?
        private var bundleASCII = LowercasedASCIIBuffer()
        private var signingASCII = LowercasedASCIIBuffer()
        private var executableASCII = LowercasedASCIIBuffer()

        init(_ context: FlowContext, preNormalizedHostname: (utf8: [UInt8], string: String?)?) {
            self.context = context
            if let pre = preNormalizedHostname {
                normalizedHostnameUTF8 = pre.utf8
                hostnameIsASCII = pre.string == nil
                cachedNormalizedHostnameString = pre.string
            } else {
                normalizedHostnameUTF8 = nil
                hostnameIsASCII = true
                cachedNormalizedHostnameString = nil
            }
        }

        mutating func normalizedHostnameString() -> String {
            if let existing = cachedNormalizedHostnameString { return existing }
            guard let bytes = normalizedHostnameUTF8 else { return "" }
            let str = String(decoding: bytes, as: UTF8.self)
            cachedNormalizedHostnameString = str
            return str
        }

        mutating func executableName() -> String? {
            if executableNameComputed { return cachedExecutableName }
            executableNameComputed = true
            guard let path = context.source.executablePath, !path.isEmpty else {
                cachedExecutableName = nil
                return nil
            }
            cachedExecutableName = Self.lastPathComponent(path)
            return cachedExecutableName
        }

        mutating func bundleLowerASCII() -> [UInt8]? {
            bundleASCII.bytes(for: context.source.bundleIdentifier)
        }

        mutating func signingLowerASCII() -> [UInt8]? {
            signingASCII.bytes(for: context.source.signingIdentifier)
        }

        mutating func executableLowerASCII() -> [UInt8]? {
            let name = executableName()
            return executableASCII.bytes(for: name)
        }

        static func lastPathComponent(_ path: String) -> String {
            let utf8 = path.utf8
            var end = utf8.endIndex
            // Strip trailing slashes (matching URL(fileURLWithPath:).lastPathComponent)
            while end > utf8.startIndex {
                let prev = utf8.index(before: end)
                if utf8[prev] == 0x2F { // '/'
                    end = prev
                } else {
                    break
                }
            }
            if end == utf8.startIndex {
                return "/"
            }
            var start = end
            while start > utf8.startIndex {
                let prev = utf8.index(before: start)
                if utf8[prev] == 0x2F {
                    break
                }
                start = prev
            }
            return String(path[start ..< end])
        }
    }

    private final class OrderedRule: @unchecked Sendable {
        let rule: CaptureRule
        let destinations: CompiledDestinations
        /// Bitmask: 0 = unconstrained, bit 0 = tcp, bit 1 = udp.
        let protocolMask: UInt8
        let hasSources: Bool
        let hasDestinations: Bool
        let hasPortRanges: Bool

        init(rule: CaptureRule, destinations: CompiledDestinations, protocolMask: UInt8) {
            self.rule = rule
            self.destinations = destinations
            self.protocolMask = protocolMask
            hasSources = !rule.sources.isEmpty
            hasDestinations = !rule.destinations.isEmpty
            hasPortRanges = !rule.portRanges.isEmpty
        }
    }

    /// A run contains only app names and trailing-star helper rules. Its offsets
    /// are in orderedRules, so an intervening destination still limits the search.
    private struct ApplicationRun: Sendable {
        let start: Int
        var end: Int
        var exact: [String: Int] = [:]
        var prefixes: [Substring: Int] = [:]
        var lengths: Set<Int> = []

        static func compile(_ rules: [OrderedRule]) -> [Self] {
            let minimum = 32
            var runs: [Self] = []
            var start = 0
            while start + 2 + minimum <= rules.count {
                guard rules[start].hasSources else {
                    start += 1
                    continue
                }
                // Check the first app and its helper directly to keep early hits cheap.
                start += 2
                var run = Self(start: start, end: start)
                while run.end < rules.count, run.append(rules[run.end]) {
                    run.end += 1
                }
                // Each distinct prefix length needs a lookup per source field.
                if run.end - start >= max(minimum, 8 * run.lengths.count) {
                    runs.append(run)
                }
                start = run.end + 1
            }
            return runs
        }

        private mutating func append(_ entry: OrderedRule) -> Bool {
            guard entry.protocolMask == 0, !entry.hasDestinations, !entry.hasPortRanges,
                  entry.rule.sources.count == 1,
                  case let .applicationIdentifierPattern(app) = entry.rule.sources[0]
            else { return false }
            let pattern = app.pattern
            let isPrefix = pattern.last == "*"
            let key = pattern.dropLast(isPrefix ? 1 : 0)
            guard !key.utf8.contains(0x2A), !key.utf8.contains(0x3F) else { return false }
            if isPrefix {
                if prefixes[key] == nil {
                    prefixes[key] = end
                    lengths.insert(key.count)
                }
            } else if exact[pattern] == nil {
                exact[pattern] = end
            }
            return true
        }

        func firstCandidate(_ flow: inout PreparedFlow) -> Int {
            var first = end
            func check(_ value: String?) {
                guard let name = value?.lowercased() else { return }
                if let i = exact[name] { first = min(first, i) }
                for length in lengths where length <= name.utf8.count {
                    if let i = prefixes[name.prefix(length)] { first = min(first, i) }
                }
            }
            let source = flow.context.source
            check(source.bundleIdentifier)
            if source.signingIdentifier != source.bundleIdentifier { check(source.signingIdentifier) }
            check(flow.executableName())
            return first
        }
    }

    private let applicationRuns: [ApplicationRun]
    private let orderedRules: [OrderedRule]
    private let hostTrie: ReversedHostTrie
    private let networkPrefixes: [Int: [IPAddress: IndexedDestination]]
    private let destinationRules: [(precedingRules: Int, rule: CaptureRule)]
    private let builtInBypass: BuiltInBypassPolicy
    /// True when at least one enabled rule can send a flow `.direct` without
    /// any destination constraint (i.e. an app-only or unconstrained DIRECT rule).
    public let hasEnabledUnconstrainedDirectRule: Bool

    public init(snapshot: CaptureConfigurationSnapshot) {
        builtInBypass = BuiltInBypassPolicy(
            capturePrivateNetworks: snapshot.capturePrivateNetworks,
            tailnet: snapshot.tailnet
        )
        // Swift's stable sort keeps snapshot order at equal priority. Flatten only
        // destination rules whose result cannot depend on protocol, port or identity.
        let enabled = snapshot.rules.filter(\.enabled).sorted { $0.priority < $1.priority }
        var remaining: [OrderedRule] = []
        var matchers: [DestinationMatcher] = []
        var owners: [(precedingRules: Int, rule: CaptureRule)] = []
        for rule in enabled {
            if rule.sources.isEmpty, rule.protocols.isEmpty, rule.portRanges.isEmpty,
               Self.canIndexTogether(rule.destinations) {
                for matcher in rule.destinations {
                    matchers.append(matcher)
                    owners.append((remaining.count, rule))
                }
                continue
            }
            var mask: UInt8 = 0
            if rule.protocols.contains(.tcp) { mask |= 1 }
            if rule.protocols.contains(.udp) { mask |= 2 }
            remaining.append(OrderedRule(
                rule: rule,
                destinations: rule.destinations.isEmpty ? .empty : CompiledDestinations(rule.destinations),
                protocolMask: mask
            ))
        }
        orderedRules = remaining
        applicationRuns = ApplicationRun.compile(remaining)
        let compiled = CompiledDestinations(matchers)
        hostTrie = compiled.hostTrie
        var prefixes: [Int: [IPAddress: IndexedDestination]] = [:]
        for indexed in compiled.networks {
            guard case let .network(network) = indexed.matcher else { continue }
            if prefixes[network.prefixLength]?[network.address] == nil {
                prefixes[network.prefixLength, default: [:]][network.address] = indexed
            }
        }
        networkPrefixes = prefixes
        destinationRules = owners
        hasEnabledUnconstrainedDirectRule = enabled.contains {
            $0.action == .direct && $0.destinations.isEmpty
        }
    }

    private static func canIndexTogether(_ destinations: [DestinationMatcher]) -> Bool {
        // Host emits one rule per CIDR. Keep compound address lists on their
        // rule to avoid storing an owner record for every network in the list.
        if destinations.count == 1, case .network = destinations[0] { return true }
        return !destinations.isEmpty && destinations.allSatisfy { matcher in
            switch matcher {
            case .host: true
            case let .hostPattern(pattern): pattern.indexedLooseSuffix != nil
            case .ip, .network: false
            }
        }
    }

    public func evaluate(_ context: FlowContext) -> RuleDecision {
        evaluate(context, sourceEvaluationMode: .verified)
    }

    func evaluate(
        _ context: FlowContext,
        sourceEvaluationMode: SourceEvaluationMode
    ) -> RuleDecision {
        let decision = ruleDecision(context, sourceEvaluationMode: sourceEvaluationMode)
        // A fake-ip address only means something to Mihomo, so passing it to
        // macOS natively can never connect. Mihomo restores the domain and
        // applies the same DIRECT rule from its own rule list.
        guard decision.action == .direct,
              case .matchedRule = decision.cause,
              let address = context.destination.ipAddress,
              DNSProxyUpstreamResolver.mihomoFakeIPNetwork.contains(address)
        else { return decision }
        return RuleDecision(
            action: .mihomo(.profileRules),
            unavailableFallback: .direct,
            cause: decision.cause,
            evidence: decision.evidence
        )
    }

    private func ruleDecision(
        _ context: FlowContext,
        sourceEvaluationMode: SourceEvaluationMode
    ) -> RuleDecision {
        if context.source.isTrustedMyproxyComponent {
            return Self.bypassDecision(.trustedmyproxyComponent)
        }
        if let address = context.destination.ipAddress {
            if address.isPrivate && !builtInBypass.capturePrivateNetworks && !(builtInBypass.tailnet && address.isTailnetULA) {
                return Self.bypassDecision(.privateNetwork)
            }
            if address.isLoopback { return Self.bypassDecision(.loopback) }
            if address.isLinkLocal { return Self.bypassDecision(.linkLocal) }
            if address.isMulticast { return Self.bypassDecision(.multicast) }
            if address.isUnspecified { return Self.bypassDecision(.unspecifiedAddress) }
        }

        let preNormalizedHostname = context.destination.hostname.map {
            BuiltInBypassPolicy.normalizeHostnameBytes($0)
        }
        if let pre = preNormalizedHostname,
           BuiltInBypassPolicy.isLocalNormalizedHostname(pre.utf8) {
            return Self.bypassDecision(.localHostname)
        }

        // A bare Mihomo fake-IP has no usable hostname at the NE boundary.
        // Keep it on profile-rules so Mihomo can restore the name before
        // application-level pins (such as Dia -> Default) are considered.
        if let address = context.destination.ipAddress,
           context.destination.hostname?.isEmpty != false,
           DNSProxyUpstreamResolver.mihomoFakeIPNetwork.contains(address) {
            return RuleDecision(
                action: .mihomo(.profileRules),
                unavailableFallback: .direct,
                cause: .matchedRule("builtin-fake-ip-profile-rules"),
                evidence: CaptureRuleDecisionEvidence(outcome: .matchedRule)
            )
        }

        var flow = PreparedFlow(context, preNormalizedHostname: preNormalizedHostname)
        let protoBit: UInt8 = context.transportProtocol == .tcp ? 1 : 2
        var destinationHit: IndexedDestination?
        if let hostname = preNormalizedHostname {
            hostTrie.match(hostname.utf8, best: &destinationHit)
        }
        // The earliest rule wins across hostnames and all matching prefixes.
        if let address = context.destination.ipAddress {
            for (length, table) in networkPrefixes where length <= address.family.bitCount {
                guard let key = try? IPNetwork(address: address, prefixLength: length),
                      let hit = table[key.address] else { continue }
                if hit.insertionIndex < (destinationHit?.insertionIndex ?? Int.max) {
                    destinationHit = hit
                }
            }
        }
        let limit = destinationHit.map { destinationRules[$0.insertionIndex].precedingRules } ?? orderedRules.count
        var i = 0
        var runIndex = 0
        while i < limit {
            if runIndex < applicationRuns.count, i == applicationRuns[runIndex].start {
                i = applicationRuns[runIndex].firstCandidate(&flow)
                runIndex += 1
                if i >= limit { break }
            }
            let orderedRule = orderedRules[i]
            i += 1
            let mask = orderedRule.protocolMask
            if mask != 0 && (mask & protoBit) == 0 {
                continue
            }
            if let evidence = Self.matchEvidence(
                for: orderedRule,
                flow: &flow,
                sourceEvaluationMode: sourceEvaluationMode
            ) {
                let rule = orderedRule.rule
                return RuleDecision(
                    action: rule.action,
                    unavailableFallback: rule.unavailableFallback,
                    cause: .matchedRule(rule.id),
                    evidence: evidence
                )
            }
        }
        if let destinationHit {
            let rule = destinationRules[destinationHit.insertionIndex].rule
            return RuleDecision(
                action: rule.action,
                unavailableFallback: rule.unavailableFallback,
                cause: .matchedRule(rule.id),
                evidence: CaptureRuleDecisionEvidence(
                    outcome: .matchedRule,
                    source: .unconstrained,
                    destination: Self.destinationEvidence(for: destinationHit.matcher),
                    transportProtocol: .unconstrained,
                    destinationPort: .unconstrained
                )
            )
        }
        return RuleDecision(
            action: .direct,
            unavailableFallback: .direct,
            cause: .defaultDirect,
            evidence: CaptureRuleDecisionEvidence(outcome: .defaultDirect)
        )
    }

    @inline(__always)
    private static func bypassDecision(_ reason: BuiltInBypassReason) -> RuleDecision {
        RuleDecision(
            action: .direct,
            unavailableFallback: .direct,
            cause: .builtInBypass(reason),
            evidence: CaptureRuleDecisionEvidence(
                outcome: .builtInBypass,
                builtInBypassReason: reason
            )
        )
    }

    private static func matchEvidence(
        for orderedRule: OrderedRule,
        flow: inout PreparedFlow,
        sourceEvaluationMode: SourceEvaluationMode
    ) -> CaptureRuleDecisionEvidence? {
        let rule = orderedRule.rule
        let context = flow.context
        let protocolEvidence: RuleProtocolMatchEvidence = orderedRule.protocolMask == 0
            ? .unconstrained
            : .exact(context.transportProtocol)

        let sourceEvidence: RuleSourceMatchEvidence
        if !orderedRule.hasSources {
            sourceEvidence = .unconstrained
        } else {
            var matchedSource: RuleSourceMatchEvidence?
            for matcher in rule.sources {
                if let evidence = matchEvidence(
                    for: matcher,
                    flow: &flow,
                    sourceEvaluationMode: sourceEvaluationMode
                ) {
                    matchedSource = evidence
                    break
                }
            }
            guard let matchedSource else { return nil }
            sourceEvidence = matchedSource
        }

        let destinationEvidence: RuleDestinationMatchEvidence
        if !orderedRule.hasDestinations {
            destinationEvidence = .unconstrained
        } else if let evidence = orderedRule.destinations.match(&flow) {
            destinationEvidence = evidence
        } else {
            return nil
        }

        let portEvidence: RulePortMatchEvidence
        if !orderedRule.hasPortRanges {
            portEvidence = .unconstrained
        } else {
            var matchedRange: PortRange?
            let port = context.destination.port
            for range in rule.portRanges {
                if range.contains(port) {
                    matchedRange = range
                    break
                }
            }
            guard let matchedRange else { return nil }
            portEvidence = .range(matchedRange)
        }

        return CaptureRuleDecisionEvidence(
            outcome: .matchedRule,
            source: sourceEvidence,
            destination: destinationEvidence,
            transportProtocol: protocolEvidence,
            destinationPort: portEvidence
        )
    }

    private static func matchEvidence(
        for matcher: SourceMatcher,
        flow: inout PreparedFlow,
        sourceEvaluationMode: SourceEvaluationMode
    ) -> RuleSourceMatchEvidence? {
        let source = flow.context.source
        switch sourceEvaluationMode {
        case .verified:
            break
        case .kernelMetadataOnly:
            // NEFlowMetaData's signing identifier remains usable even when
            // process inspection fails. This lets existing app selections and
            // identifier-pattern rules keep working without requiring a full
            // identity. Paths, PIDs and UIDs cannot be inferred from it.
            switch matcher {
            case .application, .applicationIdentifierPattern:
                break
            case .executable, .processInstance, .userID:
                return nil
            }
        case .unavailable:
            return nil
        }

        switch matcher {
        case let .application(application):
            if sourceEvaluationMode == .kernelMetadataOnly {
                guard let publishedIdentifier = source.signingIdentifier?
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                    .lowercased(),
                    !publishedIdentifier.isEmpty
                else { return nil }
                if let s = application.signingIdentifier {
                    let normalized = s.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                    if !normalized.isEmpty && normalized == publishedIdentifier {
                        return .applicationIdentifierPattern(RuleApplicationPatternEvidence(
                            pattern: normalized,
                            matchedField: .signingIdentifier
                        ))
                    }
                }
                if let b = application.bundleIdentifier {
                    let normalized = b.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                    if !normalized.isEmpty && normalized == publishedIdentifier {
                        return .applicationIdentifierPattern(RuleApplicationPatternEvidence(
                            pattern: normalized,
                            matchedField: .signingIdentifier
                        ))
                    }
                }
                return nil
            }
            guard source.designatedRequirement == application.designatedRequirement else { return nil }
            if let expected = application.signingIdentifier, source.signingIdentifier != expected { return nil }
            if let expected = application.teamIdentifier, source.teamIdentifier != expected { return nil }
            if let expected = application.bundleIdentifier, source.bundleIdentifier != expected { return nil }
            return .application(RuleApplicationSourceEvidence(
                signingIdentifier: application.signingIdentifier,
                teamIdentifier: application.teamIdentifier,
                bundleIdentifier: application.bundleIdentifier
            ))
        case let .applicationIdentifierPattern(application):
            let bundle = source.bundleIdentifier
            if let bundle {
                let matched: Bool
                if let ascii = flow.bundleLowerASCII(), let fast = application.matchesPreLowercasedASCII(ascii) {
                    matched = fast
                } else {
                    matched = application.matches(bundle)
                }
                if matched {
                    return .applicationIdentifierPattern(RuleApplicationPatternEvidence(
                        pattern: application.pattern,
                        matchedField: .bundleIdentifier
                    ))
                }
            }
            if let signing = source.signingIdentifier, signing != bundle {
                let matched: Bool
                if let ascii = flow.signingLowerASCII(), let fast = application.matchesPreLowercasedASCII(ascii) {
                    matched = fast
                } else {
                    matched = application.matches(signing)
                }
                if matched {
                    return .applicationIdentifierPattern(RuleApplicationPatternEvidence(
                        pattern: application.pattern,
                        matchedField: .signingIdentifier
                    ))
                }
            }
            if let execName = flow.executableName() {
                let matched: Bool
                if let ascii = flow.executableLowerASCII(), let fast = application.matchesPreLowercasedASCII(ascii) {
                    matched = fast
                } else {
                    matched = application.matches(execName)
                }
                if matched {
                    return .applicationIdentifierPattern(RuleApplicationPatternEvidence(
                        pattern: application.pattern,
                        matchedField: .executableName
                    ))
                }
            }
            return nil
        case let .executable(executable):
            guard source.executablePath == executable.canonicalPath else { return nil }
            if let expected = executable.designatedRequirement, source.designatedRequirement != expected { return nil }
            if let expected = executable.sha256?.lowercased(), source.executableSHA256?.lowercased() != expected {
                return nil
            }
            let assurance: RuleSourceIdentityAssurance = switch (
                executable.designatedRequirement != nil,
                executable.sha256 != nil
            ) {
            case (true, true): .exactExecutablePathCodeSignatureRequirementAndSHA256
            case (true, false): .exactExecutablePathAndCodeSignatureRequirement
            case (false, true): .exactExecutablePathAndSHA256
            case (false, false): .exactExecutablePath
            }
            return .executable(RuleExecutableSourceEvidence(
                canonicalPath: executable.canonicalPath,
                assurance: assurance
            ))
        case let .processInstance(process):
            guard source.processIdentifier == process.processIdentifier else { return nil }
            if let auditToken = process.auditToken {
                guard source.auditToken == auditToken else { return nil }
                return .processInstance(RuleProcessInstanceSourceEvidence(
                    processIdentifier: process.processIdentifier,
                    canonicalExecutablePath: nil,
                    assurance: .exactAuditToken
                ))
            }
            guard source.processStartTime == process.startTime else { return nil }
            if let path = process.canonicalExecutablePath {
                guard source.executablePath == path else { return nil }
                return .processInstance(RuleProcessInstanceSourceEvidence(
                    processIdentifier: process.processIdentifier,
                    canonicalExecutablePath: path,
                    assurance: .exactProcessStartTimeAndExecutablePath
                ))
            }
            return nil
        case let .userID(userID):
            guard source.userID == userID else { return nil }
            return .userID(userID)
        }
    }

    private static func matchEvidence(
        for matcher: DestinationMatcher,
        destination: FlowDestination
    ) -> RuleDestinationMatchEvidence? {
        switch matcher {
        case let .ip(address):
            return destination.ipAddress == address ? .ip(address) : nil
        case let .network(network):
            guard let address = destination.ipAddress, network.contains(address) else { return nil }
            return .network(network)
        case let .host(host):
            guard let hostname = destination.hostname, host.matches(hostname) else { return nil }
            return .host(RuleHostDestinationEvidence(kind: host.kind, value: host.value))
        case let .hostPattern(pattern):
            guard let hostname = destination.hostname, pattern.matches(hostname) else { return nil }
            return .hostPattern(RuleHostPatternDestinationEvidence(pattern: pattern.pattern))
        }
    }

    private static func destinationEvidence(
        for matcher: DestinationMatcher
    ) -> RuleDestinationMatchEvidence {
        switch matcher {
        case let .ip(address):
            .ip(address)
        case let .network(network):
            .network(network)
        case let .host(host):
            .host(RuleHostDestinationEvidence(kind: host.kind, value: host.value))
        case let .hostPattern(pattern):
            .hostPattern(RuleHostPatternDestinationEvidence(pattern: pattern.pattern))
        }
    }
}
