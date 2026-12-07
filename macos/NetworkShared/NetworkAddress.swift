import Darwin
import Foundation

public enum NetworkRuleValidationError: Error, Equatable, Sendable {
    case invalidIPAddress(String)
    case invalidCIDR(String)
    case invalidPrefixLength(Int, IPAddress.Family)
    case invalidPortRange(UInt16, UInt16)
    case invalidDestinationPort(UInt16)
    case invalidDomain(String)
    case invalidSourceMatcher(String)
    case invalidRuleIdentifier(String)
    case invalidMihomoGroup(String)
    case duplicateRuleIdentifier(String)
    case unsupportedSchemaVersion(UInt16)
}

extension NetworkRuleValidationError: CustomStringConvertible {
    public var description: String {
        switch self {
        case let .invalidIPAddress(value):
            return "Invalid IP address: \(value)"
        case let .invalidCIDR(value):
            return "Invalid CIDR: \(value)"
        case let .invalidPrefixLength(length, family):
            return "Invalid prefix length \(length) for \(family.rawValue)"
        case let .invalidPortRange(lower, upper):
            return "Invalid port range: \(lower)-\(upper)"
        case let .invalidDestinationPort(port):
            return "Invalid destination port: \(port)"
        case let .invalidDomain(value):
            return "Invalid domain matcher: \(value)"
        case let .invalidSourceMatcher(value):
            return "Invalid source matcher: \(value)"
        case let .invalidRuleIdentifier(value):
            return "Invalid rule identifier: \(value)"
        case let .invalidMihomoGroup(value):
            return "Invalid Mihomo group: \(value)"
        case let .duplicateRuleIdentifier(value):
            return "Duplicate rule identifier: \(value)"
        case let .unsupportedSchemaVersion(version):
            return "Unsupported capture configuration schema version: \(version)"
        }
    }
}

public struct IPAddress: Hashable, Sendable {
    public enum Family: String, Codable, Hashable, Sendable {
        case ipv4
        case ipv6

        public var bitCount: Int {
            switch self {
            case .ipv4: 32
            case .ipv6: 128
            }
        }
    }

    @usableFromInline
    enum Storage: Hashable, Sendable {
        case ipv4(UInt32)
        case ipv6(UInt64, UInt64)
    }

    @usableFromInline
    let storage: Storage

    public var family: Family {
        switch storage {
        case .ipv4: .ipv4
        case .ipv6: .ipv6
        }
    }

    public var bytes: [UInt8] {
        switch storage {
        case let .ipv4(v):
            return [
                UInt8((v >> 24) & 0xFF),
                UInt8((v >> 16) & 0xFF),
                UInt8((v >> 8) & 0xFF),
                UInt8(v & 0xFF),
            ]
        case let .ipv6(hi, lo):
            return [
                UInt8((hi >> 56) & 0xFF),
                UInt8((hi >> 48) & 0xFF),
                UInt8((hi >> 40) & 0xFF),
                UInt8((hi >> 32) & 0xFF),
                UInt8((hi >> 24) & 0xFF),
                UInt8((hi >> 16) & 0xFF),
                UInt8((hi >> 8) & 0xFF),
                UInt8(hi & 0xFF),
                UInt8((lo >> 56) & 0xFF),
                UInt8((lo >> 48) & 0xFF),
                UInt8((lo >> 40) & 0xFF),
                UInt8((lo >> 32) & 0xFF),
                UInt8((lo >> 24) & 0xFF),
                UInt8((lo >> 16) & 0xFF),
                UInt8((lo >> 8) & 0xFF),
                UInt8(lo & 0xFF),
            ]
        }
    }

    /// Non-throwing IP address parser for hot paths that treat invalid strings
    /// as hostnames instead of errors (avoiding boxed `Error` allocations).
    public static func parse(_ presentation: String) -> IPAddress? {
        let utf8 = presentation.utf8
        let count = utf8.count
        guard count >= 2, count <= 45 else { return nil }
        var hasDot = false
        var hasColon = false
        var allIPv4Chars = true
        var allIPv6Chars = true
        for byte in utf8 {
            if byte >= 0x30 && byte <= 0x39 {
                continue
            } else if byte == 0x2E { // '.'
                hasDot = true
            } else if byte == 0x3A { // ':'
                hasColon = true
                allIPv4Chars = false
            } else if (byte >= 0x61 && byte <= 0x66) || (byte >= 0x41 && byte <= 0x46) { // a-f / A-F
                allIPv4Chars = false
            } else {
                allIPv4Chars = false
                allIPv6Chars = false
                break
            }
        }
        if hasDot && !hasColon && allIPv4Chars, let v4 = Self.parseIPv4Fast(utf8) {
            return IPAddress(storage: .ipv4(v4))
        }
        if hasColon && allIPv6Chars, let (hi, lo) = Self.parseIPv6(presentation) {
            return IPAddress(storage: .ipv6(hi, lo))
        }
        return nil
    }

    public init(_ presentation: String) throws {
        guard let parsed = Self.parse(presentation) else {
            throw NetworkRuleValidationError.invalidIPAddress(presentation)
        }
        self = parsed
    }

    fileprivate init(storage: Storage) {
        self.storage = storage
    }

    public init(ipv4NetworkOrder value: UInt32) {
        storage = .ipv4(UInt32(bigEndian: value))
    }

    public init(ipv4Octets b0: UInt8, _ b1: UInt8, _ b2: UInt8, _ b3: UInt8) {
        let v = (UInt32(b0) << 24) | (UInt32(b1) << 16) | (UInt32(b2) << 8) | UInt32(b3)
        storage = .ipv4(v)
    }

    public init(ipv6RawBytes pointer: UnsafeRawBufferPointer, offset: Int = 0) {
        precondition(offset >= 0 && offset + 16 <= pointer.count)
        let hi: UInt64 =
            (UInt64(pointer[offset]) << 56)
            | (UInt64(pointer[offset + 1]) << 48)
            | (UInt64(pointer[offset + 2]) << 40)
            | (UInt64(pointer[offset + 3]) << 32)
            | (UInt64(pointer[offset + 4]) << 24)
            | (UInt64(pointer[offset + 5]) << 16)
            | (UInt64(pointer[offset + 6]) << 8)
            | UInt64(pointer[offset + 7])
        let lo: UInt64 =
            (UInt64(pointer[offset + 8]) << 56)
            | (UInt64(pointer[offset + 9]) << 48)
            | (UInt64(pointer[offset + 10]) << 40)
            | (UInt64(pointer[offset + 11]) << 32)
            | (UInt64(pointer[offset + 12]) << 24)
            | (UInt64(pointer[offset + 13]) << 16)
            | (UInt64(pointer[offset + 14]) << 8)
            | UInt64(pointer[offset + 15])
        storage = .ipv6(hi, lo)
    }

    public func copyNetworkBytes(to destination: UnsafeMutableRawBufferPointer) {
        switch storage {
        case let .ipv4(v):
            var be = v.bigEndian
            withUnsafeBytes(of: &be) { destination.copyMemory(from: $0) }
        case let .ipv6(hi, lo):
            var pair = (hi.bigEndian, lo.bigEndian)
            withUnsafeBytes(of: &pair) { destination.copyMemory(from: $0) }
        }
    }

    public func appendNetworkBytes(to data: inout Data) {
        switch storage {
        case let .ipv4(v):
            var be = v.bigEndian
            withUnsafeBytes(of: &be) { data.append(contentsOf: $0) }
        case let .ipv6(hi, lo):
            var pair = (hi.bigEndian, lo.bigEndian)
            withUnsafeBytes(of: &pair) { data.append(contentsOf: $0) }
        }
    }

    public var presentation: String {
        switch storage {
        case let .ipv4(v):
            let b0 = (v >> 24) & 0xFF
            let b1 = (v >> 16) & 0xFF
            let b2 = (v >> 8) & 0xFF
            let b3 = v & 0xFF
            return "\(b0).\(b1).\(b2).\(b3)"
        case let .ipv6(hi, lo):
            var address = in6_addr()
            var pair = (hi.bigEndian, lo.bigEndian)
            withUnsafeMutableBytes(of: &address) { destination in
                withUnsafeBytes(of: &pair) { destination.copyMemory(from: $0) }
            }
            return withUnsafeTemporaryAllocation(of: CChar.self, capacity: Int(INET6_ADDRSTRLEN)) { buffer in
                guard let base = buffer.baseAddress,
                      inet_ntop(AF_INET6, &address, base, socklen_t(buffer.count)) != nil else {
                    return "::"
                }
                return String(cString: base)
            }
        }
    }

    public var isLoopback: Bool {
        switch storage {
        case let .ipv4(v):
            return (v >> 24) == 127
        case let .ipv6(hi, lo):
            return hi == 0 && lo == 1
        }
    }

    public var isLinkLocal: Bool {
        switch storage {
        case let .ipv4(v):
            return (v >> 16) == 0xA9FE
        case let .ipv6(hi, _):
            return (hi & 0xFFC0_0000_0000_0000) == 0xFE80_0000_0000_0000
        }
    }

    /// Tailscale's IPv6 prefix, `fd7a:115c:a1e0::/48`, inside `fc00::/7`.
    public var isTailnetULA: Bool {
        switch storage {
        case .ipv4:
            return false
        case let .ipv6(hi, _):
            return (hi >> 16) == 0xFD7A_115C_A1E0
        }
    }

    /// Addresses that are intended to stay inside a private network.
    ///
    /// This deliberately excludes the shared CGNAT range (`100.64.0.0/10`):
    /// it is not an RFC 1918 private address and may be meaningful to a user's
    /// routing profile.
    public var isPrivate: Bool {
        switch storage {
        case let .ipv4(v):
            return Self.isPrivateIPv4(v)
        case let .ipv6(hi, lo):
            if (hi & 0xFE00_0000_0000_0000) == 0xFC00_0000_0000_0000 {
                return true
            }
            guard hi == 0, (lo >> 32) == 0x0000_FFFF else {
                return false
            }
            return Self.isPrivateIPv4(UInt32(truncatingIfNeeded: lo))
        }
    }

    @inline(__always)
    private static func isPrivateIPv4(_ v: UInt32) -> Bool {
        let b0 = v >> 24
        if b0 == 10 { return true }
        let b1 = (v >> 16) & 0xFF
        if b0 == 172 && b1 >= 16 && b1 <= 31 { return true }
        return b0 == 192 && b1 == 168
    }

    public var isLocalNetwork: Bool {
        isPrivate || isLoopback || isLinkLocal
    }

    public var isMulticast: Bool {
        switch storage {
        case let .ipv4(v):
            return (v >> 28) == 0xE
        case let .ipv6(hi, _):
            return (hi >> 56) == 0xFF
        }
    }

    public var isUnspecified: Bool {
        switch storage {
        case let .ipv4(v):
            return v == 0
        case let .ipv6(hi, lo):
            return hi == 0 && lo == 0
        }
    }

    private static func parseIPv4Fast(_ utf8: String.UTF8View) -> UInt32? {
        var result: UInt32 = 0
        var octet: UInt32 = 0
        var digits = 0
        var parts = 0
        for byte in utf8 {
            if byte == 0x2E { // '.'
                guard digits > 0, parts < 3 else { return nil }
                result = (result << 8) | octet
                octet = 0
                digits = 0
                parts += 1
            } else {
                let d = UInt32(byte &- 0x30)
                guard d <= 9 else { return nil }
                if digits == 1 && octet == 0 {
                    // Reject leading zeros like "01.2.3.4", matching inet_pton(AF_INET).
                    return nil
                }
                digits += 1
                guard digits <= 3 else { return nil }
                octet = octet * 10 + d
                guard octet <= 255 else { return nil }
            }
        }
        guard parts == 3, digits > 0 else { return nil }
        return (result << 8) | octet
    }

    private static func parseIPv6(_ presentation: String) -> (UInt64, UInt64)? {
        var address = in6_addr()
        let result = presentation.withCString { pointer in
            inet_pton(AF_INET6, pointer, &address)
        }
        guard result == 1 else { return nil }
        return withUnsafeBytes(of: &address) { raw in
            let hi = raw.loadUnaligned(fromByteOffset: 0, as: UInt64.self).bigEndian
            let lo = raw.loadUnaligned(fromByteOffset: 8, as: UInt64.self).bigEndian
            return (hi, lo)
        }
    }
}

extension IPAddress: Codable {
    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let presentation = try container.decode(String.self)
        do {
            try self.init(presentation)
        } catch {
            throw DecodingError.dataCorruptedError(
                in: container,
                debugDescription: String(describing: error)
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(presentation)
    }
}

public struct IPNetwork: Codable, Hashable, Sendable {
    private enum Mask: Sendable {
        case ipv4(network: UInt32, mask: UInt32)
        case ipv6(networkHi: UInt64, networkLo: UInt64, maskHi: UInt64, maskLo: UInt64)
    }

    public let address: IPAddress
    public let prefixLength: Int
    private let mask: Mask

    public init(address: IPAddress, prefixLength: Int) throws {
        guard (0 ... address.family.bitCount).contains(prefixLength) else {
            throw NetworkRuleValidationError.invalidPrefixLength(prefixLength, address.family)
        }
        switch address.storage {
        case let .ipv4(v):
            let m: UInt32 = prefixLength == 0 ? 0 : (UInt32.max << (32 - prefixLength))
            let net = v & m
            self.address = IPAddress(storage: .ipv4(net))
            self.mask = .ipv4(network: net, mask: m)
        case let .ipv6(hi, lo):
            let maskHi: UInt64
            let maskLo: UInt64
            if prefixLength == 0 {
                maskHi = 0
                maskLo = 0
            } else if prefixLength < 64 {
                maskHi = UInt64.max << (64 - prefixLength)
                maskLo = 0
            } else if prefixLength == 64 {
                maskHi = UInt64.max
                maskLo = 0
            } else {
                maskHi = UInt64.max
                maskLo = UInt64.max << (128 - prefixLength)
            }
            let netHi = hi & maskHi
            let netLo = lo & maskLo
            self.address = IPAddress(storage: .ipv6(netHi, netLo))
            self.mask = .ipv6(networkHi: netHi, networkLo: netLo, maskHi: maskHi, maskLo: maskLo)
        }
        self.prefixLength = prefixLength
    }

    public init(_ cidr: String) throws {
        let components = cidr.split(separator: "/", omittingEmptySubsequences: false)
        guard components.count == 2,
              let prefixLength = Int(components[1]),
              !components[0].isEmpty
        else {
            throw NetworkRuleValidationError.invalidCIDR(cidr)
        }
        do {
            try self.init(address: IPAddress(String(components[0])), prefixLength: prefixLength)
        } catch let error as NetworkRuleValidationError {
            throw error
        } catch {
            throw NetworkRuleValidationError.invalidCIDR(cidr)
        }
    }

    public static func == (lhs: Self, rhs: Self) -> Bool {
        lhs.address == rhs.address && lhs.prefixLength == rhs.prefixLength
    }

    public func hash(into hasher: inout Hasher) {
        hasher.combine(address)
        hasher.combine(prefixLength)
    }

    public var presentation: String {
        "\(address.presentation)/\(prefixLength)"
    }

    @inline(__always)
    public func contains(_ candidate: IPAddress) -> Bool {
        switch (mask, candidate.storage) {
        case let (.ipv4(network, mask), .ipv4(v)):
            return (v & mask) == network
        case let (.ipv6(networkHi, networkLo, maskHi, maskLo), .ipv6(hi, lo)):
            return (hi & maskHi) == networkHi && (lo & maskLo) == networkLo
        default:
            return false
        }
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let cidr = try container.decode(String.self)
        do {
            try self.init(cidr)
        } catch {
            throw DecodingError.dataCorruptedError(
                in: container,
                debugDescription: String(describing: error)
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(presentation)
    }
}

public struct PortRange: Codable, Hashable, Sendable {
    public let lowerBound: UInt16
    public let upperBound: UInt16

    public init(_ port: UInt16) throws {
        try self.init(lowerBound: port, upperBound: port)
    }

    public init(lowerBound: UInt16, upperBound: UInt16) throws {
        guard lowerBound > 0, upperBound >= lowerBound else {
            throw NetworkRuleValidationError.invalidPortRange(lowerBound, upperBound)
        }
        self.lowerBound = lowerBound
        self.upperBound = upperBound
    }

    public func contains(_ port: UInt16) -> Bool {
        port >= lowerBound && port <= upperBound
    }

    private enum CodingKeys: String, CodingKey {
        case lowerBound
        case upperBound
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let lowerBound = try container.decode(UInt16.self, forKey: .lowerBound)
        let upperBound = try container.decode(UInt16.self, forKey: .upperBound)
        do {
            try self.init(lowerBound: lowerBound, upperBound: upperBound)
        } catch {
            throw DecodingError.dataCorruptedError(
                forKey: .upperBound,
                in: container,
                debugDescription: String(describing: error)
            )
        }
    }
}
