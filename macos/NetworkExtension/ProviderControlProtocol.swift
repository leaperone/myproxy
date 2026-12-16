import Foundation
#if !MYPROXY_SHARED_TESTS
import MyproxyNetworkShared
#endif

struct ProviderControlResponse: Codable, Sendable {
    let protocolVersion: Int
    let accepted: Bool
    let provider: String
    let revision: UInt64
    let running: Bool
    let captureEnabled: Bool
    let failOpen: Bool
    let message: String?
    let activityBatch: AppRoutingActivityBatch?
    let activityPortBatch: AppRoutingActivityPortBatch?
    let dnsRuntimeReport: DNSProxyRuntimeReport?

    init(
        protocolVersion: Int,
        accepted: Bool,
        provider: String,
        revision: UInt64,
        running: Bool,
        captureEnabled: Bool,
        failOpen: Bool,
        message: String?,
        activityBatch: AppRoutingActivityBatch?,
        activityPortBatch: AppRoutingActivityPortBatch? = nil,
        dnsRuntimeReport: DNSProxyRuntimeReport?
    ) {
        self.protocolVersion = protocolVersion
        self.accepted = accepted
        self.provider = provider
        self.revision = revision
        self.running = running
        self.captureEnabled = captureEnabled
        self.failOpen = failOpen
        self.message = message
        self.activityBatch = activityBatch
        self.activityPortBatch = activityPortBatch
        self.dnsRuntimeReport = dnsRuntimeReport
    }
}

enum ProviderControlCodec {
    static func decode(_ data: Data) throws -> ProviderControlRequest {
        try JSONDecoder().decode(ProviderControlRequest.self, from: data)
    }

    static func encode(_ response: ProviderControlResponse) -> Data? {
        try? JSONEncoder().encode(response)
    }
}
