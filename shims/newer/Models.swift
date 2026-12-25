// FoundationModels (iOS 26), Apple Intelligence's language model. The model cannot exist here, so this says so in the words an app expects
// from a phone that is too old: unavailable(.deviceNotEligible), and an error for a request made anyway.
import Foundation

public protocol Tool: Sendable {}
public protocol Generable {}
extension String: Generable {}

public final class SystemLanguageModel: Sendable {
    init() {}
    @frozen public enum Availability: Equatable, Sendable {
        case available
        case unavailable(UnavailableReason)
        public enum UnavailableReason: Hashable, Sendable { case deviceNotEligible, appleIntelligenceNotEnabled, modelNotReady }
    }
    private static let only = SystemLanguageModel()
    public static var `default`: SystemLanguageModel { only }
    public var availability: Availability { .unavailable(.deviceNotEligible) }
    public var isAvailable: Bool { false }
}

public struct GenerationOptions: Sendable, Equatable {
    public struct SamplingMode: Sendable, Equatable {
        var limit: Int?
        var probability: Double?
        var seed: UInt64?
        public static var greedy: SamplingMode { .init(limit: 1) }
        public static func random(top k: Int, seed: UInt64? = nil) -> SamplingMode { .init(limit: k, seed: seed) }
        public static func random(probabilityThreshold: Double, seed: UInt64? = nil) -> SamplingMode { .init(probability: probabilityThreshold, seed: seed) }
    }
    public var sampling: SamplingMode?
    public var temperature: Double?
    public var maximumResponseTokens: Int?
    public init(sampling: SamplingMode?, temperature: Double? = nil, maximumResponseTokens: Int? = nil) {
        (self.sampling, self.temperature, self.maximumResponseTokens) = (sampling, temperature, maximumResponseTokens)
    }
    public init(samplingMode: SamplingMode? = nil, temperature: Double? = nil, maximumResponseTokens: Int? = nil) {
        self.init(sampling: samplingMode, temperature: temperature, maximumResponseTokens: maximumResponseTokens)
    }
}

public final class LanguageModelSession {
    public enum GenerationError: Error, LocalizedError {
        case exceededContextWindowSize(Context), assetsUnavailable(Context), guardrailViolation(Context), unsupportedGuide(Context)
        case unsupportedLanguageOrLocale(Context), decodingFailure(Context), rateLimited(Context), concurrentRequests(Context)
        case refusal(Refusal, Context)
        public struct Context: Sendable {
            public let debugDescription: String
            public init(debugDescription: String) { self.debugDescription = debugDescription }
        }
        public struct Refusal: Sendable {}
        public var errorDescription: String? { "The language model is not available on this device." }
        public var recoverySuggestion: String? { nil }
        public var failureReason: String? { nil }
    }
    public struct Response<Content: Generable> { public let content: Content }

    public convenience init(model: SystemLanguageModel = .default, tools: [any Tool] = [], instructions: String? = nil) { self.init(()) }
    init(_: Void) {}
    public var isResponding: Bool { false }
    public func respond(to prompt: String, options: GenerationOptions = GenerationOptions()) async throws -> Response<String> {
        throw GenerationError.assetsUnavailable(.init(debugDescription: "There is no language model on this version of iOS."))
    }
}
