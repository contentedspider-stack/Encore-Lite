// UIKit that iOS 26 added and apps call without checking when they need iOS 26: corner configurations, layout regions, glass buttons.
// A stand-in that answers zero is not enough for these: most return a value the caller has to have (a layout guide, insets, a configuration).
import ObjectiveC
import UIKit

public struct UICornerRadius: Hashable, ExpressibleByFloatLiteral, ExpressibleByIntegerLiteral, CustomStringConvertible {
    enum Kind: Hashable { case fixed(Double), concentric(CGFloat?) }
    var kind: Kind
    init(kind: Kind) { self.kind = kind }
    public static func fixed(_ radius: Double) -> UICornerRadius { .init(kind: .fixed(radius)) }
    public static func containerConcentric(minimum: CGFloat? = nil) -> UICornerRadius { .init(kind: .concentric(minimum)) }
    public init(floatLiteral value: Double) { kind = .fixed(value) }
    public init(integerLiteral value: Int) { kind = .fixed(Double(value)) }
    public var description: String { "\(kind)" }
    // The container's own corner is not known on these versions: its minimum is what the app accepts.
    var points: CGFloat { switch kind { case .fixed(let r): CGFloat(r); case .concentric(let m): m ?? 0 } }
}

public struct UICornerConfiguration: Hashable, CustomStringConvertible {
    enum Shape: Hashable { case corners([UICornerRadius?]), capsule(Double?) }       // top left, top right, bottom left, bottom right
    var shape: Shape
    init(_ shape: Shape) { self.shape = shape }
    public static func corners(radius: UICornerRadius) -> UICornerConfiguration { .init(.corners([radius, radius, radius, radius])) }
    public static func corners(topLeftRadius: UICornerRadius?, topRightRadius: UICornerRadius?, bottomLeftRadius: UICornerRadius?,
                               bottomRightRadius: UICornerRadius?) -> UICornerConfiguration {
        .init(.corners([topLeftRadius, topRightRadius, bottomLeftRadius, bottomRightRadius]))
    }
    public static func capsule(maximumRadius: Double? = nil) -> UICornerConfiguration { .init(.capsule(maximumRadius)) }
    public static func uniformCorners(radius: UICornerRadius) -> UICornerConfiguration { corners(radius: radius) }
    public static func uniformEdges(topRadius: UICornerRadius, bottomRadius: UICornerRadius) -> UICornerConfiguration {
        .init(.corners([topRadius, topRadius, bottomRadius, bottomRadius]))
    }
    public static func uniformEdges(leftRadius: UICornerRadius, rightRadius: UICornerRadius) -> UICornerConfiguration {
        .init(.corners([leftRadius, rightRadius, leftRadius, rightRadius]))
    }
    public static func uniformTopRadius(_ topRadius: UICornerRadius, bottomLeftRadius: UICornerRadius? = nil, bottomRightRadius: UICornerRadius? = nil) -> UICornerConfiguration {
        .init(.corners([topRadius, topRadius, bottomLeftRadius, bottomRightRadius]))
    }
    public static func uniformBottomRadius(_ bottomRadius: UICornerRadius, topLeftRadius: UICornerRadius? = nil, topRightRadius: UICornerRadius? = nil) -> UICornerConfiguration {
        .init(.corners([topLeftRadius, topRightRadius, bottomRadius, bottomRadius]))
    }
    public static func uniformLeftRadius(_ leftRadius: UICornerRadius, topRightRadius: UICornerRadius? = nil, bottomRightRadius: UICornerRadius? = nil) -> UICornerConfiguration {
        .init(.corners([leftRadius, topRightRadius, leftRadius, bottomRightRadius]))
    }
    public static func uniformRightRadius(_ rightRadius: UICornerRadius, topLeftRadius: UICornerRadius? = nil, bottomLeftRadius: UICornerRadius? = nil) -> UICornerConfiguration {
        .init(.corners([topLeftRadius, rightRadius, bottomLeftRadius, rightRadius]))
    }
    public var description: String { "\(shape)" }

    // A layer has one radius and a choice of corners, so different radii become the largest of them.
    @MainActor func apply(to layer: CALayer) {
        switch shape {
        case .capsule(let limit):
            layer.maskedCorners = [.layerMinXMinYCorner, .layerMaxXMinYCorner, .layerMinXMaxYCorner, .layerMaxXMaxYCorner]
            layer.cornerRadius = min(min(layer.bounds.width, layer.bounds.height) / 2, limit.map { CGFloat($0) } ?? .greatestFiniteMagnitude)
        case .corners(let radii):
            let all: [CACornerMask] = [.layerMinXMinYCorner, .layerMaxXMinYCorner, .layerMinXMaxYCorner, .layerMaxXMaxYCorner]
            let points = radii.map { $0?.points ?? 0 }
            layer.maskedCorners = CACornerMask(zip(all, points).filter { $0.1 > 0 }.map(\.0))
            layer.cornerRadius = min(points.max() ?? 0, min(layer.bounds.width, layer.bounds.height) > 0 ? min(layer.bounds.width, layer.bounds.height) / 2 : .greatestFiniteMagnitude)
        }
        layer.cornerCurve = .continuous
    }
}

// Keeps a view's corners right when its size changes.
@MainActor private final class EncoreCorners: NSObject {
    let configuration: UICornerConfiguration
    var observation: NSKeyValueObservation?
    init(_ configuration: UICornerConfiguration, _ layer: CALayer) {
        self.configuration = configuration
        super.init()
        configuration.apply(to: layer)
        observation = layer.observe(\.bounds) { layer, _ in
            guard Thread.isMainThread else { return }
            MainActor.assumeIsolated { configuration.apply(to: layer) }
        }
    }
}
nonisolated(unsafe) private var cornersKey: UInt8 = 0

extension UIView {
    @nonobjc @MainActor @preconcurrency public var cornerConfiguration: UICornerConfiguration {
        get { (objc_getAssociatedObject(self, &cornersKey) as? EncoreCorners)?.configuration ?? .corners(radius: .fixed(Double(layer.cornerRadius))) }
        set {
            objc_setAssociatedObject(self, &cornersKey, EncoreCorners(newValue, layer), .OBJC_ASSOCIATION_RETAIN_NONATOMIC)
            if self is UIVisualEffectView { clipsToBounds = true }
        }
    }

    public struct LayoutRegion: Hashable {
        public enum AdaptivityAxis: Hashable { case horizontal, vertical }           // room for window controls, which there are none of here
        enum Kind: Hashable { case safeArea, margins, readable }
        var kind: Kind
        var axis: AdaptivityAxis?
        public static func safeArea(cornerAdaptation: AdaptivityAxis? = nil) -> Self { .init(kind: .safeArea, axis: cornerAdaptation) }
        public static func margins(cornerAdaptation: AdaptivityAxis? = nil) -> Self { .init(kind: .margins, axis: cornerAdaptation) }
        public static func readableContent(cornerAdaptation: AdaptivityAxis? = nil) -> Self { .init(kind: .readable, axis: cornerAdaptation) }
    }
    @nonobjc @MainActor @preconcurrency public func layoutGuide(for region: UIView.EncoreUIKit26::LayoutRegion) -> UILayoutGuide {
        switch region.kind { case .safeArea: safeAreaLayoutGuide; case .margins: layoutMarginsGuide; case .readable: readableContentGuide }
    }
    @nonobjc @MainActor @preconcurrency public func edgeInsets(for region: UIView.EncoreUIKit26::LayoutRegion) -> UIEdgeInsets {
        switch region.kind {
        case .safeArea: return safeAreaInsets
        case .margins: return layoutMargins
        case .readable:
            let frame = readableContentGuide.layoutFrame
            return UIEdgeInsets(top: frame.minY - bounds.minY, left: frame.minX - bounds.minX, bottom: bounds.maxY - frame.maxY, right: bounds.maxX - frame.maxX)
        }
    }
    @nonobjc @MainActor @preconcurrency public func directionalEdgeInsets(for region: UIView.EncoreUIKit26::LayoutRegion) -> NSDirectionalEdgeInsets {
        let insets = edgeInsets(for: region), flipped = effectiveUserInterfaceLayoutDirection == .rightToLeft
        return NSDirectionalEdgeInsets(top: insets.top, leading: flipped ? insets.right : insets.left, bottom: insets.bottom, trailing: flipped ? insets.left : insets.right)
    }
}

extension UIButton.Configuration {
    public static func glass() -> UIButton.Configuration {
        var configuration = UIButton.Configuration.plain()
        configuration.background.visualEffect = UIBlurEffect(style: .systemThinMaterial)
        configuration.cornerStyle = .capsule
        return configuration
    }
}
