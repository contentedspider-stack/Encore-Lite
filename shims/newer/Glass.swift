// iOS 26's glass and the view modifiers around it, for apps that require iOS 26 on iOS 17 and 18.
//
// Compiled with -module-abi-name SwiftUI, so every name comes out as Apple's. A view keeps its content and gets the closest
// thing the host has: a thin material for glass, nothing for effects that only decorate.
import SwiftUI

public struct Glass: Equatable, Sendable {
    var kind = 0
    var color: Color?
    var reacts = false
    public static var regular: Glass { Glass() }
    public static var clear: Glass { Glass(kind: 1) }
    public static var identity: Glass { Glass(kind: 2) }
    public func tint(_ color: Color?) -> Glass { var g = self; g.color = color; return g }
    public func interactive(_ isEnabled: Bool = true) -> Glass { var g = self; g.reacts = isEnabled; return g }
    public static func == (a: Glass, b: Glass) -> Bool { a.kind == b.kind && a.color == b.color && a.reacts == b.reacts }
}

public struct DefaultGlassEffectShape: Shape {
    nonisolated public init() {}
    nonisolated public func path(in rect: CGRect) -> Path { Capsule().path(in: rect) }
}

public struct GlassEffectContainer<Content: View>: View {
    nonisolated(unsafe) let content: Content
    nonisolated public init(spacing: CGFloat? = nil, @ViewBuilder content: () -> Content) { self.content = content() }
    public var body: some View { content }
}

struct GlassStandIn<S: Shape>: ViewModifier {
    let glass: Glass, shape: S
    func body(content: Content) -> some View {
        content.background {
            if glass.kind != 2 {
                ZStack {
                    shape.fill(glass.kind == 1 ? AnyShapeStyle(.ultraThinMaterial) : AnyShapeStyle(.regularMaterial))
                    if let color = glass.color { shape.fill(color.opacity(0.6)) }
                }
            }
        }
    }
}

extension View {
    nonisolated public func glassEffect(_ glass: Glass = .regular, in shape: some Shape = DefaultGlassEffectShape()) -> some View {
        modifier(GlassStandIn(glass: glass, shape: shape))
    }
    nonisolated public func glassEffectID(_ id: (some Hashable & Sendable)?, in namespace: Namespace.ID) -> some View { self }
}
