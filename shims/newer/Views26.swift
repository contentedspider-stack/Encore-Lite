// The other iOS 26 SwiftUI names apps use most (see Glass.swift for how they get Apple's names). Each keeps the view working:
// the content is always shown, and an effect the host cannot draw is left out.
import SwiftUI

// ------------------------------------------------------------------------------------------------------ glass

public struct GlassEffectTransition: Sendable {
    let kind: Int
    public static var matchedGeometry: GlassEffectTransition { .init(kind: 0) }
    public static var materialize: GlassEffectTransition { .init(kind: 1) }
    public static var identity: GlassEffectTransition { .init(kind: 2) }
}

extension View {
    @MainActor @preconcurrency public func glassEffectUnion(id: (some Hashable & Sendable)?, namespace: Namespace.ID) -> some View { self }
    @MainActor @preconcurrency public func glassEffectTransition(_ transition: GlassEffectTransition) -> some View { self }
    @MainActor @preconcurrency public func backgroundExtensionEffect() -> some View { self }
    @MainActor @preconcurrency public func backgroundExtensionEffect(isEnabled: Bool) -> some View { self }
}

nonisolated public struct GlassButtonStyle: PrimitiveButtonStyle {
    nonisolated public init() {}
    nonisolated public init(_ glass: Glass) {}
    nonisolated public func makeBody(configuration: Configuration) -> some View { Button(configuration).buttonStyle(.bordered) }
}
nonisolated public struct GlassProminentButtonStyle: PrimitiveButtonStyle {
    nonisolated public init() {}
    nonisolated public func makeBody(configuration: Configuration) -> some View { Button(configuration).buttonStyle(.borderedProminent) }
}

// -------------------------------------------------------------------------------------------- scrolling and bars

public struct ScrollEdgeEffectStyle: Hashable, Sendable {
    let kind: Int
    public static var automatic: ScrollEdgeEffectStyle { .init(kind: 0) }
    public static var hard: ScrollEdgeEffectStyle { .init(kind: 1) }
    public static var soft: ScrollEdgeEffectStyle { .init(kind: 2) }
}
public struct SearchToolbarBehavior: Hashable, Sendable {
    let kind: Int
    public static var automatic: SearchToolbarBehavior { .init(kind: 0) }
    public static var minimize: SearchToolbarBehavior { .init(kind: 1) }
}
public struct TabBarMinimizeBehavior: Hashable, Sendable {
    let kind: Int
    public static let automatic = TabBarMinimizeBehavior(kind: 0)
    public static let onScrollDown = TabBarMinimizeBehavior(kind: 1)
    public static let onScrollUp = TabBarMinimizeBehavior(kind: 2)
    public static let never = TabBarMinimizeBehavior(kind: 3)
}
public struct TabSearchActivation: Hashable, Sendable {
    let kind: Int
    public static var automatic: TabSearchActivation { .init(kind: 0) }
    public static var searchTabSelection: TabSearchActivation { .init(kind: 1) }
}
public struct ButtonSizing: Hashable, Sendable {
    let kind: Int
    public static var automatic: ButtonSizing { .init(kind: 0) }
    public static var flexible: ButtonSizing { .init(kind: 1) }
    public static var fitted: ButtonSizing { .init(kind: 2) }
}

extension View {
    nonisolated public func scrollEdgeEffectStyle(_ style: ScrollEdgeEffectStyle?, for edges: Edge.Set) -> some View { self }
    nonisolated public func scrollEdgeEffectHidden(_ hidden: Bool = true, for edges: Edge.Set = .all) -> some View { self }
    nonisolated public func searchToolbarBehavior(_ behavior: SearchToolbarBehavior) -> some View { self }
    nonisolated public func tabBarMinimizeBehavior(_ behavior: TabBarMinimizeBehavior) -> some View { self }
    nonisolated public func tabViewSearchActivation(_ activation: TabSearchActivation) -> some View { self }
    nonisolated public func buttonSizing(_ sizing: ButtonSizing) -> some View { self }
    nonisolated public func listSectionIndexVisibility(_ visibility: Visibility) -> some View { self }
    nonisolated public func listSectionMargins(_ edges: Edge.Set = .all, _ length: CGFloat?) -> some View { self }
    nonisolated public func labelReservedIconWidth(_ value: CGFloat) -> some View { self }
    nonisolated public func labelIconToTitleSpacing(_ value: CGFloat) -> some View { self }
    nonisolated public func navigationSubtitle(_ subtitle: Text) -> some View { self }
    nonisolated public func navigationSubtitle(_ subtitleKey: LocalizedStringKey) -> some View { self }
    @_disfavoredOverload nonisolated public func navigationSubtitle<S>(_ subtitle: S) -> some View where S: StringProtocol { self }

    nonisolated public func safeAreaBar(edge: VerticalEdge, alignment: HorizontalAlignment = .center, spacing: CGFloat? = nil,
                                        @ViewBuilder content: () -> some View) -> some View {
        safeAreaInset(edge: edge, alignment: alignment, spacing: spacing, content: content)
    }
    nonisolated public func safeAreaBar(edge: HorizontalEdge, alignment: VerticalAlignment = .center, spacing: CGFloat? = nil,
                                        @ViewBuilder content: () -> some View) -> some View {
        safeAreaInset(edge: edge, alignment: alignment, spacing: spacing, content: content)
    }

    // A player bar or the like: it has to stay reachable, so it floats right above the tab bar (49 points high).
    nonisolated public func tabViewBottomAccessory<Content>(@ViewBuilder content: () -> Content) -> some View where Content: View {
        accessory(content(), shown: true)
    }
    nonisolated public func tabViewBottomAccessory<Content>(isEnabled: Bool, @ViewBuilder content: () -> Content) -> some View where Content: View {
        accessory(content(), shown: isEnabled)
    }
    nonisolated func accessory<Content: View>(_ content: Content, shown: Bool) -> some View {
        overlay(alignment: .bottom) {
            if shown { content.frame(maxWidth: .infinity, minHeight: 48).background(.regularMaterial, in: Capsule()).padding(.horizontal, 12).padding(.bottom, 57) }
        }
    }
}

// ---------------------------------------------------------------------------------------------------- toolbars

public struct SpacerSizing: Sendable {
    let kind: Int
    public static let flexible = SpacerSizing(kind: 0)
    public static let fixed = SpacerSizing(kind: 1)
}
nonisolated public struct ToolbarSpacer: ToolbarContent, CustomizableToolbarContent {
    let placement: ToolbarItemPlacement
    nonisolated public init(_ sizing: SpacerSizing = .flexible, placement: ToolbarItemPlacement = .automatic) { self.placement = placement }
    @MainActor public var body: some CustomizableToolbarContent { ToolbarItem(id: "encore-spacer", placement: placement) { EmptyView() } }
}
extension ToolbarContent {
    nonisolated public func sharedBackgroundVisibility(_ visibility: Visibility) -> some ToolbarContent { self }
}
extension CustomizableToolbarContent {
    nonisolated public func sharedBackgroundVisibility(_ visibility: Visibility) -> some CustomizableToolbarContent { self }
}

// ----------------------------------------------------------------------------------------------------- buttons

extension ButtonRole {
    public static var close: ButtonRole { .cancel }
    // Not cancel: UIKit throws on an alert with two cancel buttons, and "Cancel" next to "Confirm" is the usual pair. The host has only
    // cancel and destructive, so this is the value that becomes nil, "no role", in the ButtonRole? every initializer takes.
    public static var confirm: ButtonRole {
        guard MemoryLayout<ButtonRole?>.size == MemoryLayout<ButtonRole>.size else { return .cancel }
        return unsafeBitCast(ButtonRole?.none, to: ButtonRole.self)
    }
}
nonisolated public struct DefaultButtonLabel: View {
    let role: ButtonRole?
    @MainActor public var body: some View {
        if role == .cancel { Label("Close", systemImage: "xmark") }
        else if role == .destructive { Label("Delete", systemImage: "trash") }
        else { Label("Done", systemImage: "checkmark") }
    }
}
extension Button where Label == DefaultButtonLabel {
    @preconcurrency nonisolated public init(role: ButtonRole, action: @escaping @MainActor () -> Void) {
        self.init(role: role, action: action) { DefaultButtonLabel(role: role) }
    }
}

// ------------------------------------------------------------------------------------------ environment values

extension EnvironmentValues {
    public var buttonSizing: ButtonSizing { .automatic }
    public var labelReservedIconWidth: CGFloat? { nil }
    public var labelIconToTitleSpacing: CGFloat? { nil }
}
