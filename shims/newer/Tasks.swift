// What .task { } (Xcode 26.4) and .tag() (26) are made of, in every app. For EncoreNewer only; EncoreApps16 has its own
// (shims/subviews/MobileModifiers.swift). A module of its own that build.py renames: called SwiftUI, it would clash with the SDK's.
import SwiftUI

nonisolated public struct _TaskModifier2: ViewModifier {
    let priority: TaskPriority
    let action: @Sendable () async -> Void

    nonisolated public init(name: String, executorPreference taskExecutor: (any TaskExecutor)?, priority: TaskPriority,
                            action: sending @escaping @isolated(any) () async -> Void) {
        self.priority = priority
        nonisolated(unsafe) let run = action
        self.action = { await run() }
    }
    @MainActor public func body(content: Content) -> some View { content.task(priority: priority, action) }
}

nonisolated public struct _TaskValueModifier2<ID: Equatable>: ViewModifier {
    let id: ID
    let priority: TaskPriority
    let action: @Sendable () async -> Void

    nonisolated public init(id: ID, name: String, executorPreference taskExecutor: (any TaskExecutor)?, priority: TaskPriority,
                            action: sending @escaping @isolated(any) () async -> Void) {
        self.id = id
        self.priority = priority
        nonisolated(unsafe) let run = action
        self.action = { await run() }
    }
    @MainActor public func body(content: Content) -> some View { content.task(id: id, priority: priority, action) }
}

// .tag(), which a Picker's or TabView's choices have.
@frozen nonisolated public struct _TagTraitWritingModifier<TagValue: Hashable>: ViewModifier {
    public let tag: TagValue
    public let includeOptional: Bool
    // Apple's .tag() asks for the version of iOS, which this library is told truthfully (OSVersion.m), and then does it the older way.
    @MainActor public func body(content: Content) -> some View { content.tag(tag, includeOptional: includeOptional) }
}
