// SwiftUI newer than iOS 17 or 18 that Xcode 26 and 27 put into every app. For EncoreNewer only.
import SwiftUI

// What ForEach's initializers call since Xcode 26. As in shims/missing/swiftui/SmallTypes.swift: the content may be anything a builder
// takes, not only views, so the value is made of views with the same layout.
private struct EncoreAnything<Content>: View {
    let content: Content
    var body: Never { fatalError() }
}
extension ForEach {
    fileprivate static func made(_ data: Data, _ id: KeyPath<Data.Element, ID>, _ content: @escaping (Data.Element) -> Content) -> Self {
        let made = ForEach<Data, ID, EncoreAnything<Content>>(data, id: id) { EncoreAnything(content: content($0)) }
        return withUnsafePointer(to: made) { UnsafeRawPointer($0).assumingMemoryBound(to: Self.self).pointee }
    }
    public static func create(_ data: Data, id: KeyPath<Data.Element, ID>, content: @escaping (Data.Element) -> Content) -> ForEach<Data, ID, Content> {
        made(data, id, content)
    }
}
extension ForEach where ID == Data.Element.ID, Data.Element: Identifiable {
    public static func create(_ data: Data, content: @escaping (Data.Element) -> Content) -> ForEach<Data, ID, Content> { made(data, \.id, content) }
}
extension ForEach where Data == Range<Int>, ID == Int {
    public static func create(_ data: Range<Int>, content: @escaping (Int) -> Content) -> ForEach<Data, ID, Content> { made(data, \.self, content) }
}
