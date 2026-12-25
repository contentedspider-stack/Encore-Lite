// os.OSAllocatedUnfairLockFlags (iOS 18). OSAllocatedUnfairLock itself is in iOS 16 and its withLock(flags:) is compiled into the app, which
// calls the names below without checking. Netflix does in its first line of Swift and jumped to address 0 (NetflixAssertions, 2026-12-25).
import Darwin

public struct OSAllocatedUnfairLockFlags: OptionSet, RawRepresentable {
    public let rawValue: UInt32
    public init(rawValue: UInt32) { self.rawValue = rawValue }
    public static var adaptiveSpin: OSAllocatedUnfairLockFlags { .init(rawValue: 0x40000) }    // OS_UNFAIR_LOCK_FLAG_ADAPTIVE_SPIN
    @usableFromInline var _translatedValue: __os_unfair_lock_flags_t { .init(rawValue: rawValue) }
}
