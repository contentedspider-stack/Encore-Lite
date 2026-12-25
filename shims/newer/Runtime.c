// Functions of libSystem and Swift's runtime that iOS 16 and 17 lack, for Encore26.
#include <os/lock.h>
#include <stdbool.h>
#include <stdint.h>

#define EXPORT __attribute__((visibility("default")))

// iOS 18. The flags only say whether a waiter may spin before it sleeps.
EXPORT void encore_lock_with_flags(os_unfair_lock_t lock, uint32_t flags) __asm__("_os_unfair_lock_lock_with_flags");
void encore_lock_with_flags(os_unfair_lock_t lock, uint32_t flags) { (void)flags; os_unfair_lock_lock(lock); }

// swift_task_immediate (iOS 26): what Task.immediate { } in the app calls with a task it created but did not enqueue, after it found that
// the current thread may run it. As in ../missing/runtime/StartOnMainActor.c, which explains the thread slot.
typedef struct { void *identity; uintptr_t implementation; } ExecutorRef;
extern __attribute__((swiftcall)) void swift_job_run(void *job, ExecutorRef executor);
extern __attribute__((swiftcall)) void swift_task_enqueue(void *job, ExecutorRef executor);
extern __attribute__((swiftcall)) void *swift_task_getCurrent(void);
extern void *swift_retain(void *object);
enum { kCurrentTaskSlot = 103 };

EXPORT __attribute__((swiftcall)) void swift_task_immediate(void *task, ExecutorRef executor) {
    uintptr_t base;
    __asm__("mrs %0, TPIDRRO_EL0" : "=r"(base));
    void *volatile *slot = (void *volatile *)(base & ~(uintptr_t)7) + kCurrentTaskSlot;
    void *caller = swift_task_getCurrent();
    swift_retain(task);
    if (caller && *slot != caller) { swift_task_enqueue(task, executor); return; }
    if (caller) *slot = 0;
    swift_job_run(task, executor);
    if (caller) *slot = caller;
}
