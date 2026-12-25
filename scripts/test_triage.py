#!/usr/bin/env python3
"""Lock triage.py's thread picker and attribution against synthetic crash reports (no device needed).

  test_triage.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import triage  # noqa: E402


def crash(threads, faulting=0, images=None):
    return {'faultingThread': faulting, 'procName': 'App', 'usedImages': images or IMAGES, 'threads': threads}


IMAGES = [
    {'name': 'App', 'base': 0, 'size': 0x100, 'path': '/x/App.app/App'},                 # 0
    {'name': 'libsystem_kernel.dylib', 'base': 0x1000, 'size': 0x100},                    # 1
    {'name': 'CoreFoundation', 'base': 0x2000, 'size': 0x100},                            # 2
    {'name': 'libswiftCore.dylib', 'base': 0x3000, 'size': 0x100},                        # 3
    {'name': 'EncoreApps16.dylib', 'base': 0x4000, 'size': 0x100},                        # 4
    {'name': 'Secret.framework', 'base': 0x5000, 'size': 0x100, 'path': '/x/App.app/Frameworks/Secret'},  # 5
    {'name': 'libsystem_pthread.dylib', 'base': 0x6000, 'size': 0x100},                   # 6
]
PARK = [{'imageIndex': 1, 'symbol': 'mach_msg2_trap'}, {'imageIndex': 2, 'symbol': '__CFRunLoopRun'}]


def fr(idx, sym=''):
    return {'imageIndex': idx, 'symbol': sym, 'imageOffset': 0x10}


def test_parked_reporter_picks_worker():
    # faultingThread 0 is the main thread parked in its run loop; the real fault is worker thread 1.
    d = crash(faulting=0, threads=[
        {'name': 'main', 'frames': PARK},
        {'name': 'worker', 'triggered': True, 'frames': [fr(5, 'crash'), fr(3, 'swift_bridge'), fr(0)]},
    ])
    order, _ = triage.candidate_threads(d)
    assert order[0] == 1, order


def test_genuine_fault_keeps_reported():
    # A real EXC_BAD_ACCESS: the reported thread actually faulted and is not parked — keep it.
    d = crash(faulting=0, threads=[
        {'name': 'main', 'frames': [fr(5, 'boom'), fr(0)]},
        {'name': 'worker', 'frames': PARK},
    ])
    order, _ = triage.candidate_threads(d)
    assert order == [0], order


def test_attribution_skips_runtime():
    # The null-deref surfaces in libswiftCore but the responsible caller is the app's own framework.
    frames = [fr(3, 'swift_unknownObjectWeakInit'), fr(5, 'Secret::init'), fr(0)]
    fi = [(i, triage.img_of(IMAGES, f['imageIndex']), IMAGES[f['imageIndex']]) for i, f in enumerate(frames)
          if triage.img_of(IMAGES, f['imageIndex']) not in triage.PARK_IMAGES]
    responsible = next((x for x in fi if x[1] not in triage.RUNTIME_IMAGES), None)
    assert responsible and responsible[1] == 'Secret.framework', responsible


def test_encore_in_stack_is_shim():
    # A fault inside Encore's own library means a stand-in/shim is implicated -> SHIM, not STOP.
    frames = [fr(4, 'encoreMissingCalled'), fr(0)]
    names = [triage.img_of(IMAGES, f['imageIndex']) for f in frames]
    assert any(any(e in nm for e in triage.ENCORE_IMAGES) for nm in names)


def main():
    tests = [v for k, v in sorted(globals().items()) if k.startswith('test_')]
    for t in tests:
        t()
        print('ok', t.__name__)
    print('%d passed' % len(tests))


if __name__ == '__main__':
    main()
