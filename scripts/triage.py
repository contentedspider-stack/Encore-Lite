#!/usr/bin/env python3
"""Classify why a converted app crashed: a missing symbol to shim, or the app's own logic / anti-tamper to stop at.

Encore adapts an app's Mach-O by redirecting symbols, weak-linking the ones iOS 16 lacks (they read NULL), and
binding others to a zero-returning stand-in. An app that only *references* the missing APIs launches; one that
*calls* them and needs real behaviour crashes. This tool answers, for one crash, which of those it is:

  triage.py <name prefix> [--phone HELPER]        pull the newest crash of a process and classify it
  triage.py --crash report.ips [--app-dir DIR]    classify a crash report already on disk

What it adds over crash.py:
  * It finds the REAL crashing thread. A SIGSEGV re-raised as EXC_CRASH reports faultingThread = the main thread
    parked in its run loop; the actual fault is on a worker thread. crash.py prints the parked backtrace and misleads
    triage. This picks the thread that actually faulted.
  * It attributes the fault: Encore's compat library / a stand-in (-> shim the named symbol), the app's own binary or
    a third-party framework (-> app logic), and it reads the stand-in call log (/private/var/tmp/encore-missing-calls.txt).
  * It flags anti-tamper: RASP / integrity / jailbreak-detection symbols and the direct-syscall probe set in the
    faulting image, the shape that returns an empty value and null-derefs with no missing OS symbol behind it.

With --phone it pulls the faulting image and runs macho.parse_imports to name the weak (NULL) imports the rewriter
left in it; with --app-dir it reads them from local copies instead. The verdict is advisory: SHIM names a concrete
next step, STOP means the crash is the app's own code (see the stop rule in HANDOFF.md), INVESTIGATE needs the
runtime log (touch /private/var/tmp/encore-log-missing-all, relaunch, run again).
"""
import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'scripts'))
import macho  # noqa: E402

DIR = '/var/mobile/Library/Logs/CrashReporter'
MISSING_LOG = '/private/var/tmp/encore-missing-calls.txt'

# Encore's own libraries: a fault inside one of these means a stand-in or shim is implicated, not the app.
ENCORE_IMAGES = ('EncoreApps16', 'Encore26', 'EncoreNewer', 'EncoreModern16', 'libswiftObservation',
                 'libswiftSynchronization', 'ContactProvider', 'ImagePlayground')

# A thread whose top frame is one of these is waiting, not crashing: it is the signal reporter, not the fault site.
PARK_SYMBOLS = ('mach_msg2_trap', 'mach_msg_trap', 'mach_msg', 'mach_msg2_internal', 'mach_msg_overwrite',
                '__ulock_wait', '__psynch_cvwait', '__psynch_mutexwait', 'kevent', 'kevent_id', '__kevent',
                'semaphore_wait_trap', 'semaphore_timedwait', '__workq_kernreturn', 'read', 'select', '__select',
                'poll', '__wait4', 'nanosleep', '__semwait_signal', 'thread_switch')
PARK_IMAGES = ('libsystem_kernel.dylib', 'libsystem_pthread.dylib')

# OS runtime / allocator frames a null-deref surfaces in: the responsible code is the caller, so skip these when
# attributing a fault to an image.
RUNTIME_IMAGES = ('libswiftCore.dylib', 'libobjc.A.dylib', 'libdispatch.dylib', 'libsystem_platform.dylib',
                  'libsystem_malloc.dylib', 'libsystem_c.dylib', 'libc++abi.dylib', 'libc++.1.dylib',
                  'libsystem_kernel.dylib', 'libsystem_pthread.dylib', 'libswiftObjectiveC.dylib')

# Anti-tamper / RASP markers: symbols and the direct-syscall probe set a jailbreak / integrity check uses.
RASP_SYMBOL_RE = re.compile(r'rasp|tamper|jailbreak|jailbroken|integrity|attest|checkpoint|antidebug|anti_debug'
                            r'|debuggercheck|issandbox|cydia|frida|substrate', re.I)
RASP_SYSCALLS = {'_stat', '_lstat', '_open', '_opendir', '_readdir', '_sysctl', '_sysctlbyname', '_ptrace',
                 '_geteuid', '_getegid', '_getppid', '_sigaction', '_syscall', '_task_info', '_access', '_fork'}


def run_phone(helper, cmd):
    if helper is None:
        raise SystemExit('this crash needs the phone (pass --phone HELPER); or classify a saved report with --crash')
    return subprocess.run([*helper, cmd], capture_output=True).stdout.decode(errors='replace')


def load_crash(args):
    """Return (report-name, parsed-json, raw-bytes-of-faulting-image-fetcher) from --crash or the phone."""
    if args.crash:
        txt = Path(args.crash).read_text(errors='replace')
        body = txt.partition('\n')[2]                       # .ips = header line, newline, then the body JSON
        for cand in (body, txt):
            try:
                return Path(args.crash).name, json.loads(cand)
            except json.JSONDecodeError:
                continue
        raise SystemExit('could not parse %s as a crash report' % args.crash)
    report = run_phone(args.phone, "ls -t %s | grep -- '^%s-' | head -1" % (DIR, args.name)).strip()
    if not report:
        raise SystemExit('no crash report for %r' % args.name)
    raw = run_phone(args.phone, "cat '%s/%s'" % (DIR, report))
    return report, json.loads(raw.partition('\n')[2])


def img_of(images, idx):
    im = images[idx] if 0 <= idx < len(images) else {}
    return im.get('name') or (im.get('path') or '?').split('/')[-1]


def top_frame(th, images):
    frames = th.get('frames') or []
    if not frames:
        return '?', ''
    f = frames[0]
    return img_of(images, f.get('imageIndex', -1)), (f.get('symbol') or '')


def is_parked(th, images):
    name, sym = top_frame(th, images)
    base = sym.split('+')[0].strip().lstrip('_')
    return name in PARK_IMAGES or base in PARK_SYMBOLS


def candidate_threads(d):
    """Ranked indices of the threads that may have faulted, best first.

    For a genuine EXC_BAD_ACCESS the reported faultingThread is right. For a SIGSEGV re-raised as EXC_CRASH with no
    thread register state, the reported thread is the main thread parked in its run loop and the real fault is a
    worker thread that the report does not mark. Then more than one non-parked worker can look like the crash site;
    rank them, and the caller shows the alternatives rather than hiding the ambiguity."""
    images = d['usedImages']
    threads = d['threads']
    reported = d.get('faultingThread', 0)
    app = (d.get('procName') or '').strip()
    if 0 <= reported < len(threads) and not is_parked(threads[reported], images):
        return [reported], False
    scored = []
    for i, th in enumerate(threads):
        if is_parked(th, images):
            continue
        score = 0
        if th.get('triggered'):
            score += 100
        name, _ = top_frame(th, images)
        if name not in PARK_IMAGES and not name.startswith('libsystem'):
            score += 40
        frames = th.get('frames') or []
        if any(img_of(images, f.get('imageIndex', -1)) == app for f in frames[:7]):
            score += 30
        if any(k in (f.get('symbol') or '').lower() for f in frames[:8]
               for k in ('crypto', 'init', 'startnrd', 'bootstrap', 'provision', 'weakinit')):
            score += 5
        scored.append((score, i))
    scored.sort(reverse=True)
    order = [i for _, i in scored] or [reported]
    ambiguous = len(scored) > 1 and scored[0][0] - scored[1][0] < 40
    return order, ambiguous


def fetch_image(args, path):
    """Bytes of a Mach-O image, from --app-dir or the phone; None if unavailable."""
    leaf = path.split('/')[-1]
    if args.app_dir:
        for p in Path(args.app_dir).rglob(leaf):
            if p.is_file():
                return p.read_bytes()
    if args.phone:
        tmp = '/tmp/triage_img.bin'
        run_phone(args.phone, "cp '%s' %s 2>/dev/null" % (path, tmp))
        b64 = run_phone(args.phone, "base64 < %s 2>/dev/null" % tmp)
        import base64
        try:
            return base64.b64decode(b64)
        except Exception:
            return None
    return None


def weak_encore_imports(data):
    """Names the rewriter weak-linked to Encore's compat library in this image (they read NULL unless shimmed)."""
    try:
        info = macho.parse_imports(data)
    except (ValueError, KeyError):
        return []
    out = []
    for e in info['entries']:
        leaf = (e.get('leaf') or '')
        if e['weak'] and ('EncoreApps16' in (e.get('libpath') or '') or leaf.startswith('EncoreApps16')):
            out.append(e['name'])
    return out


def rasp_report(data):
    """(rasp_symbols, syscall_hits) found in an image's symbol table — anti-tamper fingerprint."""
    try:
        names = subprocess.run(['nm', '-arch', 'arm64', '-'], input=data, capture_output=True).stdout.decode(errors='replace')
    except Exception:
        return [], set()
    syms = [l.split()[-1] for l in names.splitlines() if l.strip()]
    rasp = sorted({s for s in syms if RASP_SYMBOL_RE.search(s)})
    hits = {s for s in syms if s in RASP_SYSCALLS}
    return rasp, hits


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('name', nargs='?', help='process name prefix (with --phone)')
    ap.add_argument('--crash', help='a crash .ips already on disk')
    ap.add_argument('--phone', help='command that runs a shell line on the phone, e.g. local/takeover/phone or an ssh wrapper')
    ap.add_argument('--app-dir', help='local folder with the app\'s pulled binaries, for offline import/RASP analysis')
    ap.add_argument('--frames', type=int, default=16)
    a = ap.parse_args()
    if not a.crash and not a.name:
        ap.error('give a process name (with --phone) or --crash FILE')
    a.phone = a.phone.split() if a.phone else (None if a.crash else [str(ROOT / 'local/takeover/phone')])
    if a.phone == [str(ROOT / 'local/takeover/phone')] and not (ROOT / 'local/takeover/phone').exists():
        a.phone = None

    report, d = load_crash(a)
    images = d['usedImages']
    exc = d.get('exception', {})
    term = d.get('termination', {})
    pid = d.get('pid')
    app = (d.get('procName') or a.name or '').strip()
    print('report       :', report)
    print('process      : %s  pid=%s  version=%s' % (app, pid, d.get('bundleInfo', {}).get('CFBundleShortVersionString', '?')))
    print('exception    : %s  %s  %s' % (exc.get('type'), exc.get('signal', ''), exc.get('subtype') or exc.get('codes', '')))
    for k in ('indicator', 'details', 'reasons'):
        if term.get(k):
            print('termination  : %s %s' % (k, str(term[k])[:200]))

    # dyld aborts at launch over a strong import iOS 16 does not provide. The backtrace is just dyld's halt path
    # ("ignore backtrace"); the real signal is the termination reason naming the symbol. This is the clearest SHIM
    # case — the rewriter should have weakened or redirected that symbol — so decide it here, before thread analysis.
    reasons = ' '.join(term.get('reasons') or []) + ' ' + str(term.get('details') or '')
    m = re.search(r'Symbol not found:\s*(\S+)', reasons)
    if m or 'Symbol missing' in (term.get('indicator') or '') or (m and 'dyld' in reasons.lower()):
        sym = m.group(1) if m else '(unnamed)'
        lib = re.search(r'Referenced from:.*?/([^/]+)\s*\(', reasons)
        print('\n=== verdict ===')
        print('SHIM  — dyld aborted at LAUNCH: the binary imports %s strongly and iOS 16 has no provider.' % sym)
        print('        The rewriter left this strong (dyld halts rather than binding NULL). Fix in the rewriter:')
        print('        redirect it to the compat library if it exports it, else weaken it; or add a real shim.')
        if lib:
            print('        Referenced from: %s' % lib.group(1))
        try:
            dem = subprocess.run(['xcrun', 'swift-demangle', '-compact', sym], capture_output=True, text=True).stdout.strip()
            if dem and dem != sym:
                print('        %s = %s' % (sym, dem))
        except Exception:
            pass
        return

    order, ambiguous = candidate_threads(d)
    reported = d.get('faultingThread', 0)
    ti = order[0]
    th = d['threads'][ti]
    print('\ncrash thread : %d%s%s  (%s)' % (
        ti, '  [reported ' + str(reported) + ']' if ti != reported else '',
        '  TRIGGERED' if th.get('triggered') else '', th.get('name') or th.get('queue') or ''))
    if ti != reported:
        print('               (reported thread %d was parked in its run loop; this is the real fault site)' % reported)
    if ambiguous:
        alts = ', '.join('%d:%s' % (i, top_frame(d['threads'][i], images)[1].split('+')[0]
                                    or top_frame(d['threads'][i], images)[0]) for i in order[1:4])
        print('               (no register state in this report; other candidate fault threads: %s)' % alts)

    def img_dict(idx):
        return images[idx] if 0 <= idx < len(images) else {}

    fault_images = []
    for i, f in enumerate(th.get('frames', [])[:a.frames]):
        idx = f.get('imageIndex', -1)
        nm = img_of(images, idx)
        sym = (f.get('symbol') or '')
        print('  %2d %-44s +%#-9x %s' % (i, nm, f.get('imageOffset', 0), sym[:90]))
        if nm not in PARK_IMAGES and nm != 'libdispatch.dylib':
            fault_images.append((i, nm, img_dict(idx)))

    # Attribution: the responsible image is the first frame that is not an OS runtime/allocator helper
    # (a null-deref surfaces in swift/objc runtime, but the caller is what passed the bad value).
    print('\n--- attribution ---')
    encore_in_stack = [nm for _, nm, _ in fault_images if any(e in nm for e in ENCORE_IMAGES)]
    responsible = next(((i, nm, im) for i, nm, im in fault_images if nm not in RUNTIME_IMAGES), None)
    fault_top = responsible or (fault_images[0] if fault_images else (0, '?', {}))
    fi_name, fi_img = fault_top[1], fault_top[2]
    top_nm = fault_images[0][1] if fault_images else '?'
    if top_nm != fi_name:
        print('surfaced in   :', top_nm, '(runtime helper)')
    print('faulting image:', fi_name, '(%s)' % fi_img.get('path', '').replace('/private/var/containers/Bundle/Application/', '.../')[:80] if fi_img.get('path') else '')

    # stand-in log
    standins = []
    if a.phone:
        log = run_phone(a.phone, "grep -- ' ' %s 2>/dev/null | awk '$1==%s' 2>/dev/null" % (MISSING_LOG, pid)) if pid else ''
        standins = [l for l in log.splitlines() if l.strip()]
        if standins:
            print('stand-ins called (this pid):')
            for l in standins[:20]:
                print('   ', l)
        else:
            exists = run_phone(a.phone, "test -f %s && echo yes || echo no" % MISSING_LOG).strip()
            print('stand-in log  :', 'empty for this pid' if exists == 'yes'
                  else 'not enabled (touch /private/var/tmp/encore-log-missing, relaunch, re-run)')

    # weak / missing imports + RASP in the faulting image
    weak_names, rasp, syscalls = [], [], set()
    data = fetch_image(a, fi_img.get('path', '')) if fi_img.get('path') else None
    if data:
        weak_names = weak_encore_imports(data)
        rasp, syscalls = rasp_report(data)
        if weak_names:
            print('weak->Encore  : %d imports left NULL/stubbed in this image, e.g. %s'
                  % (len(weak_names), ', '.join(weak_names[:8])))
        if rasp:
            print('RASP symbols  :', ', '.join(rasp[:12]))
        if syscalls:
            print('probe syscalls: %s' % ', '.join(sorted(syscalls)))
    elif fi_img.get('path'):
        print('(faulting image not fetched; pass --phone or --app-dir to analyse its imports/RASP)')

    # Verdict
    print('\n=== verdict ===')
    rasp_flag = bool(rasp) or len(syscalls) >= 4
    if encore_in_stack:
        print('SHIM  — the fault is inside Encore (%s). A stand-in/shim returned a bad value.' % ', '.join(sorted(set(encore_in_stack))))
        print('        Give the symbol in the Encore frame a real implementation in shims/ and re-point it.')
    elif standins:
        sym = standins[0].split()[-1]
        print('SHIM  — a stand-in was called in this run (%s). Implement it for real in shims/newer and rebuild.' % sym)
    elif rasp_flag and not any(e in fi_name for e in ENCORE_IMAGES):
        print('STOP  — the faulting image carries anti-tamper (RASP/integrity/jailbreak) markers and no missing OS')
        print('        symbol sits behind the fault. This is the app detecting the jailbreak / re-sign and failing')
        print('        itself, not an iOS-26 gap Encore can shim. This is the stop case (see this file\'s header).')
    elif weak_names:
        print('INVESTIGATE — this image has weak imports Encore left NULL; one may be the call that faulted.')
        print('        Enable the runtime log: touch /private/var/tmp/encore-log-missing-all, relaunch, re-run triage.')
        print('        Candidates:', ', '.join(weak_names[:12]))
    elif not any(e in fi_name for e in ENCORE_IMAGES) and fi_name not in ('?',):
        print('STOP  — the fault is in the app\'s own / third-party code (%s) with no Encore stand-in involved and no' % fi_name)
        print('        missing OS symbol behind it. Not shimmable by symbol adaptation; stop and report.')
    else:
        print('INVESTIGATE — could not attribute from the crash alone. Enable encore-log-missing-all and relaunch,')
        print('        and pass --phone/--app-dir so the faulting image\'s imports can be read.')


if __name__ == '__main__':
    main()
