#!/usr/bin/env python3
"""Build the libraries for apps that need a newer iOS than 18, or that run on iOS 17 and 18.

  build.py <output folder> <folder with export lists of iOS 17> <the same of iOS 18> <SwiftUI.tbd of iOS 16>

Encore26.dylib      names SwiftUI and UIKit gained in iOS 26, FoundationModels, and small parts of the runtime. Loads on iOS 16, 17 and 18.
EncoreNewer.dylib   what EncoreApps16 is on iOS 16, for iOS 17 and 18: only the parts that do not depend on iOS 16's insides.
                    Never loads on iOS 16. It re-exports Encore26.
"""
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
MOBILE = HERE.parent / 'mobile'
OUT, EX17, EX18, TBD16 = (Path(a).resolve() for a in sys.argv[1:5])
SDK = subprocess.check_output(['xcrun', '--sdk', 'iphoneos', '--show-sdk-path'], text=True).strip()
FRAMEWORKS = Path(SDK) / 'System/Library/Frameworks'

# Without SymbolImages, Section and the like: see the list of what depends on iOS 16 in the notes of each file.
NEWER = '''OSVersion.m MissingClasses.m MissingFunctions.c MissingFunctionThunks.s MissingData.c UIKitSelectors.m AppSelectorGaps.m
FoundationCompat.m MetricMetadata.m Screen.m SampleBufferRenderer.m TraitMutations.m TraitObserver.m SymbolNames.m AssociatedWitness.c
AsyncIteratorThunk.s AsyncIteratorThunkSize.c AsyncIteratorNext.swift NewerConstants.m NewerFunctions.m'''.split()


def run(*args):
    subprocess.run([str(a) for a in args], check=True, stdin=subprocess.DEVNULL)


def words(path):
    return set(re.findall(r'_\$s[A-Za-z0-9_$]+', path.read_text(errors='replace')))


def names(*args):
    return set(subprocess.check_output(['xcrun', 'nm', *map(str, args)], text=True).split())


def plain(symbols, module='SwiftUI'):
    """Demangled name -> symbol. An extension of another module's type is mangled as one even when both are called SwiftUI."""
    symbols = sorted(symbols)
    text = subprocess.run(['xcrun', 'swift-demangle', '-compact'], input='\n'.join(symbols), text=True, capture_output=True, check=True).stdout
    out = {}
    for symbol, name in zip(symbols, text.splitlines()):
        out.setdefault(name.replace('(extension in %s):' % module, '').replace('EncoreTasks.', 'SwiftUI.').replace(' in EncoreTasks', ' in SwiftUI').replace('< where', '<where'), []).append(symbol)
    return out


def apples_names(obj, host, module='SwiftUI', lists=('SwiftUI.framework/SwiftUI.tbd', 'SwiftUICore.framework/SwiftUICore.tbd')):
    """Apple's names that an object has, and those it has under another one: a list of (its name, Apple's)."""
    mine = names('-gjU', obj)
    apple = set().union(*(words(FRAMEWORKS / path) for path in lists))
    theirs, own = plain(apple - mine - host, module), plain(mine - apple, module)
    # `where` clauses about a type's own parameters are in the mangled name only if the declaration needs them.
    return (mine & apple) - host, [(own[n][0], theirs[n][0]) for n in sorted(own.keys() & theirs.keys()) if len(own[n]) == len(theirs[n]) == 1]


# Our file -> (Apple's module, its export lists, the systems whose names are left to them). A name that iOS 18 has is still wanted on 16
# and 17: an app is only pointed at ours where its system lacks the name.
MODULES = {
    'OS.swift': ('os', ['../../../usr/lib/swift/libswiftos.tbd'], ('16',)),
    'Models.swift': ('FoundationModels', ['FoundationModels.framework/FoundationModels.tbd'], ('16', '17', '18')),
    'UIKit26.swift': ('UIKit', ['UIKit.framework/UIKit.tbd'], ('16', '17', '18')),
}


def module(source):
    """An object with Apple's names for one of MODULES -> (object, names to export, aliases)."""
    name, lists, hosts = MODULES[source]
    obj = OUT / (source + '.o')
    run('xcrun', '--sdk', 'iphoneos', 'swiftc', '-target', 'arm64-apple-ios16.0', '-sdk', SDK, '-module-name', 'Encore' + source.split('.')[0], '-Xfrontend',
        '-module-abi-name', '-Xfrontend', name, '-parse-as-library', '-enable-library-evolution', '-O', '-wmo', '-target-cpu', 'apple-a9', '-emit-object', '-o', obj,
        HERE / source)
    leaf = 'libswiftos.dylib' if name == 'os' else name
    folders = {'16': TBD16.parent, '17': EX17, '18': EX18}
    host = set().union(*(words(f) for h in hosts for f in folders[h].rglob(leaf + '.tbd') if f.is_file()))
    same, aliases = apples_names(obj, host, name, lists)
    print('%s: %d of Apple\'s names, %d of them renamed' % (source, len(same) + len(aliases), len(aliases)))
    return obj, same | {new for _old, new in aliases}, aliases


def views():
    obj = OUT / 'views26.o'
    run('xcrun', '--sdk', 'iphoneos', 'swiftc', '-target', 'arm64-apple-ios16.0', '-sdk', SDK, '-module-name', 'EncoreNewer', '-Xfrontend', '-module-abi-name',
        '-Xfrontend', 'SwiftUI', '-parse-as-library', '-enable-library-evolution', '-O', '-wmo', '-target-cpu', 'apple-a9', '-emit-object', '-o', obj,
        HERE / 'Glass.swift', HERE / 'Views26.swift')
    host = words(TBD16)
    for folder in (EX17, EX18):
        for listing in folder.rglob('*SwiftUI*'):
            if listing.is_file():
                host |= words(listing)
    same, aliases = apples_names(obj, host)
    with ThreadPoolExecutor() as pool:
        more = list(pool.map(module, MODULES))
    objects = [obj, *(m[0] for m in more), OUT / 'Runtime.o']
    run('xcrun', '--sdk', 'iphoneos', 'clang', '-target', 'arm64-apple-ios16.0', '-mcpu=apple-a9', '-O2', '-Wall', '-Werror', '-fvisibility=hidden', '-c',
        HERE / 'Runtime.c', '-o', objects[-1])
    aliases = aliases + sum((m[2] for m in more), [])
    exports = sorted(same.union({new for _old, new in aliases}, *(m[1] for m in more), {'_os_unfair_lock_lock_with_flags', '_swift_task_immediate'}))
    (OUT / 'views26.exports').write_text('\n'.join(exports) + '\n')
    (OUT / 'views26.aliases').write_text(''.join('%s %s\n' % pair for pair in aliases))
    out = OUT / 'Encore26.dylib'
    run('xcrun', '--sdk', 'iphoneos', 'swiftc', '-target', 'arm64-apple-ios16.0', '-sdk', SDK, '-emit-library', '-o', out, *objects, '-Xlinker', '-install_name', '-Xlinker',
        '@loader_path/Encore26.dylib', '-Xlinker', '-exported_symbols_list', '-Xlinker', OUT / 'views26.exports', '-Xlinker', '-alias_list',
        '-Xlinker', OUT / 'views26.aliases', '-Xlinker', '-dead_strip', '-Xlinker', '-not_for_dyld_shared_cache')
    print('Encore26: %d names, %d of them renamed' % (len(exports), len(aliases)))
    return out


def newer(views26):
    def compiled(name):
        obj = OUT / (name + '.o')
        if name.endswith('.swift'):
            run('xcrun', '--sdk', 'iphoneos', 'swiftc', '-target', 'arm64-apple-ios17.0', '-sdk', SDK, '-module-name', 'EncoreNewerNext', '-parse-as-library',
                '-O', '-wmo', '-emit-object', '-o', obj, MOBILE / name)
        else:
            run('xcrun', '--sdk', 'iphoneos', 'clang', '-target', 'arm64-apple-ios17.0', '-mcpu=apple-a12', '-O2', '-DENCORE_MODERN', '-fblocks',
                '-Wno-everything', *(['-fobjc-arc'] if name.endswith('.m') else []), '-c', MOBILE / name, '-o', obj)
        return obj
    with ThreadPoolExecutor() as pool:
        later = pool.submit(run, 'xcrun', '--sdk', 'iphoneos', 'swiftc', '-target', 'arm64-apple-ios17.0', '-sdk', SDK, '-module-name', 'EncoreSwiftUIMissing',
                            '-Xfrontend', '-module-abi-name', '-Xfrontend', 'SwiftUI', '-Xfrontend', '-disable-availability-checking', '-parse-as-library',
                            '-enable-library-evolution', '-O', '-wmo', '-suppress-warnings', '-emit-object', '-o', OUT / 'later18.o', HERE / 'Later18.swift',
                            *(HERE.parent / 'missing/swiftui' / n for n in ('Tabs.swift', 'GestureRepresentable.swift')))
        tasks = pool.submit(run, 'xcrun', '--sdk', 'iphoneos', 'swiftc', '-target', 'arm64-apple-ios17.0', '-sdk', SDK, '-module-name', 'EncoreTasks',
                            '-Xfrontend', '-disable-availability-checking', '-parse-as-library', '-enable-library-evolution', '-O', '-wmo', '-suppress-warnings',
                            '-emit-object', '-o', OUT / 'tasks.o', HERE / 'Tasks.swift')
        objects = list(pool.map(compiled, NEWER))
        later.result()
        tasks.result()
    objects += [OUT / 'later18.o', OUT / 'tasks.o']
    host = set().union(*(words(f) for f in EX17.rglob('*SwiftUI*') if f.is_file()))
    same, aliases = apples_names(OUT / 'later18.o', host)
    aliases += apples_names(OUT / 'tasks.o', host)[1]
    (OUT / 'later18.aliases').write_text(''.join('%s %s\n' % pair for pair in aliases))
    out = OUT / 'EncoreNewer.dylib'
    run('xcrun', '--sdk', 'iphoneos', 'swiftc', '-target', 'arm64-apple-ios17.0', '-sdk', SDK, '-emit-library', '-o', out, *objects, '-Xlinker', '-install_name', '-Xlinker',
        '/usr/lib/EncoreNewer.dylib', '-Xlinker', '-reexport_library', '-Xlinker', views26, '-Xlinker', '-U', '-Xlinker', '_encoreRegisterSelectorSlots',
        *sum((['-framework', f] for f in 'Foundation UIKit CoreGraphics Security CoreMedia VideoToolbox AVFoundation'.split()), []),
        '-Xlinker', '-weak_framework', '-Xlinker', 'JavaScriptCore', '-Xlinker', '-alias_list', '-Xlinker', OUT / 'later18.aliases', '-Xlinker', '-not_for_dyld_shared_cache')
    print('EncoreNewer: %d SwiftUI names, %d of them renamed' % (len(same) + len(aliases), len(aliases)))
    return out


OUT.mkdir(parents=True, exist_ok=True)
newer(views())
