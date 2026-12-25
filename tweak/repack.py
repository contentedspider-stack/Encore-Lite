#!/usr/bin/env python3
"""Build the rootless package from an unpacked release of Encore Lite and this folder's sources.

  repack.py <unpacked release: its data folder> <output of shims/newer/build.py> <work folder>

The public sources do not have everything the full build (build.py) needs, so EncoreApps16 and the libraries beside it come from the
release. What this repository changes is compiled here: encore-patch, the three tweaks, the control app and shims/newer.
"""
import subprocess
import sys
import types
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / 'scripts'))
sys.path.insert(0, str(ROOT / 'scripts/modern/relink27'))
sys.path.insert(0, str(HERE))
for unused in ('build_ios16_tbds', 'dsc', 'rewrite_app'):     # they read an iOS 16 system for the full build's lists
    sys.modules[unused] = types.ModuleType(unused)
import build  # noqa: E402

RELEASE, NEWER, WORK = (Path(a).resolve() for a in sys.argv[1:4])
JB = RELEASE / 'var/jb'
ARCHITECTURE = 'iphoneos-arm64'


def main():
    build.OUT = WORK
    WORK.mkdir(parents=True, exist_ok=True)
    number, root, _embeds, _system = build.JAILBREAKS[ARCHITECTURE]
    tweaks = (('installer', 'EncoreInstaller', ()), ('launch', 'EncoreLaunch', ()), ('store', 'EncoreStore', (*build.UIKIT, '-framework', 'QuartzCore')))
    with ThreadPoolExecutor() as pool:
        app = pool.submit(build.run, 'bash', HERE / 'app/build_app.sh')
        patcher = pool.submit(build.device, build.PATCHER, 'encore-patch', '-std=c++17', '-DENCORE_JAILBREAK=%d' % number,
                              entitlements=HERE / 'patcher/entitlements.plist')
        soft = pool.submit(build.device, build.SOFT_DECRYPT, 'fpdecrypt', '-std=c++17', '-Wno-deprecated-declarations')
        libraries = {name: pool.submit(build.device, [HERE / folder / (name + '.m')], name + '.dylib', '-dynamiclib', '-install_name',
                                       '%s/%s%s.dylib' % (root, build.TWEAKS, name), *more, architectures=('arm64', 'arm64e')) for folder, name, more in tweaks}
        app.result()
        new = {'usr/bin/encore-patch': patcher.result(), 'usr/libexec/encore-lite/fpdecrypt': soft.result(),
               **{build.TWEAKS + n + '.dylib': f.result() for n, f in libraries.items()}}
    beside = 'usr/lib/encore-lite/'
    build.run(sys.executable, ROOT / 'shims/newer/attach.py', JB / beside / 'EncoreApps16.dylib', WORK / 'EncoreApps16.dylib')
    new[beside + 'EncoreApps16.dylib'] = WORK / 'EncoreApps16.dylib'
    for name in ('Encore26.dylib', 'EncoreNewer.dylib'):
        out = WORK / name
        out.write_bytes((NEWER / name).read_bytes())
        build.run('strip', '-x', out)
        build.run('ldid', '-S', '-Cadhoc', out)
        new[beside + name] = out
    for path in sorted((ROOT / 'build/app/EncoreLite.app').iterdir()):
        new['Applications/EncoreLite.app/' + path.name] = path
    files = {str(p.relative_to(JB)): (p.read_bytes(), p.stat().st_mode & 0o777) for p in sorted(RELEASE.rglob('*')) if p.is_file()}
    for name, path in new.items():
        program = name.endswith('.dylib') or name in ('usr/bin/encore-patch', 'usr/libexec/encore-lite/fpdecrypt', 'Applications/EncoreLite.app/EncoreLite')
        files[name] = (path.read_bytes(), 0o755 if program else 0o644)
    # Refresh the shipped notices so the new component's licensing is current in the package too.
    files['usr/share/doc/encore-lite/THIRD_PARTY_NOTICES.md'] = ((ROOT / 'THIRD_PARTY_NOTICES.md').read_bytes(), 0o644)
    files['usr/share/doc/encore-lite/fairplay-decrypt-LICENSE'] = ((ROOT / 'third_party/fairplay-decrypt/LICENSE').read_bytes(), 0o644)
    files['usr/share/doc/encore-lite/DECRYPT.md'] = ((ROOT / 'docs/DECRYPT.md').read_bytes(), 0o644)
    out = build.package(ARCHITECTURE, files)
    print('%s: %d files, %.1f MB' % (out, len(files), out.stat().st_size / 1e6))


if __name__ == '__main__':
    main()
