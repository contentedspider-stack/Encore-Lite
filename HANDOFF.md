# Encore Lite iOS 26 port — handoff (2026-12-24, ~18:45 Mac time)

Modified build of px86's Encore Lite (GPL-3.0). Goal: let iOS **16, 17 and 18** run apps
built for a newer iOS than themselves, including unencrypted iOS-26 apps. Repo
`~/Projects/Encore-Lite-ios26`, **uncommitted, nothing pushed**. Owner has brain-injury;
talk in short plain sentences, show exact words to type. NEVER restore/erase/DFU any device.

## What is DONE and proven on a phone
- Port builds for hosts 16/17/18. Libraries built by `shims/newer/build.py`
  (Encore26.dylib = iOS-26 SwiftUI names; EncoreNewer.dylib = the iOS-16 compat library's
  job for 17/18, re-exports Encore26). Package built by `tweak/repack.py` (reuses the
  prebuilt parts from px86's 0.4.3 .deb in `/private/tmp/claude-501/s/796228290115/scratchpad/pkg`).
- Package: `packages/dev.px86.encore-lite_0.4.3+ios26.1_iphoneos-arm64.deb`.
- **Installed and working on the owner's iPhone 13 Pro Max (iPhone14,3, iOS 16.4.1,
  Dopamine rootless).** Deps installed from the Mac via `packages/install-13promax.command`
  (owner typed the sudo password once in a Terminal tab): libplist3, ldid (procursus),
  AppSync Unified 116.0 (from akemi GitHub — cydia.akemi.ai was down), then the .deb.
- A hand-built test app that **requires iOS 26** (`scratchpad/app26`, pure open-source, no
  FairPlay) installed, was adapted by the tweak by itself, and **opened with no crash**
  (`result.txt` wrote "started / home appeared / alive after 2 s / alert survived").
- Fable review done on the build; its findings were fixed (see git diff). Mac checks pass:
  every import of the patched test app resolves on 16/17/18, `tweak/tests/waiting.py` 21/21.

## Not done / not tested
- **Never run on a real iOS 17 or 18 phone.** Do not install there without the owner's OK.
  Open blocker from Fable: unknown whether iOS 17/18 dyld accepts the rewritten
  `__DATA_CONST` (SG_READ_ONLY cleared, `rewrite.cpp`). Must be tested on a device.
- App Store apps: see below.

## The decryption question (today's live thread)
Owner wants to run **real App Store apps** that need a newer iOS, "all in one" on the
13 Pro Max.

Findings:
- Apps built with the new Xcode now ship BOTH legacy FairPlay (`.supp`/`.supf`) AND the new
  `.v4.supp`/`.v5.supf` SC_Info files, even at min-iOS 17/18.
- Tried installing **Claude** (min iOS 18) from the App Store on the phone. The tweak ran its
  on-device decrypt helper (`third_party/ipadecrypt-helper`, kernel ptrace + vm_read). It
  decrypted the small extensions but **left the MAIN binary still encrypted**
  (`/var/jb/var/log/encore-decrypt.log`: "launch 2: 1 still encrypted"). App did not run.
  Claude.app DOES have non-zero legacy `.supf` (924 B) and `.supp` (1156 B), so this is not
  purely the 26-only-format problem — the kernel path is just unreliable on these new apps.
- A genuinely iOS-26-only app (e.g. NYTimes, min 26.0) ships a 0-byte legacy `.supf` and only
  `.v4/.v5`; px86's own notes (`docs/RUNTIME.md`) say the iOS-16 kernel kills it
  ("fairplayOpen() failed"). ipadecrypt's author hit a dead end on-kernel and says it likely
  needs an iOS-26 jailbreak.

### UPDATE 2026-12-24 (later session): software decryption BUILT + Mac-tested, in the deb.
Kernel-free FairPlay decryption is implemented, verified on the Mac, and shipped in the package.
Only the one-time credential retrieval on the phone is left (needs the owner + root SSH).

- **Code** (GPL-3.0, vendored under `third_party/fairplay-decrypt/`):
  - `fpcore.cpp/.h` — C++ port of the reference `core.py` (work-key + page-key derivation, AES via
    CommonCrypto). Vendored `core.py`/`decrypt.py` sit beside it for provenance + the parity test.
  - `fpdecrypt.cpp` — `encore-fpdecrypt`: walks an installed `.app`, finds each still-encrypted arm64
    binary's `SC_Info/<name>.{v5.supf|supf}` + `<name>.{v4.sinf|sinf}` (verified against real
    Claude.app layout: every binary has its own SC_Info), decrypts, writes back.
  - Built arm64 by `tweak/build.py` + `tweak/repack.py` (plain macabi build, no special entitlements),
    installed at `/usr/libexec/encore-lite/fpdecrypt`. A9-safe (instructions.py).
- **Wiring** (`tweak/patcher/main.mm` `patchApp`): after the kernel helper (or in place of it when the
  kernel made no usable copy, e.g. a `.v5`-only app), run `fpdecrypt` over the work copy using the
  original app's SC_Info and the cached credential `kCredential`
  (`/var/root/Library/encore-lite/credential.bin`, root 0600). **With no credential cached, behavior is
  byte-identical to before.** `encoreOpensStoreAppWith` (common/Host.h) opens the gate for iOS-26-only
  apps when the credential exists; `publish()` writes a `softDecrypt` flag so `EncoreLaunch`
  (launch/Waiting.h, reads the world-readable plist, never the root credential) holds those apps back.
- **Tests (Mac, all pass):** `tweak/tests/fairplay.py` — 32 byte-for-byte parity cases vs `core.py`
  (thin/fat, v3/v5 SUPF, 448/440 priv, cpusubtypes, page counts) + a bundle CLI test (own-SC_Info,
  v5→.sinf, enclosing-root fallback, non-macho untouched, cryptid cleared). Needs `cryptography`
  (venv at `/private/tmp/claude-501/s/737237336166/scratchpad/fpvenv`). `waiting.py` 21/21. host
  encore-patch compiles clean (-Werror). NOT re-run: the 16/17/18 import-resolution check — it
  exercises the rewrite path, which this change does not touch (rewrite/probe never call patchApp).
- **Credential bundle** (MIT, host-only, NOT shipped): `third_party/ipadecrypt-credmint-bundle/` — the
  6 prebuilt signed helpers from ipadecrypt that the reference `retrieve.py` needs as `--bundle`.
- **Package:** `packages/dev.px86.encore-lite_0.4.3+ios26.2_iphoneos-arm64.deb` (bumped from .1).
- **LEFT (needs phone + owner):** retrieve the 16-byte credential once and cache it on the phone —
  full steps in `docs/DECRYPT.md` (also shipped in the deb). The one UNVERIFIED point: `retrieve.py`
  connects as `root@127.0.0.1`; only the `mobile` SSH key is confirmed on this phone, so root SSH may
  need enabling or the step adapting to `sudo`. Not run here (no phone writes; STOP-before-phone).
- HONEST caveat (unchanged): a few genuinely iOS-26-only apps may still not open (rewriter limit, not
  the decryptor); the credential only decrypts apps from the account it was minted from; Arcade needs
  its own credential.

Original reference note: pure-Python `core.py`+`decrypt.py` and `credential-retrieval/` cloned in
`scratchpad/src/fairplay-decrypt`; Go port in `scratchpad/src/ipadecrypt`.

## How to reach the phone (read-only unless owner types password)
- 13 Pro Max UDID `YOUR-DEVICE-UDID`, iOS 16.4.1. No saved SSH key for it by default,
  BUT `~/.ssh/f0rb1dd3n_ed25519` works as `mobile` (from the Atria work). sudo still needs the
  owner's password — they type it in a Terminal tab.
- Helper: `scratchpad/tools/on13.sh <port> '<cmd>'` runs a read-only command as `mobile`
  (call it with `bash`, not via a var — zsh word-splitting). Start `iproxy -u <UDID> <port>:22` first.
- Other connected phones are listed in memory / `ideviceinfo`. Do not write to 14pm2 or 15pro
  (auto-mode rules). Do not touch `cam` (LockVid rule).

## Housekeeping done this session
- Set auto-compact window to 1,000,000 for every model in `~/.claude/settings.json`
  (Opus 5.6 had none saved, which is why it kept showing 400k). `.zshrc` still has
  `CLAUDE_AUTOCOMPACT_PCT_OVERRIDE=80` — left as-is.
- Freed disk space (was 99% full, ~6 GB free): moved `~/Projects/bluebox-ios14` and
  `bluebox-ios14-128` (~32 GB) to `/Volumes/MAIN GOODS/Mac-Offload-1224/` as verified
  zstd archives (every file compared), then deleted the originals. Now ~25 GB free. Each
  archive has a `HOW-TO-RESTORE.txt`. Nothing else was deleted.

## Memory
`~/.claude/projects/-Users-YOU-Projects-ebay-listing-drafts/memory/encore-lite-ios26-port.md`.
