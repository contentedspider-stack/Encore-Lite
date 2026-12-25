# Software FairPlay decryption (run real App Store apps)

Encore Lite can adapt open-source apps and your own apps that need a newer iOS with no extra setup.
**Real App Store apps** are FairPlay-encrypted, and on recent apps the iOS-16 kernel cannot decrypt
them (it leaves the main binary encrypted, and it cannot read the new `.v5.supf` records at all). So
Encore Lite also has a kernel-free, software decryptor (`/usr/libexec/encore-lite/fpdecrypt`, built
from `third_party/fairplay-decrypt/`). It derives the keys in software from each app's own SINF/SUPF
license files and a **16-byte account credential** — no Apple ID password, no kernel.

You retrieve that credential **once**. After it is cached on the phone, `encore-patch` uses the
software decryptor automatically whenever the kernel decrypt leaves a binary encrypted, and App Store
apps that need iOS 26 become adaptable too. Without the credential, nothing changes: only the old
kernel path runs, exactly as before.

Honest limits:
- The credential only decrypts apps bought/downloaded by **the Apple Account it was minted from**.
- Apple **Arcade** apps need a different credential (pass an Arcade IPA to the retriever; see below).
- A few genuinely iOS-26-only apps may still not open even after decryption (the rewriter, not the
  decryptor, is the remaining limit there). Adaptation is never guaranteed per app.

---

## One-time: retrieve the 16-byte credential (on the Mac)

**What it does:** writes six small signed helper programs to the phone, restarts `fairplayd`, launches
one App Store app you own to make the system hand out a license, reads the key material back out of
`fairplayd`, and derives the 16-byte credential. No Apple password is entered anywhere.

**You need:**
- The phone on USB, unlocked.
- **Root SSH over USB.** The retriever connects as `root@127.0.0.1`. On this phone only the `mobile`
  SSH key has been confirmed so far — root SSH may need enabling first (Dopamine → OpenSSH, or the
  jailbreak's SSH toggle). If only `mobile`+`sudo` works, this step must be adapted to run the helpers
  under `sudo`; it has not been done or tested yet. **This is the one unverified step.**
- At least one App Store app **you own** installed (Claude counts).
- `python3`, `iproxy`, `idevice_id` on the Mac.

**Commands** (13 Pro Max UDID `YOUR-DEVICE-UDID`):

```bash
cd ~/Projects/Encore-Lite-ios26
python3 -m venv /tmp/fpvenv && /tmp/fpvenv/bin/pip install cryptography
```

```bash
/tmp/fpvenv/bin/python third_party/fairplay-decrypt/credential-retrieval/retrieve.py \
  --bundle third_party/ipadecrypt-credmint-bundle \
  --device-udid YOUR-DEVICE-UDID \
  --ssh-port 2222 \
  --output-dir /tmp/fpcred
```

The retriever opens its own `iproxy` tunnel on `--ssh-port`. On success it writes
`/tmp/fpcred/credential.bin` (exactly 16 bytes). For an **Arcade** credential add `--ipa <an Arcade
app's .ipa>` and have an Arcade app from the same account installed.

The helper bundle (`third_party/ipadecrypt-credmint-bundle/`) is prebuilt and signed; it is only used
here on the host and is never installed by the package.

## One-time: cache the credential on the phone

Put the 16 bytes where `encore-patch` reads them — `kCredential` in `tweak/patcher/main.mm`, which on
this rootless jailbreak is `/var/root/Library/encore-lite/credential.bin`, owned by root, mode 600.
This needs the phone password (`sudo`):

```bash
iproxy -u YOUR-DEVICE-UDID 47900:22 >/dev/null 2>&1 &
scp -P 47900 -i ~/.ssh/f0rb1dd3n_ed25519 /tmp/fpcred/credential.bin mobile@127.0.0.1:/var/mobile/Media/Downloads/credential.bin
ssh -t -p 47900 -i ~/.ssh/f0rb1dd3n_ed25519 mobile@127.0.0.1 \
  "/var/jb/usr/bin/sudo -p 'PASSWORD: ' sh -c 'mkdir -p /var/root/Library/encore-lite && install -m 600 -o root -g wheel /var/mobile/Media/Downloads/credential.bin /var/root/Library/encore-lite/credential.bin && rm -f /var/mobile/Media/Downloads/credential.bin'"
```

(Type the phone password when it asks. `kill %1` afterwards to stop the tunnel.)

## Use it

Install the package (`packages/dev.px86.encore-lite_0.4.3+ios26.2_iphoneos-arm64.deb`). From then on:

- `encore-patch auto` (the launch daemon runs it after each App Store install/update) decrypts in
  software whatever the kernel leaves encrypted, then adapts the app as usual.
- `encore-patch patch <bundle id>` does one app now; `encore-patch list` shows state.
- While an app is being adapted, opening it shows the "still adapting" message, as before.

If a binary stays encrypted, the reason is in `/var/log/encore-decrypt.log` (both the kernel and the
`== software decrypt ==` passes are kept there). "wrong account credential, or unsupported license"
means the cached credential did not mint from the account that owns that app.

---

## How it works (for maintainers)

- `third_party/fairplay-decrypt/fpcore.cpp` — C++ port of the GPL reference `core.py`: derive the
  16-byte work key from the SINF `priv` record (`AES-CBC`, key `credential XOR "0"*16`, iv
  `md5(name+iviv)`), derive a per-4096-byte-page `AES` key from each SUPF page record, decrypt the
  encrypted `__TEXT` pages, and zero the Mach-O `cryptid`. Verified byte-for-byte against `core.py` by
  `tweak/tests/fairplay.py`.
- `third_party/fairplay-decrypt/fpdecrypt.cpp` — the `fpdecrypt` CLI: walk the installed `.app`, find
  each still-encrypted arm64 binary's `SC_Info/<name>.{v5.supf|supf}` + `<name>.{v4.sinf|sinf}` (or the
  enclosing app's license), decrypt, write back.
- `tweak/patcher/main.mm` `patchApp` runs it after the kernel helper (or in place of it when the kernel
  produced no usable copy), only when `kCredential` exists. `encoreOpensStoreAppWith` (common/Host.h)
  opens the gate for iOS-26-only apps when the credential is present; `publish()` tells `EncoreLaunch`
  (via the `softDecrypt` flag) so those apps are held back and adapted rather than opened un-adapted.
