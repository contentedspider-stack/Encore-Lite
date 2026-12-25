# fairplay-decrypt (vendored + C++ port)

Kernel-free FairPlay decryption: derive page keys in software from an app's SINF/SUPF license files
and a 16-byte account credential, then AES-decrypt the encrypted arm64 Mach-O pages. No kernel,
no ptrace, no special entitlements — so it runs on the iOS-16 host and reads the new `.v5.supf`
records the iOS-16 kernel cannot open.

## Origin

The algorithm and the Python reference are from the GPL-3.0 **fairplay-decrypt** project. See
`LICENSE` (GNU GPL v3).

Vendored unchanged, for provenance and the parity test:

- `core.py` — page-key derivation and Mach-O decryption (the reference the C++ port mirrors).
- `decrypt.py` — IPA-level driver (SINF/SUPF selection logic the CLI mirrors for on-disk bundles).
- `credential-retrieval/retrieve.py` — the one-time, host-driven retriever that mints the 16-byte
  credential from a jailbroken device over USB SSH (no Apple password). It needs the signed device
  helpers in `third_party/ipadecrypt-credmint-bundle/` (passed as `--bundle`). See `docs/DECRYPT.md`.
- `credential-retrieval/native_ssh.py` — vendored, with ONE local change: it honors `ENCORE_SSH_KEY`
  and `ENCORE_SSH_USER` so the retriever can use a specific SSH identity/login (upstream hard-codes a
  default root key). Used by `scripts/go-13pm.command`.

## This project's additions (also GPL-3.0)

- `fpcore.h` / `fpcore.cpp` — a C++ port of `core.py`, using CommonCrypto for AES and MD5. Verified
  byte-for-byte against `core.py` by `tweak/tests/fairplay.py` (thin/fat, v3/v5 SUPF, 448/440-byte
  SINF priv, several page counts and cpusubtypes).
- `fpdecrypt.cpp` — `encore-fpdecrypt`, the on-device CLI. Walks an installed `.app` bundle, finds
  each still-encrypted arm64 binary's SINF/SUPF under its own `SC_Info/` (falling back to the
  enclosing app's license, per `decrypt.py`), and writes the decrypted binary back. Built for arm64
  by `tweak/build.py` / `tweak/repack.py` and installed at `/usr/libexec/encore-lite/fpdecrypt`.
  `encore-patch` runs it as a fallback whenever the kernel decrypt leaves a binary encrypted.
- `fptest.cpp` — parity-test driver (not shipped).

Honest limits: a few genuinely iOS-26-only apps may still fail, and the credential only decrypts
apps owned by the Apple Account it was minted from.
