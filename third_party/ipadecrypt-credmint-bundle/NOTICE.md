# ipadecrypt credential-mint bundle (prebuilt device helpers)

The signed arm64 device helpers and lookup tables used, **once, on the Mac host**, to mint the
16-byte FairPlay account credential from a jailbroken device (no Apple password). They are passed to
`third_party/fairplay-decrypt/credential-retrieval/retrieve.py` as its `--bundle` directory.

Files: `credential.ios`, `driver.ios`, `trigger.ios`, `arcade-capture.ios`, `static-key-table.bin`,
`core4-word-table.bin`.

## Origin

From the MIT-licensed [londek/ipadecrypt](https://github.com/londek/ipadecrypt) project
(`internal/credmint/bundle/`), where they are committed and reproducibly rebuilt in CI. See `LICENSE`.

**Not shipped in the Encore Lite package.** They are only run on the host during the one-time
credential retrieval (`docs/DECRYPT.md`); the installed tweak uses only the derived
`credential.bin`.
