#!/usr/bin/env python3
"""Parity test for the C++ FairPlay port (third_party/fairplay-decrypt/fpcore.cpp).

Builds synthetic FairPlay artifacts with the vendored Python reference (core.py), decrypts them two
ways — with the reference and with the compiled C++ core — and checks that both recover the known
plaintext and agree byte-for-byte. Also checks thin and fat (universal) layouts, v3 and v5 SUPF, and
448- and 440-byte SINF priv records. No device, no network; runs on a Mac.

  python3 tweak/tests/fairplay.py
"""
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
VENDOR = ROOT / "third_party/fairplay-decrypt"
sys.path.insert(0, str(VENDOR))
import core  # noqa: E402

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # noqa: E402
import hashlib  # noqa: E402

ARM64 = 0x0100000C
PAGE = 4096
RNG = __import__("random").Random(0xF0CACC1A)


def rnd(n):
    return bytes(RNG.getrandbits(8) for _ in range(n))


def aes_cbc_encrypt(key, iv, data):
    op = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return op.update(data) + op.finalize()


def make_sinf(credential, work, priv_len):
    """A one-sinf license whose priv record `credential` decodes to `work`."""
    name = b"test.app\x00padding"
    iviv = rnd(16)
    # clear priv layout checked by core.derive_work16: itun / key / iviv markers at fixed offsets.
    clear = bytearray(432)
    clear[0:4] = b"itun"
    clear[20:24] = b"key "
    clear[24:40] = work
    clear[44:48] = b"iviv"
    for i in range(48, 432):  # fill the rest so it is not all zero
        clear[i] = (i * 7) & 0xFF
    key = core._xor(credential, b"0" * 16)
    iv = hashlib.md5(name.split(b"\0", 1)[0] + iviv).digest()
    raw_priv = aes_cbc_encrypt(key, iv, bytes(clear))
    assert len(raw_priv) == 432
    if priv_len == 448:
        # A 448-byte record: core decrypts all 448 bytes, so re-encrypt 448 bytes of clear.
        clear448 = bytes(clear) + bytes(16)
        raw_priv = aes_cbc_encrypt(key, iv, clear448)
    elif priv_len == 440:
        raw_priv = raw_priv + bytes(8)  # 440 = 432 + 8 zero trailer
    else:
        raise ValueError(priv_len)

    def atom(tag, payload):
        return struct.pack(">I", len(payload) + 8) + tag + payload

    schi = atom(b"name", name) + atom(b"iviv", iviv) + atom(b"priv", raw_priv) + atom(b"user", rnd(4)) + atom(b"key ", bytes([0]) + rnd(3))
    return atom(b"sinf", atom(b"schi", schi))


def make_supf(version, subtype, records, magic=None):
    """A SUPF with one arm64 architecture block holding `records` (each 16-byte wrapped + 16-byte iv)."""
    assert version in (3, 5)
    header_size = 32 if version == 3 else 12
    magic = magic or {3: b"507", 5: b"510"}[version]
    pages = len(records)
    header = struct.pack(">I", pages) + bytes(header_size - 4)  # pages, then padding to header_size
    body = header + b"".join(records)
    arch = struct.pack(">III", ARM64, subtype, 0)[:0]  # placeholder, replaced below
    # arch block: length, cpu, subtype, then body. length counts cpu(4)+subtype(4)+body? core reads
    # cpu@pos+4, subtype@pos+8, pages@pos+header_size, records@pos+4+header_size, advances pos+length+4.
    arch_payload = struct.pack(">II", ARM64, subtype) + body[8:] if False else None
    # Build exactly to core.arm64_supf_record_offset's expectations:
    #   at pos: length(4) cpu(4) subtype(4) [header_size-? ...] ; pages@pos+header_size ; records@pos+4+header_size
    # So the bytes after the 4-byte length are: cpu, subtype, (header_size-8 bytes before pages?) ...
    # core reads pages at pos+header_size (absolute), i.e. header_size bytes after the length field start.
    tail = bytearray(header_size + pages * 32)
    struct.pack_into(">I", tail, 0, ARM64)      # cpu  at pos+4  -> tail[0]
    struct.pack_into(">I", tail, 4, subtype)    # subtype at pos+8 -> tail[4]
    struct.pack_into(">I", tail, header_size - 4, pages)  # pages at pos+header_size -> tail[header_size-4]
    off = header_size
    for rec in records:
        tail[off:off + 32] = rec
        off += 32
    length = len(tail)
    block = struct.pack(">I", length) + bytes(tail)
    # core reads count at offset 8 and the first arch block at offset 12: version(1) magic(3) pad(4) count(4).
    return bytes([version]) + magic + bytes(4) + struct.pack(">I", 1) + block


def make_macho(fat, subtype, page_count, cryptoff_pages=1):
    """A minimal arm64 Mach-O (optionally in a fat wrapper) with LC_ENCRYPTION_INFO_64."""
    cryptoff = cryptoff_pages * PAGE
    cryptsize = page_count * PAGE
    # header + one LC_SEGMENT-ish padding so load commands are plausible; we only need LC_ENCRYPTION_INFO_64.
    enc = struct.pack("<IIIII", 0x2C, 24, cryptoff, cryptsize, 1) + bytes(4)  # cmd,size,cryptoff,cryptsize,cryptid,pad
    cmds = enc
    ncmds = 1
    header = struct.pack("<IiiIIIII", 0xFEEDFACF, ARM64, subtype, 2, ncmds, len(cmds), 0, 0)
    slice_bytes = bytearray(header + cmds)
    if len(slice_bytes) > cryptoff:
        raise ValueError("header larger than cryptoff")
    slice_bytes += bytes(cryptoff - len(slice_bytes))
    plaintext = rnd(cryptsize)
    slice_bytes += plaintext
    slice_bytes += bytes(PAGE)  # a trailing page so cryptoff+cryptsize < slice end is fine
    slice_bytes = bytes(slice_bytes)
    if not fat:
        return slice_bytes, 0, plaintext
    base = 4096
    fat_hdr = struct.pack(">II", 0xCAFEBABE, 1) + struct.pack(">IIIII", ARM64, subtype, base, len(slice_bytes), 12)
    blob = bytearray(base)
    blob[0:len(fat_hdr)] = fat_hdr
    blob += slice_bytes
    return bytes(blob), base, plaintext


def encrypt_pages(macho, base, subtype, sinf, supf, credential, page_count, cryptoff_pages=1):
    """Encrypt the plaintext pages in place so core/C++ decryption recovers them."""
    work = core.derive_work16(credential, sinf)
    record_start = core.arm64_supf_record_offset(supf, page_count, subtype)
    data = bytearray(macho)
    cryptoff = cryptoff_pages * PAGE
    for lp in range(page_count):
        rec = supf[record_start + 32 * lp: record_start + 32 * (lp + 1)]
        abs_index = (base + cryptoff) // PAGE + lp
        key = core.derive_page_key(rec[:16], abs_index, work)
        start = base + cryptoff + PAGE * lp
        pt = bytes(data[start:start + PAGE])
        ct = aes_cbc_encrypt(key, rec[16:32], pt)
        data[start:start + PAGE] = ct
    return bytes(data)


def build_bin(workdir, name, *extra):
    sdk = subprocess.check_output(["xcrun", "--show-sdk-path"], text=True).strip()
    out = workdir / name
    subprocess.run(
        ["clang++", "-std=c++17", "-O2", "-Wall", "-Werror", "-Wno-deprecated-declarations",
         "-isysroot", sdk, str(VENDOR / "fpcore.cpp"), *extra, "-o", str(out)],
        check=True,
    )
    return out


def build_fptest(workdir):
    return build_bin(workdir, "fptest", str(VENDOR / "fptest.cpp"))


def one_case(workdir, fptest, name, fat, subtype, version, priv_len, page_count, magic=None):
    credential = rnd(16)
    work = rnd(16)
    sinf = make_sinf(credential, work, priv_len)
    records = [rnd(16) + rnd(16) for _ in range(page_count)]
    supf = make_supf(version, subtype, records, magic)
    macho, base, plaintext = make_macho(fat, subtype, page_count)
    enc_macho = encrypt_pages(macho, base, subtype, sinf, supf, credential, page_count)

    # Reference decryption.
    ref, ref_pages = core.decrypt_binary(enc_macho, sinf, supf, credential)
    cryptoff = PAGE
    assert ref[base + cryptoff: base + cryptoff + page_count * PAGE] == plaintext, name + ": reference did not recover plaintext"
    assert ref_pages == page_count

    # C++ decryption via the fptest driver.
    d = workdir / name
    d.mkdir()
    (d / "macho.bin").write_bytes(enc_macho)
    (d / "sinf.bin").write_bytes(sinf)
    (d / "supf.bin").write_bytes(supf)
    (d / "credential.bin").write_bytes(credential)
    subprocess.run([str(fptest), str(d / "macho.bin"), str(d / "sinf.bin"), str(d / "supf.bin"),
                    str(d / "credential.bin"), str(d / "actual.bin")], check=True)
    actual = (d / "actual.bin").read_bytes()
    assert actual == ref, name + ": C++ output differs from the Python reference"
    print(f"  ok: {name}")


def make_encrypted(credential, work, version, subtype, priv_len, page_count, magic=None):
    """(encrypted arm64 macho, sinf, supf, plaintext) for one binary under `credential`/`work`."""
    sinf = make_sinf(credential, work, priv_len)
    records = [rnd(16) + rnd(16) for _ in range(page_count)]
    supf = make_supf(version, subtype, records, magic)
    macho, base, plaintext = make_macho(False, subtype, page_count)
    enc = encrypt_pages(macho, base, subtype, sinf, supf, credential, page_count)
    return enc, sinf, supf, plaintext


def bundle_test(workdir, fpdecrypt):
    """Exercise the shipped CLI against a device-like bundle: each binary's own SC_Info, a v5 record
    whose SINF is the legacy .sinf (like Claude.app), and an extension that falls back to the root
    app's SINF. Also a plain binary that must be left untouched."""
    cred = rnd(16)
    work_main = rnd(16)
    work_foo = rnd(16)
    app = workdir / "bundle" / "TestApp.app"
    app.mkdir(parents=True)

    def place(rel_dir, name, enc, sinf, supf, supf_name, sinf_name):
        d = app / rel_dir if rel_dir else app
        d.mkdir(parents=True, exist_ok=True)
        (d / name).write_bytes(enc)
        sc = d / "SC_Info"
        sc.mkdir(exist_ok=True)
        (sc / supf_name).write_bytes(supf)
        if sinf_name:
            (sc / sinf_name).write_bytes(sinf)

    # Main executable: v5 SUPF, legacy .sinf only (no .v4.sinf), exactly like Claude.app.
    enc, sinf, supf, pt_main = make_encrypted(cred, work_main, 5, 0, 448, 2)
    place("", "TestApp", enc, sinf, supf, "TestApp.v5.supf", "TestApp.sinf")

    # A framework: legacy SUPF + .sinf.
    enc, sinf, supf, pt_foo = make_encrypted(cred, work_foo, 3, 2, 440, 1)
    place("Frameworks/Foo.framework", "Foo", enc, sinf, supf, "Foo.supf", "Foo.sinf")

    # An extension with a v5 SUPF but NO sinf of its own: must fall back to the root app's SINF, so it
    # is encrypted under the main app's work key.
    enc, _sinf, supf, pt_bar = make_encrypted(cred, work_main, 5, 0, 448, 1)
    place("PlugIns/Bar.appex", "Bar", enc, None, supf, "Bar.v5.supf", None)

    # A non-Mach-O resource: must be left byte-for-byte unchanged.
    (app / "resource.bin").write_bytes(b"not a macho \x00\x01\x02" * 100)
    plain_before = (app / "resource.bin").read_bytes()

    (workdir / "cred.bin").write_bytes(cred)
    out = subprocess.run([str(fpdecrypt), "--verbose", str(app), str(app), str(workdir / "cred.bin")],
                         capture_output=True, text=True)
    sys.stdout.write(out.stdout)
    if out.returncode != 0:
        raise SystemExit("fpdecrypt failed: " + out.stderr)

    def check(rel, plaintext, label):
        data = (app / rel).read_bytes()
        assert data[:4] == b"\xcf\xfa\xed\xfe", label + ": Mach-O header corrupted"
        assert plaintext in data, label + ": plaintext not recovered"
        assert not core.arm64_encryption_infos(data), label + ": cryptid not zeroed"
        print(f"  ok(bundle): {label}")

    check("TestApp", pt_main, "main v5->.sinf")
    check("Frameworks/Foo.framework/Foo", pt_foo, "framework legacy")
    check("PlugIns/Bar.appex/Bar", pt_bar, "extension root-fallback")
    assert (app / "resource.bin").read_bytes() == plain_before, "non-macho file was modified"
    # cryptid must be cleared: re-running finds nothing to do.
    out2 = subprocess.run([str(fpdecrypt), str(app), str(app), str(workdir / "cred.bin")],
                          capture_output=True, text=True)
    assert "0 decrypted" in out2.stdout, "cryptid not cleared; rerun still finds encryption"
    print("  ok(bundle): cryptid cleared, rerun is a no-op")


def main():
    with tempfile.TemporaryDirectory(prefix="fairplay-test-") as t:
        workdir = Path(t)
        fptest = build_fptest(workdir)
        fpdecrypt = build_bin(workdir, "fpdecrypt", str(VENDOR / "fpdecrypt.cpp"))
        n = 0
        for fat in (False, True):
            for version in (3, 5):
                for priv_len in (448, 440):
                    for subtype in (0, 2):
                        for page_count in (1, 3):
                            name = f"case{n}_fat{int(fat)}_v{version}_priv{priv_len}_sub{subtype}_p{page_count}"
                            one_case(workdir, fptest, name, fat, subtype, version, priv_len, page_count)
                            n += 1
        # The third accepted SUPF magic, 612, on both version bytes.
        for version in (3, 5):
            one_case(workdir, fptest, f"case{n}_magic612_v{version}", False, 0, version, 448, 2, magic=b"612")
            n += 1
        print(f"fairplay parity: {n}/{n} cases match the reference")
        bundle_test(workdir, fpdecrypt)
        print("fairplay bundle: ok")


if __name__ == "__main__":
    main()
