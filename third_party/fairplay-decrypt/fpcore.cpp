// C++ port of core.py from GPL-3.0 fairplay-decrypt. See NOTICE.md and LICENSE.
#include "fpcore.h"

#include <CommonCrypto/CommonCrypto.h>

#include <array>
#include <cstring>

namespace fp {
namespace {

constexpr uint32_t ARM64 = 0x0100000C;
constexpr size_t PAGE_SIZE = 4096;

// core.py ROUND/FINAL tables.
const uint32_t ROUND_SELECTORS[4][4][2] = {
    {{0, 1}, {2, 3}, {4, 5}, {6, 7}},
    {{2, 1}, {0, 3}, {4, 7}, {6, 5}},
    {{2, 0}, {4, 1}, {6, 3}, {7, 5}},
    {{1, 2}, {4, 0}, {7, 3}, {5, 6}},
};
const uint32_t ROUND_CONSTANTS[4] = {0x68547C2E, 0x7E05E1DE, 0xD495038B, 0x0AB24ADD};
const uint32_t FINAL_SELECTORS[4][4] = {{0, 1, 2, 3}, {0, 2, 4, 6}, {0, 3, 5, 7}, {4, 5, 6, 7}};
const uint32_t FINAL_CONSTANTS[4] = {0x5B7198C7, 0xEB5DE22C, 0x0F8AA8FA, 0xF6E1BB3F};

uint32_t be32(const Bytes &d, size_t at) {
    if (at + 4 > d.size()) throw Error("read past end");
    return (uint32_t)d[at] << 24 | (uint32_t)d[at + 1] << 16 | (uint32_t)d[at + 2] << 8 | d[at + 3];
}
uint32_t le32(const Bytes &d, size_t at) {
    if (at + 4 > d.size()) throw Error("read past end");
    return (uint32_t)d[at] | (uint32_t)d[at + 1] << 8 | (uint32_t)d[at + 2] << 16 | (uint32_t)d[at + 3] << 24;
}

void aes128_ecb_encrypt(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]) {
    size_t moved = 0;
    if (CCCrypt(kCCEncrypt, kCCAlgorithmAES, kCCOptionECBMode, key, 16, nullptr, in, 16, out, 16, &moved) != kCCSuccess || moved != 16)
        throw Error("AES-ECB encrypt failed");
}
// CBC decrypt, no padding; len must be a multiple of 16.
Bytes aes128_cbc_decrypt(const uint8_t key[16], const uint8_t iv[16], const uint8_t *in, size_t len) {
    Bytes out(len);
    size_t moved = 0;
    if (CCCrypt(kCCDecrypt, kCCAlgorithmAES, 0, key, 16, iv, in, len, out.data(), len, &moved) != kCCSuccess || moved != len)
        throw Error("AES-CBC decrypt failed");
    return out;
}

// ---- SINF atom tree -------------------------------------------------------------------------------

struct Atom {
    std::array<char, 4> tag;
    size_t begin, end;  // payload bounds
};
std::vector<Atom> children(const Bytes &d, size_t start, size_t end) {
    std::vector<Atom> out;
    for (size_t at = start; at < end;) {
        if (at + 8 > end) throw Error("truncated SINF atom");
        uint64_t size = (uint64_t)d[at] << 24 | (uint64_t)d[at + 1] << 16 | (uint64_t)d[at + 2] << 8 | d[at + 3];
        if (size < 8 || at + size > end) throw Error("invalid SINF atom size");
        Atom a;
        std::memcpy(a.tag.data(), &d[at + 4], 4);
        a.begin = at + 8;
        a.end = at + size;
        out.push_back(a);
        at += size;
    }
    return out;
}
bool is(const Atom &a, const char *tag) { return std::memcmp(a.tag.data(), tag, 4) == 0; }

// The bytes of one schi field of a one-sinf license.
Bytes sinf_field(const Bytes &sinf, const char *wanted) {
    auto roots = children(sinf, 0, sinf.size());
    if (roots.size() != 1 || !is(roots[0], "sinf")) throw Error("expected outer sinf atom");
    std::vector<Atom> schi;
    for (auto &c : children(sinf, roots[0].begin, roots[0].end))
        if (is(c, "schi")) schi.push_back(c);
    if (schi.size() != 1) throw Error("expected one schi container");
    std::vector<Atom> fields;
    for (auto &c : children(sinf, schi[0].begin, schi[0].end))
        if (is(c, wanted)) fields.push_back(c);
    if (fields.size() != 1) throw Error(std::string("expected one ") + wanted + " field");
    return Bytes(sinf.begin() + fields[0].begin, sinf.begin() + fields[0].end);
}

// ---- key mixing (core.py finish / derive_page_key) ------------------------------------------------

// state and result are 8 lanes of 16 bits.
std::array<uint32_t, 8> finish(const std::array<uint32_t, 8> &state) {
    std::array<uint32_t, 8> src = state;
    // 16-bit rounds
    for (int r = 0; r < 4; r++) {
        std::array<uint32_t, 8> dst{};
        for (int p = 0; p < 4; p++) {
            uint64_t mixed = (uint64_t)src[ROUND_SELECTORS[r][p][0]] + src[ROUND_SELECTORS[r][p][1]];  // carry kept
            uint64_t square = mixed * mixed;
            uint32_t x = (uint32_t)(square & 0xFFFFFFFFu) ^ (uint32_t)(mixed >> 16) ^ ROUND_CONSTANTS[p];
            dst[p * 2] = x & 0xFFFF;
            dst[p * 2 + 1] = x >> 16;
        }
        src = dst;
    }
    // 32-bit round
    std::array<uint32_t, 8> dst{};
    for (int q = 0; q < 4; q++) {
        uint32_t a = (src[FINAL_SELECTORS[q][1]] << 16) | src[FINAL_SELECTORS[q][0]];
        uint32_t b = (src[FINAL_SELECTORS[q][3]] << 16) | src[FINAL_SELECTORS[q][2]];
        uint32_t mixed = a + b;  // carry dropped (32-bit wrap)
        uint64_t square = (uint64_t)mixed * mixed;
        uint32_t x = (uint32_t)(square & 0xFFFFFFFFu) ^ (uint32_t)(square >> 32) ^ FINAL_CONSTANTS[q];
        dst[q * 2] = x & 0xFFFF;
        dst[q * 2 + 1] = x >> 16;
    }
    std::array<uint32_t, 8> out{};
    for (int i = 0; i < 8; i++) out[i] = state[i] ^ dst[i];
    return out;
}

std::array<uint32_t, 8> unpack8_be(const uint8_t b[16]) {
    std::array<uint32_t, 8> v{};
    for (int i = 0; i < 8; i++) v[i] = (uint32_t)b[i * 2] << 8 | b[i * 2 + 1];
    return v;
}
void pack8_be(const std::array<uint32_t, 8> &v, uint8_t b[16]) {
    for (int i = 0; i < 8; i++) {
        b[i * 2] = (uint8_t)(v[i] >> 8);
        b[i * 2 + 1] = (uint8_t)(v[i] & 0xFF);
    }
}
std::array<uint32_t, 8> xor8(const std::array<uint32_t, 8> &a, const std::array<uint32_t, 8> &b) {
    std::array<uint32_t, 8> out{};
    for (int i = 0; i < 8; i++) out[i] = a[i] ^ b[i];
    return out;
}

// AES-ECB-encrypt `source` under `work`, read the 16 result bytes as 8 big-endian lanes.
std::array<uint32_t, 8> block_transform(const uint8_t source[16], const uint8_t work[16]) {
    uint8_t out[16];
    aes128_ecb_encrypt(work, source, out);
    return unpack8_be(out);
}

// derive_page_key: the three source blocks of core.py, folded through finish().
void derive_page_key(const uint8_t wrapped[16], uint64_t absolute_index, const uint8_t work[16], uint8_t key_out[16]) {
    if (absolute_index >= (uint64_t)1 << 32) throw Error("page index out of range");  // as core.py source_blocks
    uint8_t page_offset[8];
    uint64_t v = absolute_index << 12;
    for (int i = 0; i < 8; i++) page_offset[i] = (uint8_t)(v >> (8 * (7 - i)));
    uint8_t first[16], second[16], third[16];
    std::memcpy(first, wrapped + 8, 8);
    std::memcpy(first + 8, page_offset, 8);
    std::memcpy(second, wrapped, 16);
    std::memcpy(third, page_offset, 8);
    std::memcpy(third + 8, wrapped, 8);
    auto a = block_transform(first, work);
    auto b = block_transform(second, work);
    auto c = block_transform(third, work);
    auto result = finish(xor8(finish(xor8(finish(a), b)), c));
    pack8_be(result, key_out);
}

// ---- SUPF -----------------------------------------------------------------------------------------

size_t arm64_supf_record_offset(const Bytes &supf, uint64_t required_pages, uint32_t wanted_subtype) {
    if (supf.size() < 12 || (supf[0] != 3 && supf[0] != 5) ||
        !(std::memcmp(&supf[1], "507", 3) == 0 || std::memcmp(&supf[1], "510", 3) == 0 || std::memcmp(&supf[1], "612", 3) == 0))
        throw Error("unsupported SUPF format");
    size_t header_size = supf[0] == 3 ? 32 : 12;
    uint32_t count = be32(supf, 8);
    if (count == 0 || count > 16) throw Error("invalid SUPF architecture count");
    size_t pos = 12;
    for (uint32_t i = 0; i < count; i++) {
        if (pos + 4 + header_size > supf.size()) throw Error("truncated SUPF architecture header");
        uint32_t length = be32(supf, pos), cpu = be32(supf, pos + 4), subtype = be32(supf, pos + 8);
        if (length < header_size || (uint64_t)pos + 4 + length > supf.size()) throw Error("invalid SUPF architecture length");
        uint32_t pages = be32(supf, pos + header_size);
        if (cpu == ARM64 && subtype == wanted_subtype) {
            if (pages < required_pages || length < header_size + (uint64_t)pages * 32) throw Error("SUPF arm64 page records are incomplete");
            return pos + 4 + header_size;
        }
        pos += (size_t)length + 4;
    }
    throw Error("arm64 SUPF record missing");
}

// ---- Mach-O ---------------------------------------------------------------------------------------

// One arm64 slice. Returns false (not pushed) when the slice carries no live encryption.
bool slice_info(const Bytes &d, uint64_t base, uint64_t slice_size, uint32_t subtype, MachoInfo &out) {
    if (base + slice_size > d.size() || base + 32 > d.size()) throw Error("arm64 slice exceeds file");
    uint32_t magic = le32(d, base), cpu = le32(d, base + 4), ncmds = le32(d, base + 16), sizeofcmds = le32(d, base + 20);
    if (magic != 0xFEEDFACF || cpu != ARM64 || ncmds > 1000) throw Error("invalid arm64 Mach-O header");
    uint64_t pos = base + 32, commands_end = pos + sizeofcmds;
    if (commands_end > base + slice_size) throw Error("load commands exceed arm64 slice");
    int found = 0;
    uint64_t cryptoff = 0, cryptsize = 0, cryptid_offset = 0;
    uint32_t cryptid = 0;
    for (uint32_t i = 0; i < ncmds; i++) {
        if (pos + 8 > commands_end) throw Error("truncated load command");
        uint32_t cmd = le32(d, pos), size = le32(d, pos + 4);
        if (size < 8 || pos + size > commands_end) throw Error("invalid load command");
        if (cmd == 0x2C) {  // LC_ENCRYPTION_INFO_64
            if (size < 24) throw Error("short encryption info command");
            cryptoff = le32(d, pos + 8);
            cryptsize = le32(d, pos + 12);
            cryptid = le32(d, pos + 16);
            cryptid_offset = pos + 16;
            found++;
        }
        pos += size;
    }
    if (pos != commands_end) throw Error("load command sizes do not match Mach-O header");
    // core.py order: no command -> unencrypted; more than one -> malformed; then cryptid 0 -> unencrypted.
    if (found == 0) return false;
    if (found != 1) throw Error("expected one encryption command");
    if (cryptid == 0) return false;
    if (cryptid != 1 || cryptsize == 0 || cryptsize % PAGE_SIZE) throw Error("unsupported cryptid/size");
    if (cryptoff + cryptsize > slice_size || cryptid_offset >= base + cryptoff) throw Error("invalid encrypted region bounds");
    out = MachoInfo{base, cryptoff, cryptsize, cryptid_offset, subtype};
    return true;
}

}  // namespace

std::vector<MachoInfo> arm64_encryption_infos(const Bytes &d) {
    struct Slice {
        uint64_t base, size;
        uint32_t subtype;
    };
    std::vector<Slice> arm;
    if (d.size() >= 4 && d[0] == 0xCA && d[1] == 0xFE && d[2] == 0xBA && d[3] == 0xBE) {  // FAT32
        uint32_t count = be32(d, 4);
        if (count == 0 || count > 16 || 8 + (uint64_t)count * 20 > d.size()) throw Error("invalid FAT32 architecture table");
        for (uint32_t i = 0; i < count; i++) {
            size_t e = 8 + i * 20;
            uint32_t cpu = be32(d, e), sub = be32(d, e + 4), off = be32(d, e + 8), size = be32(d, e + 12);
            if (cpu == ARM64) arm.push_back({off, size, sub});
        }
    } else if (d.size() >= 4 && d[0] == 0xCA && d[1] == 0xFE && d[2] == 0xBA && d[3] == 0xBF) {  // FAT64
        uint32_t count = be32(d, 4);
        if (count == 0 || count > 16 || 8 + (uint64_t)count * 32 > d.size()) throw Error("invalid FAT64 architecture table");
        for (uint32_t i = 0; i < count; i++) {
            size_t e = 8 + i * 32;
            uint32_t cpu = be32(d, e), sub = be32(d, e + 4);
            uint64_t off = (uint64_t)be32(d, e + 8) << 32 | be32(d, e + 12), size = (uint64_t)be32(d, e + 16) << 32 | be32(d, e + 20);
            if (cpu == ARM64) arm.push_back({off, size, sub});
        }
    } else if (d.size() >= 12 && d[0] == 0xCF && d[1] == 0xFA && d[2] == 0xED && d[3] == 0xFE) {  // thin arm64
        arm.push_back({0, d.size(), le32(d, 8)});
    } else {
        throw Error("not a supported arm64 Mach-O");
    }
    if (arm.empty()) throw Error("no arm64 slices found");
    std::vector<MachoInfo> infos;
    for (auto &s : arm) {
        MachoInfo info;
        if (slice_info(d, s.base, s.size, s.subtype, info)) infos.push_back(info);
    }
    return infos;
}

Bytes derive_work16(const Bytes &credential, const Bytes &sinf) {
    Bytes name_field = sinf_field(sinf, "name");
    size_t nul = 0;
    while (nul < name_field.size() && name_field[nul] != 0) nul++;
    Bytes name(name_field.begin(), name_field.begin() + nul);
    Bytes iviv = sinf_field(sinf, "iviv");
    Bytes raw_priv = sinf_field(sinf, "priv");
    if (raw_priv.size() != 440 && raw_priv.size() != 448) throw Error("unsupported SINF priv-record length");
    if (raw_priv.size() == 440) {
        for (size_t i = raw_priv.size() - 8; i < raw_priv.size(); i++)
            if (raw_priv[i] != 0) throw Error("invalid SINF priv-record trailer");
        raw_priv.resize(raw_priv.size() - 8);
    }
    if (credential.size() != 16 || iviv.size() != 16) throw Error("invalid SINF priv-record dimensions");
    uint8_t iv[CC_MD5_DIGEST_LENGTH];
    {
        Bytes seed = name;
        seed.insert(seed.end(), iviv.begin(), iviv.end());
        CC_MD5(seed.data(), (CC_LONG)seed.size(), iv);
    }
    uint8_t key[16];
    for (int i = 0; i < 16; i++) key[i] = credential[i] ^ 0x30;  // XOR with "0"*16
    Bytes clear = aes128_cbc_decrypt(key, iv, raw_priv.data(), raw_priv.size());
    if (std::memcmp(&clear[0], "itun", 4) != 0 || std::memcmp(&clear[20], "key ", 4) != 0 || std::memcmp(&clear[44], "iviv", 4) != 0)
        throw Error("credential does not decode this SINF priv record");
    return Bytes(clear.begin() + 24, clear.begin() + 40);
}

size_t decrypt_binary(Bytes &data, const Bytes &sinf, const Bytes &supf, const Bytes &credential) {
    auto infos = arm64_encryption_infos(data);
    Bytes work = derive_work16(credential, sinf);
    size_t total_pages = 0;
    for (auto &info : infos) {
        uint64_t page_count = info.cryptsize / PAGE_SIZE;
        size_t record_start = arm64_supf_record_offset(supf, page_count, info.subtype);
        total_pages += page_count;
        for (uint64_t local_page = 0; local_page < page_count; local_page++) {
            size_t r = record_start + 32 * local_page;
            if (r + 32 > supf.size()) throw Error("truncated SUPF page record");
            const uint8_t *record = supf.data() + r;
            uint64_t absolute_index = (info.base + info.cryptoff) / PAGE_SIZE + local_page;
            uint8_t key[16];
            derive_page_key(record, absolute_index, work.data(), key);
            size_t start = info.base + info.cryptoff + PAGE_SIZE * local_page;
            if (start + PAGE_SIZE > data.size()) throw Error("encrypted page past end of file");
            Bytes plain = aes128_cbc_decrypt(key, record + 16, data.data() + start, PAGE_SIZE);
            std::memcpy(data.data() + start, plain.data(), PAGE_SIZE);
        }
        data[info.cryptid_offset] = 0;
        data[info.cryptid_offset + 1] = 0;
        data[info.cryptid_offset + 2] = 0;
        data[info.cryptid_offset + 3] = 0;
    }
    return total_pages;
}

}  // namespace fp
