// Kernel-free FairPlay page-key derivation and Mach-O decryption.
//
// C++ port of core.py from GPL-3.0 fairplay-decrypt (see NOTICE.md and LICENSE). Pure computation:
// derives a 16-byte work key from a SINF license record and a 16-byte account credential, derives a
// per-page AES key from each SUPF page record, and AES-decrypts the encrypted __TEXT pages of an
// arm64 Mach-O. No kernel, no ptrace, no special entitlements.
#pragma once
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <vector>

namespace fp {

using Bytes = std::vector<uint8_t>;

// A fairplay error, as opposed to a programming bug. Thrown for malformed inputs and credentials that
// do not decode a license.
struct Error : std::runtime_error {
    explicit Error(const std::string &what) : std::runtime_error(what) {}
};

struct MachoInfo {
    uint64_t base;            // start of the arm64 slice in the file (0 for a thin binary)
    uint64_t cryptoff;        // offset of the encrypted region inside the slice
    uint64_t cryptsize;       // its size, a multiple of 4096
    uint64_t cryptid_offset;  // where to write a zero cryptid once decrypted (absolute in the file)
    uint32_t subtype;         // the slice's cpusubtype, matched against the SUPF record
};

// The encrypted arm64 slices of a thin or fat Mach-O (cryptid == 1). Empty when nothing is encrypted.
std::vector<MachoInfo> arm64_encryption_infos(const Bytes &data);

// The 16-byte work key for a license, from the SINF record and the account credential.
Bytes derive_work16(const Bytes &credential, const Bytes &sinf);

// Decrypts every encrypted arm64 page of `data` in place and zeroes its cryptid(s). Returns the number
// of pages decrypted. Throws fp::Error if the credential does not decode the SINF, or the SUPF is
// missing the slice's records.
size_t decrypt_binary(Bytes &data, const Bytes &sinf, const Bytes &supf, const Bytes &credential);

}  // namespace fp
