// Parity-test driver for fpcore (see tweak/tests/fairplay.py). Reads macho/sinf/supf/credential files,
// runs fp::decrypt_binary, writes the decrypted bytes. Not shipped.
#include <cstdio>
#include <fstream>
#include <vector>

#include "fpcore.h"

static fp::Bytes read(const char *path) {
    std::ifstream in(path, std::ios::binary);
    return fp::Bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

int main(int argc, char **argv) {
    if (argc != 6) {
        fprintf(stderr, "usage: fptest macho sinf supf credential out\n");
        return 2;
    }
    fp::Bytes macho = read(argv[1]), sinf = read(argv[2]), supf = read(argv[3]), credential = read(argv[4]);
    try {
        fp::decrypt_binary(macho, sinf, supf, credential);
    } catch (const std::exception &e) {
        fprintf(stderr, "fptest: %s\n", e.what());
        return 1;
    }
    std::ofstream out(argv[5], std::ios::binary);
    out.write((const char *)macho.data(), (std::streamsize)macho.size());
    return 0;
}
