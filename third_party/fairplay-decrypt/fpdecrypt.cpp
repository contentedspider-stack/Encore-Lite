// encore-fpdecrypt: kernel-free FairPlay decryption of an installed app bundle, on the phone itself.
//
//   fpdecrypt [--verbose] <sc-info source bundle> <target bundle> <credential file>
//
// Walks <target bundle> for arm64 Mach-O binaries that are still FairPlay-encrypted (cryptid 1),
// finds each binary's SINF/SUPF license files under <sc-info source bundle> (the same relative path),
// derives page keys in software from the 16-byte credential, and writes the decrypted binary back
// into <target bundle>. The two bundles may be the same directory. SC_Info is read from the source so
// the target can be a decrypted copy that no longer carries it; the still-encrypted bytes are read
// from the target. A binary whose license is missing, or that this credential does not own, is left
// as it is and reported — the caller (encore-patch) decides whether that is fatal.
//
// Port of decrypt.py / core.py from GPL-3.0 fairplay-decrypt. See NOTICE.md and LICENSE.
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "fpcore.h"

using fp::Bytes;

static bool g_verbose = false;

static bool read_file(const std::string &path, Bytes &out) {
    int fd = open(path.c_str(), O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode)) {
        close(fd);
        return false;
    }
    out.resize((size_t)st.st_size);
    size_t done = 0;
    while (done < out.size()) {
        ssize_t n = read(fd, out.data() + done, out.size() - done);
        if (n <= 0) {
            close(fd);
            return false;
        }
        done += (size_t)n;
    }
    close(fd);
    return true;
}

// Write next to the target and rename, keeping the file's mode. The temp is created fresh and without
// following a symlink, so a planted <path>.fp-new cannot redirect the write (defense-in-depth: the
// shipped target is a root-owned 0700 work copy).
static bool write_file(const std::string &path, const Bytes &data) {
    struct stat st;
    mode_t mode = (lstat(path.c_str(), &st) == 0 && S_ISREG(st.st_mode)) ? (st.st_mode & 07777) : 0755;
    std::string tmp = path + ".fp-new";
    unlink(tmp.c_str());  // clear a stale temp from an interrupted run
    int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode);
    if (fd < 0) return false;
    size_t done = 0;
    bool ok = true;
    while (ok && done < data.size()) {
        ssize_t n = write(fd, data.data() + done, data.size() - done);
        if (n <= 0)
            ok = false;
        else
            done += (size_t)n;
    }
    ok = (fchmod(fd, mode) == 0) && ok;
    ok = (close(fd) == 0) && ok;
    if (!ok || rename(tmp.c_str(), path.c_str()) != 0) {
        unlink(tmp.c_str());
        return false;
    }
    return true;
}

// A Mach-O/fat magic? (Resources are the common case and must stay quiet.)
static bool has_macho_magic(const Bytes &d) {
    if (d.size() < 4) return false;
    return (d[0] == 0xCF && d[1] == 0xFA && d[2] == 0xED && d[3] == 0xFE) ||
           (d[0] == 0xCA && d[1] == 0xFE && d[2] == 0xBA && (d[3] == 0xBE || d[3] == 0xBF));
}
static bool is_encrypted_arm64(const Bytes &d, const std::string &rel) {
    if (!has_macho_magic(d)) return false;  // not a Mach-O: not our concern, no noise
    try {
        return !fp::arm64_encryption_infos(d).empty();
    } catch (const std::exception &e) {
        // Looks like a Mach-O but will not parse: report it rather than skipping silently.
        printf("  %s: not decryptable (%s)\n", rel.c_str(), e.what());
        return false;
    }
}

// Relative paths of every regular file below `root`, skipping embedded watch apps.
static void walk(const std::string &root, const std::string &rel, std::vector<std::string> &out) {
    DIR *dir = opendir((rel.empty() ? root : root + "/" + rel).c_str());
    if (!dir) return;
    std::vector<std::string> entries;
    for (struct dirent *e; (e = readdir(dir));) {
        std::string name = e->d_name;
        if (name == "." || name == "..") continue;
        if (rel.empty() && (name == "Watch" || name == "WatchKitSupport2")) continue;
        entries.push_back(name);
    }
    closedir(dir);
    std::sort(entries.begin(), entries.end());
    for (auto &name : entries) {
        std::string child = rel.empty() ? name : rel + "/" + name;
        struct stat st;
        if (lstat((root + "/" + child).c_str(), &st)) continue;
        if (S_ISDIR(st.st_mode))
            walk(root, child, out);
        else if (S_ISREG(st.st_mode))
            out.push_back(child);
    }
}

static std::string dirname_of(const std::string &rel) {
    size_t s = rel.rfind('/');
    return s == std::string::npos ? "" : rel.substr(0, s);
}
static std::string basename_of(const std::string &rel) {
    size_t s = rel.rfind('/');
    return s == std::string::npos ? rel : rel.substr(s + 1);
}
static bool ends_with(const std::string &s, const std::string &suffix) {
    return s.size() >= suffix.size() && s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}
static bool exists(const std::string &path) {
    struct stat st;
    return stat(path.c_str(), &st) == 0 && S_ISREG(st.st_mode);
}

// The names ending in `suffix` directly inside `sc_info` (no deeper), sorted.
static std::vector<std::string> sinfs_in(const std::string &sc_info) {
    std::vector<std::string> out;
    DIR *dir = opendir(sc_info.c_str());
    if (!dir) return out;
    for (struct dirent *e; (e = readdir(dir));) {
        std::string name = e->d_name;
        if (ends_with(name, ".sinf")) out.push_back(name);
    }
    closedir(dir);
    std::sort(out.begin(), out.end());
    return out;
}

// decrypt.py enclosing_app_sinf: the SINF of the nearest enclosing .app, for a binary with no license
// of its own. `source` is the SC-Info source bundle root; `dir` the binary's directory relative to it.
// The source root is itself the top-level .app (its name carries no ".app" in a relative path), so it
// is considered as the outermost enclosing app.
static std::string pick_sinf(const std::string &sc_info, const std::string &stem) {
    auto sinfs = sinfs_in(sc_info);
    if (sinfs.empty()) return "";
    for (const char *suffix : {".sinf", ".v4.sinf"}) {
        std::string pref = stem + suffix;
        if (std::find(sinfs.begin(), sinfs.end(), pref) != sinfs.end()) return sc_info + "/" + pref;
    }
    for (auto &n : sinfs)
        if (!ends_with(n, ".v4.sinf")) return sc_info + "/" + n;
    return sc_info + "/" + sinfs.front();
}
static std::string enclosing_app_sinf(const std::string &source, const std::string &dir) {
    std::vector<std::string> parts;
    if (!dir.empty())
        for (size_t i = 0, j; i <= dir.size(); i = j + 1) {
            j = dir.find('/', i);
            if (j == std::string::npos) j = dir.size();
            parts.push_back(dir.substr(i, j - i));
            if (j == dir.size()) break;
        }
    for (size_t i = parts.size(); i > 0; i--) {
        std::string prefix;
        for (size_t k = 0; k < i; k++) prefix += (k ? "/" : "") + parts[k];
        if (!ends_with(prefix, ".app")) continue;
        std::string stem = basename_of(prefix);
        std::string hit = pick_sinf(source + "/" + prefix + "/SC_Info", stem.substr(0, stem.size() - 4));
        if (!hit.empty()) return hit;
    }
    // The source bundle root itself.
    std::string root_name = basename_of(source);
    if (ends_with(root_name, ".app")) return pick_sinf(source + "/SC_Info", root_name.substr(0, root_name.size() - 4));
    return "";
}

int main(int argc, char **argv) {
    std::vector<std::string> args;
    for (int i = 1; i < argc; i++) {
        if (std::string(argv[i]) == "--verbose")
            g_verbose = true;
        else
            args.push_back(argv[i]);
    }
    if (args.size() != 3) {
        fprintf(stderr, "usage: fpdecrypt [--verbose] <sc-info source bundle> <target bundle> <credential file>\n");
        return 2;
    }
    const std::string source = args[0], target = args[1];
    Bytes credential;
    if (!read_file(args[2], credential) || credential.size() != 16) {
        fprintf(stderr, "fpdecrypt: credential must be a 16-byte file\n");
        return 2;
    }

    std::vector<std::string> files;
    walk(target, "", files);
    int decrypted = 0, left = 0;
    for (auto &rel : files) {
        Bytes bin;
        if (!read_file(target + "/" + rel, bin) || !is_encrypted_arm64(bin, rel)) continue;
        std::string dir = dirname_of(rel), name = basename_of(rel);
        std::string sc = source + "/" + (dir.empty() ? "SC_Info" : dir + "/SC_Info");

        // The SUPF: prefer the v5 record, else legacy.
        std::string supf_path;
        bool v5 = false;
        if (exists(sc + "/" + name + ".v5.supf")) {
            supf_path = sc + "/" + name + ".v5.supf";
            v5 = true;
        } else if (exists(sc + "/" + name + ".supf")) {
            supf_path = sc + "/" + name + ".supf";
        } else {
            printf("  %s: no SUPF (left encrypted)\n", rel.c_str());
            left++;
            continue;
        }

        // The SINF: for v5 prefer the v4 record, then the legacy one; else the legacy one. Fall back to
        // the enclosing app's license when the binary has none of its own.
        std::string sinf_path;
        if (v5 && exists(sc + "/" + name + ".v4.sinf"))
            sinf_path = sc + "/" + name + ".v4.sinf";
        else if (exists(sc + "/" + name + ".sinf"))
            sinf_path = sc + "/" + name + ".sinf";
        else
            sinf_path = enclosing_app_sinf(source, dir);
        if (sinf_path.empty() || !exists(sinf_path)) {
            printf("  %s: no SINF (left encrypted)\n", rel.c_str());
            left++;
            continue;
        }

        Bytes sinf, supf;
        if (!read_file(sinf_path, sinf) || !read_file(supf_path, supf)) {
            printf("  %s: cannot read license files (left encrypted)\n", rel.c_str());
            left++;
            continue;
        }
        try {
            size_t pages = fp::decrypt_binary(bin, sinf, supf, credential);
            if (!write_file(target + "/" + rel, bin)) {
                fprintf(stderr, "fpdecrypt: cannot write %s\n", rel.c_str());
                return 1;
            }
            decrypted++;
            if (g_verbose) printf("  %s: decrypted %zu pages\n", rel.c_str(), pages);
        } catch (const std::exception &e) {
            // Wrong account, unsupported license, malformed SUPF: leave the binary and let the caller decide.
            printf("  %s: %s (left encrypted)\n", rel.c_str(), e.what());
            left++;
        }
    }
    printf("fpdecrypt: %d decrypted, %d left encrypted\n", decrypted, left);
    fflush(stdout);
    return 0;
}
