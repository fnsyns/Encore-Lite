// Experiment 2+3 probe for iOS 15: FairPlay decryption + missing-symbol inventory.
//
// Runs once, as root, detached from the package postinst. It:
//   1. finds the installed target app (default com.facebook.hatch) under
//      /var/containers/Bundle/Application,
//   2. inventories its Mach-O files and their LC_ENCRYPTION_INFO_64 cryptid,
//   3. runs the vendored ipadecrypt helper (built from
//      third_party/ipadecrypt-helper, MIT) to decrypt a COPY of the app into
//      /private/var/tmp/encore15-work -- the installed app is never modified,
//   4. verifies the copy: cryptid of every Mach-O, main executable first,
//   5. parses each decrypted Mach-O's chained-fixup imports (logic ported from
//      scripts/macho.py parse_imports) and classifies every imported symbol
//      against THIS device: dlopen the named library, dlsym the symbol.
//      v2 (0.2.0) also checks the Swift overlay and every other loaded
//      library, like upstream diagnostics/ios-imports.c: newer SDKs record
//      overlay symbols under the framework's name, but on iOS 15 they live
//      in /usr/lib/swift/libswift<Framework>.dylib, so v1 reported ~1.3-1.6k
//      false "missing" symbols. Statuses: present / present-overlay /
//      present-elsewhere / present-flat / missing-symbol / missing-library /
//      missing-flat / internal (own framework). The TSV gains a provider
//      column naming the library that actually exports the symbol, which is
//      what a rewrite pass needs to repoint the import ordinal.
//
// Outputs are text only, meant to be sent back by the tester:
//   /private/var/tmp/encore15-exp2.log      summary + helper log
//   /private/var/tmp/encore15-symbols.txt   TSV: macho, library, symbol, weak, status
// The decrypted copy stays on the device; nothing here uploads or packages it.
// Uninstalling the experiment package deletes the decrypted copy (postrm).
//
// Plain C + POSIX + dlfcn only, no Foundation, so it builds with the iPhoneOS
// SDK at an iOS 15 deployment target and can be syntax-checked anywhere.

#include <dirent.h>
#include <dlfcn.h>
#include <spawn.h>
#include <sys/wait.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

#define LOG_PATH "/private/var/tmp/encore15-exp2.log"
#define SYM_PATH "/private/var/tmp/encore15-symbols.txt"
#define WORK_DIR "/private/var/tmp/encore15-work"
#define LOCK_PATH "/private/var/tmp/encore15-exp2.lock"
#define HELPER "/var/jb/usr/libexec/encore15/decrypt"
#define BUNDLE_ROOT "/var/containers/Bundle/Application"
#define MAX_PATH 4096

static FILE *g_log;

static void say(const char *fmt, ...) {
    char ts[32];
    time_t now = time(NULL);
    struct tm tmv;
    gmtime_r(&now, &tmv);
    strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", &tmv);
    fprintf(g_log, "%s +0000 [probe] ", ts);
    va_list ap;
    va_start(ap, fmt);
    vfprintf(g_log, fmt, ap);
    va_end(ap);
    fputc('\n', g_log);
    fflush(g_log);
    fsync(fileno(g_log));  // survive jetsam/kill: last line must be on disk
}

// system() is unavailable in the iOS SDK; run via posix_spawn + shell.
// Rootless jailbreaks put sh under /var/jb, so try that first.
static int run_shell(const char *cmd) {
    const char *shells[] = {"/var/jb/bin/sh", "/bin/sh"};
    for (int i = 0; i < 2; i++) {
        char *argv[] = {(char *)shells[i], "-c", (char *)cmd, NULL};
        pid_t pid;
        if (posix_spawn(&pid, shells[i], NULL, NULL, argv, NULL) != 0)
            continue;
        int status = 0;
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
        return status;
    }
    return -1;
}

// ---------- small helpers ----------

static int ends_with(const char *s, const char *suffix) {
    size_t a = strlen(s), b = strlen(suffix);
    return a >= b && strcmp(s + a - b, suffix) == 0;
}

static uint8_t *read_file(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (n < 0) { fclose(f); return NULL; }
    uint8_t *buf = malloc((size_t)n + 1);
    if (!buf) { fclose(f); return NULL; }
    if (n > 0 && fread(buf, 1, (size_t)n, f) != (size_t)n) {
        free(buf); fclose(f); return NULL;
    }
    fclose(f);
    buf[n] = 0;
    *out_len = (size_t)n;
    return buf;
}

static int file_contains(const char *path, const char *needle) {
    size_t len = 0;
    uint8_t *buf = read_file(path, &len);
    if (!buf) return 0;
    size_t nl = strlen(needle);
    int found = 0;
    if (len >= nl) {
        for (size_t i = 0; i + nl <= len; i++) {
            if (memcmp(buf + i, needle, nl) == 0) { found = 1; break; }
        }
    }
    free(buf);
    return found;
}

static void mkdirs(const char *path) {
    char tmp[MAX_PATH];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') { *p = 0; mkdir(tmp, 0755); *p = '/'; }
    }
    mkdir(tmp, 0755);
}

// ---------- Mach-O parsing (thin arm64/arm64e; fat: first arm64 slice) ----------

#define MH_MAGIC_64 0xFEEDFACFu
#define FAT_MAGIC_BE 0xCAFEBABEu
#define LC_SEGMENT_64 0x19u
#define LC_LOAD_DYLIB 0x0Cu
#define LC_LOAD_WEAK_DYLIB 0x80000018u
#define LC_REEXPORT_DYLIB 0x8000001Fu
#define LC_LOAD_UPWARD_DYLIB 0x80000023u
#define LC_LAZY_LOAD_DYLIB 0x20u
#define LC_ENCRYPTION_INFO 0x21u
#define LC_ENCRYPTION_INFO_64 0x2Cu
#define LC_DYLD_CHAINED_FIXUPS 0x80000034u
#define LC_BUILD_VERSION 0x32u
#define CPU_TYPE_ARM64 0x0100000Cu

static uint32_t rd32(const uint8_t *p) {
    uint32_t v; memcpy(&v, p, 4); return v;
}
static uint64_t rd64(const uint8_t *p) {
    uint64_t v; memcpy(&v, p, 8); return v;
}
static uint32_t rd32be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

// Offset of the arm64 slice inside data, or -1 if not a Mach-O we handle.
static long macho_slice(const uint8_t *d, size_t len, uint32_t *cputype,
                        uint32_t *cpusubtype) {
    if (len < 32) return -1;
    if (rd32(d) == MH_MAGIC_64) {
        if (cputype) *cputype = rd32(d + 4);
        if (cpusubtype) *cpusubtype = rd32(d + 8);
        return 0;
    }
    if (rd32be(d) == FAT_MAGIC_BE) {
        uint32_t n = rd32be(d + 4);
        for (uint32_t i = 0; i < n; i++) {
            const uint8_t *e = d + 8 + i * 20;
            if ((size_t)(e - d) + 20 > len) break;
            if (rd32be(e) == CPU_TYPE_ARM64) {
                if (cputype) *cputype = rd32be(e);
                if (cpusubtype) *cpusubtype = rd32be(e + 4);
                return (long)rd32be(e + 8);
            }
        }
    }
    return -1;
}

// cryptid of the arm64 slice: 0/1, or -1 when there is no encryption command
// (already plain) and -2 when the file is not a Mach-O.
static int macho_cryptid(const uint8_t *d, size_t len) {
    long base = macho_slice(d, len, NULL, NULL);
    if (base < 0) return -2;
    d += base; len -= (size_t)base;
    if (len < 32) return -2;
    uint32_t ncmds = rd32(d + 16);
    size_t off = 32;
    for (uint32_t i = 0; i < ncmds && off + 8 <= len; i++) {
        uint32_t cmd = rd32(d + off), size = rd32(d + off + 4);
        if (size < 8 || off + size > len) break;
        if ((cmd == LC_ENCRYPTION_INFO || cmd == LC_ENCRYPTION_INFO_64) &&
            size >= 20) {
            return (int)rd32(d + off + 16);
        }
        off += size;
    }
    return -1;
}

// ---------- app discovery ----------

// Find "<uuid>/<Name>.app" whose Info.plist contains the bundle id.
// Binary plists store the id as a plain string, so a substring scan works
// without a plist parser. Returns malloc'd path or NULL.
static char *find_app(const char *bundle_id) {
    DIR *root = opendir(BUNDLE_ROOT);
    if (!root) { say("cannot open %s: %s", BUNDLE_ROOT, strerror(errno)); return NULL; }
    char *found = NULL;
    struct dirent *de;
    while (!found && (de = readdir(root)) != NULL) {
        if (de->d_name[0] == '.') continue;
        char uuid_dir[MAX_PATH];
        snprintf(uuid_dir, sizeof(uuid_dir), "%s/%s", BUNDLE_ROOT, de->d_name);
        DIR *sub = opendir(uuid_dir);
        if (!sub) continue;
        struct dirent *se;
        while (!found && (se = readdir(sub)) != NULL) {
            if (!ends_with(se->d_name, ".app")) continue;
            char plist[MAX_PATH];
            snprintf(plist, sizeof(plist), "%s/%s/Info.plist", uuid_dir, se->d_name);
            if (file_contains(plist, bundle_id)) {
                char app[MAX_PATH];
                snprintf(app, sizeof(app), "%s/%s", uuid_dir, se->d_name);
                found = strdup(app);
            }
        }
        closedir(sub);
    }
    closedir(root);
    return found;
}

// ---------- tree walk ----------

typedef void (*walk_cb)(const char *path, const char *rel, void *ctx);

static void walk(const char *dir, const char *rel, walk_cb cb, void *ctx) {
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char path[MAX_PATH], r[MAX_PATH];
        snprintf(path, sizeof(path), "%s/%s", dir, de->d_name);
        snprintf(r, sizeof(r), "%s%s%s", rel, rel[0] ? "/" : "", de->d_name);
        struct stat st;
        if (lstat(path, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) walk(path, r, cb, ctx);
        else if (S_ISREG(st.st_mode)) cb(path, r, ctx);
    }
    closedir(d);
}

struct inventory { int machos, encrypted, plain, watch_encrypted; };

static void inventory_cb(const char *path, const char *rel, void *ctx) {
    struct inventory *inv = ctx;
    // Header only: cryptid lives in the load commands. Reading the whole
    // 95 MB main executable into malloc (v1/v2) risks jetsam on a 4 GB
    // device, especially right after the decrypt helper's launch storm.
    struct stat fst;
    if (stat(path, &fst) != 0) return;
    size_t len = fst.st_size > (1 << 20) ? (1 << 20) : (size_t)fst.st_size;
    FILE *f = fopen(path, "rb");
    if (!f) return;
    uint8_t *d = malloc(len + 1);
    if (!d) { fclose(f); return; }
    if (len > 0 && fread(d, 1, len, f) != len) { free(d); fclose(f); return; }
    fclose(f);
    size_t full_len = (size_t)fst.st_size;
    int cryptid = macho_cryptid(d, len);
    if (cryptid != -2) {
        inv->machos++;
        int watch = strstr(rel, "Watch") != NULL ||
                    strstr(rel, "watchkitapp") != NULL;
        if (cryptid == 1) {
            inv->encrypted++;
            if (watch) inv->watch_encrypted++;
        } else {
            inv->plain++;
        }
        say("macho %s size=%zu cryptid=%d%s", rel, full_len, cryptid,
            watch ? " (watch)" : "");
    }
    free(d);
}

// ---------- symbol classification ----------

struct lib_entry {
    char *path;
    void *handle;
    char *overlay_path;   // /usr/lib/swift/libswift<Name>.dylib, if applicable
    void *overlay;
    int tried;
    int timed_out;  // dlopen hung/crashed in the fork probe; never retry in-process
    char *error;      // first line of dlerror, when dlopen failed
    long present, overlay_hits, elsewhere_hits, missing_sym, total;
    struct lib_entry *next;
};
static struct lib_entry *g_libs;

static struct lib_entry *lib_for(const char *path) {
    for (struct lib_entry *e = g_libs; e; e = e->next)
        if (strcmp(e->path, path) == 0) return e;
    struct lib_entry *e = calloc(1, sizeof(*e));
    e->path = strdup(path);
    e->next = g_libs;
    g_libs = e;
    return e;
}

static int is_internal_lib(const char *path) {
    return path[0] == '@' || strstr(path, ".app/") != NULL ||
           strncmp(path, "/var/", 5) == 0;
}

// The Swift overlay for a framework path, mirroring ios-imports.c:
// /System/Library/Frameworks/Foundation.framework/Foundation ->
// /usr/lib/swift/libswiftFoundation.dylib. NULL when not a framework.
static char *overlay_for(const char *path) {
    if (strncmp(path, "/System/", 8) != 0) return NULL;
    const char *leaf = strrchr(path, '/');
    if (!leaf || !leaf[1]) return NULL;
    char buf[MAX_PATH];
    snprintf(buf, sizeof(buf), "/usr/lib/swift/libswift%s.dylib", leaf + 1);
    if (strcmp(buf, path) == 0) return NULL;
    return strdup(buf);
}

// dlopen can hang forever in a framework initializer (v2 stalled on device
// with no log line after pre-opening linked libraries). Probe each library
// in a forked child first with a timeout: if the child hangs or crashes,
// mark the library missing-timeout and never dlopen it in this process.
// If the child succeeds, the initializer is known-safe and the real dlopen
// here should complete. Returns 1 = safe to open, 0 = timed out/crashed.
static int dlopen_probe(const char *path) {
    say("dlopen-probe start: %s", path);
    pid_t pid = fork();
    if (pid < 0) { say("dlopen-probe fork failed: %s", strerror(errno)); return 1; }
    if (pid == 0) {
        // Child: silence inherited log buffering, just try the open.
        void *h = dlopen(path, RTLD_LAZY | RTLD_LOCAL);
        _exit(h ? 0 : 2);
    }
    for (int waited_ms = 0; waited_ms < 3000; waited_ms += 50) {
        int status = 0;
        pid_t r = waitpid(pid, &status, WNOHANG);
        if (r == pid) {
            if (WIFEXITED(status)) {
                say("dlopen-probe done: %s (exit %d)", path, WEXITSTATUS(status));
                return 1;
            }
            say("dlopen-probe CRASHED: %s (signal %d)", path,
                WIFSIGNALED(status) ? WTERMSIG(status) : -1);
            return 0;
        }
        struct timespec ts = {0, 50 * 1000 * 1000};
        nanosleep(&ts, NULL);
    }
    kill(pid, SIGKILL);
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    say("dlopen-probe TIMEOUT (>3s): %s", path);
    return 0;
}

static void *dlopen_guarded(const char *path, int *timed_out) {
    if (!dlopen_probe(path)) { *timed_out = 1; return NULL; }
    dlerror();
    void *h = dlopen(path, RTLD_LAZY | RTLD_LOCAL);
    say("dlopen %s -> %s", path, h ? "ok" : "failed");
    return h;
}

static void lib_open(struct lib_entry *e) {
    if (e->tried) return;
    e->tried = 1;
    // RTLD_LAZY: do not resolve the library's own imports eagerly; some
    // system frameworks reference symbols only newer systems provide and
    // would fail a full bind even though the library itself exists here.
    e->handle = dlopen_guarded(e->path, &e->timed_out);
    if (!e->handle && !e->timed_out) {
        const char *err = dlerror();
        e->error = strdup(err ? err : "dlopen failed");
        char *nl = strchr(e->error, '\n');
        if (nl) *nl = 0;
    }
    e->overlay_path = overlay_for(e->path);
    if (e->overlay_path) {
        int ov_timeout = 0;
        e->overlay = dlopen_guarded(e->overlay_path, &ov_timeout);
        if (ov_timeout) e->timed_out = 1;
    }
}

// Mach-O import names carry a leading underscore that dlsym does not want.
static int sym_in(void *handle, const char *symbol) {
    if (!handle) return 0;
    const char *name = symbol[0] == '_' ? symbol + 1 : symbol;
    dlerror();
    if (dlsym(handle, name)) return 1;
    if (dlsym(handle, symbol)) return 1;
    return 0;
}

// present=1, present-overlay=2, present-elsewhere=3,
// missing-symbol=0, missing-library=-1. *provider names the exporting
// library when it is not the named one (overlay / elsewhere), else NULL.
static int classify(struct lib_entry *e, const char *symbol,
                    const char **provider) {
    *provider = NULL;
    lib_open(e);
    if (!e->handle && e->timed_out && !e->overlay) return -2;
    if (!e->handle) {
        // Library itself absent: still check the overlay -- a split overlay
        // may exist even when the framework does not (and vice versa).
        if (sym_in(e->overlay, symbol)) {
            *provider = e->overlay_path;
            return 2;
        }
        return -1;
    }
    if (sym_in(e->handle, symbol)) return 1;
    if (sym_in(e->overlay, symbol)) {
        *provider = e->overlay_path;
        return 2;
    }
    // Last resort, like rewrite_app.py's ios16_provider_ordinal: some other
    // library already opened for this inventory exports it. A rewrite pass
    // can repoint the ordinal there; no shim needed. Note dlsym(handle)
    // also searches that image's dependencies, so the provider is
    // approximate -- existence is the signal that matters.
    for (struct lib_entry *o = g_libs; o; o = o->next) {
        if (o == e || !o->tried) continue;
        if (sym_in(o->handle, symbol)) { *provider = o->path; return 3; }
        if (sym_in(o->overlay, symbol)) { *provider = o->overlay_path; return 3; }
    }
    return 0;
}

// Flat-lookup imports (special ordinal: 0, or 0xF0..0xFF / 0xFFF0.. in
// chained fixups) bind against whatever is loaded at runtime, typically
// libc++/libSystem. v1 fed "(unknown ordinal)" to dlopen and reported all
// of them missing. Preload the usual providers, then RTLD_DEFAULT.
static int classify_flat(const char *symbol, const char **provider) {
    static const char *paths[] = {
        "/usr/lib/libSystem.B.dylib", "/usr/lib/libc++.1.dylib",
        "/usr/lib/libobjc.A.dylib", "/usr/lib/swift/libswiftCore.dylib",
        "/System/Library/Frameworks/Foundation.framework/Foundation",
        "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation",
    };
    static void *handles[sizeof(paths) / sizeof(*paths)];
    static int tried;
    if (!tried) {
        tried = 1;
        for (size_t i = 0; i < sizeof(paths) / sizeof(*paths); i++) {
            int to = 0;
            handles[i] = dlopen_guarded(paths[i], &to);
        }
    }
    *provider = NULL;
    for (size_t i = 0; i < sizeof(paths) / sizeof(*paths); i++) {
        if (sym_in(handles[i], symbol)) { *provider = paths[i]; return 1; }
    }
    if (sym_in(RTLD_DEFAULT, symbol)) { *provider = "(loaded)"; return 1; }
    return 0;
}

struct sym_stats {
    long total, present, overlay, elsewhere, flat_present, flat_missing;
    long missing_sym, missing_lib, missing_timeout, internal, weak_missing;
    int machos_done, machos_skipped_encrypted;
};

// Parse one decrypted Mach-O: linked libraries + chained-fixup imports.
static void symbols_for(const char *path, const char *rel, FILE *sym_out,
                        struct sym_stats *st) {
    say("symbols: start %s", rel);
    // mmap, not malloc+fread: the main executable is ~95 MB and this runs
    // while dozens of frameworks get dlopened; keep resident memory low.
    int fd = open(path, O_RDONLY);
    if (fd < 0) return;
    struct stat fst;
    if (fstat(fd, &fst) != 0 || fst.st_size <= 0) { close(fd); return; }
    size_t len = (size_t)fst.st_size;
    uint8_t *d = mmap(NULL, len, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (d == MAP_FAILED) { say("symbols: mmap failed %s", rel); return; }
    long base = macho_slice(d, len, NULL, NULL);
    if (base < 0) { munmap(d, len); return; }
    int cryptid = macho_cryptid(d, len);
    if (cryptid == 1) {
        say("symbols: %s still encrypted, skipped", rel);
        st->machos_skipped_encrypted++;
        munmap(d, len);
        return;
    }
    const uint8_t *m = d + base;
    size_t mlen = len - (size_t)base;
    uint32_t ncmds = rd32(m + 16);
    const char *ord_libs[512];
    int n_libs = 0;
    uint32_t fix_off = 0;
    size_t off = 32;
    for (uint32_t i = 0; i < ncmds && off + 8 <= mlen; i++) {
        uint32_t cmd = rd32(m + off), size = rd32(m + off + 4);
        if (size < 8 || off + size > mlen) break;
        if (cmd == LC_LOAD_DYLIB || cmd == LC_LOAD_WEAK_DYLIB ||
            cmd == LC_REEXPORT_DYLIB || cmd == LC_LOAD_UPWARD_DYLIB ||
            cmd == LC_LAZY_LOAD_DYLIB) {
            uint32_t str_off = rd32(m + off + 8);
            if (str_off < size && n_libs < 512) {
                ord_libs[n_libs++] = (const char *)(m + off + str_off);
                say("links %s -> %s%s", rel, ord_libs[n_libs - 1],
                    cmd == LC_LOAD_WEAK_DYLIB ? " (weak)" : "");
            }
        } else if (cmd == LC_DYLD_CHAINED_FIXUPS && size >= 16) {
            fix_off = rd32(m + off + 8);
        } else if (cmd == LC_BUILD_VERSION && size >= 24) {
            uint32_t minos = rd32(m + off + 12), sdk = rd32(m + off + 16);
            say("build-version %s minos=%u.%u.%u sdk=%u.%u.%u", rel,
                minos >> 16, (minos >> 8) & 0xff, minos & 0xff,
                sdk >> 16, (sdk >> 8) & 0xff, sdk & 0xff);
        }
        off += size;
    }
    if (!fix_off || fix_off + 28 > mlen) {
        say("symbols: %s has no chained fixups, skipped", rel);
        munmap(d, len);
        return;
    }
    // dyld_chained_fixups_header: fixups_version, starts_offset,
    // imports_offset, symbols_offset, imports_count, imports_format,
    // symbols_format (all uint32). Same layout scripts/macho.py reads.
    uint32_t imports_off = rd32(m + fix_off + 8);
    uint32_t symbols_off = rd32(m + fix_off + 12);
    uint32_t imports_count = rd32(m + fix_off + 16);
    uint32_t imports_format = rd32(m + fix_off + 20);
    const uint8_t *imp_base = m + fix_off + imports_off;
    const uint8_t *sym_base = m + fix_off + symbols_off;
    // Pre-open every linked library so classify()'s elsewhere search does
    // not depend on import order within this Mach-O.
    say("symbols: %s pre-opening %d linked libraries", rel, n_libs);
    for (int i = 0; i < n_libs; i++)
        if (!is_internal_lib(ord_libs[i])) lib_open(lib_for(ord_libs[i]));
    say("symbols: %s pre-open done, classifying imports", rel);
    long m_total = 0, m_missing = 0;
    for (uint32_t i = 0; i < imports_count; i++) {
        uint32_t libord, weak, nameoff;
        if (imports_format == 1 || imports_format == 2) {
            // format 2 entries are 8 bytes; the first word has format 1's shape
            const uint8_t *e = imp_base + i * (imports_format == 1 ? 4 : 8);
            if ((size_t)(e - m) + 4 > mlen) break;
            uint32_t v = rd32(e);
            libord = v & 0xff; weak = (v >> 8) & 1; nameoff = v >> 9;
        } else if (imports_format == 3) {
            const uint8_t *e = imp_base + i * 16;
            if ((size_t)(e - m) + 8 > mlen) break;
            uint64_t v = rd64(e);
            libord = (uint32_t)(v & 0xffff);
            weak = (uint32_t)((v >> 16) & 1);
            nameoff = (uint32_t)(v >> 32);
        } else {
            say("symbols: %s unknown imports_format %u", rel, imports_format);
            munmap(d, len);
            return;
        }
        if ((size_t)(sym_base - m) + nameoff >= mlen) continue;
        const char *name = (const char *)(sym_base + nameoff);
        // Special ordinals (flat lookup / self) are encoded at the top of
        // the field: 0xF0..0xFF in formats 1/2, 0xFFF0.. in format 3.
        int flat = libord == 0 ||
                   (imports_format == 3 ? libord >= 0xfff0 : libord >= 0xf0);
        const char *lib = flat ? "(flat)"
                          : (libord >= 1 && libord <= (uint32_t)n_libs)
                              ? ord_libs[libord - 1] : "(unknown ordinal)";
        const char *status;
        const char *provider = NULL;
        st->total++; m_total++;
        if (flat) {
            if (classify_flat(name, &provider)) {
                status = "present-flat";
                st->flat_present++;
            } else {
                status = "missing-flat";
                st->flat_missing++; m_missing++;
                if (weak) st->weak_missing++;
            }
        } else if (is_internal_lib(lib)) {
            status = "internal";
            st->internal++;
        } else {
            struct lib_entry *e = lib_for(lib);
            e->total++;
            int r = classify(e, name, &provider);
            if (r == 1) { status = "present"; st->present++; e->present++; }
            else if (r == 2) {
                status = "present-overlay";
                st->overlay++; e->overlay_hits++;
            } else if (r == 3) {
                status = "present-elsewhere";
                st->elsewhere++; e->elsewhere_hits++;
            } else if (r == 0) {
                status = "missing-symbol";
                st->missing_sym++; e->missing_sym++; m_missing++;
                if (weak) st->weak_missing++;
            } else if (r == -2) {
                status = "missing-timeout";
                st->missing_timeout++; m_missing++;
                if (weak) st->weak_missing++;
            } else {
                status = "missing-library";
                st->missing_lib++; m_missing++;
                if (weak) st->weak_missing++;
            }
        }
        fprintf(sym_out, "%s\t%s\t%s\t%u\t%s\t%s\n", rel, lib, name, weak,
                status, provider ? provider : "");
    }
    fflush(sym_out);
    say("symbols: %s imports=%ld missing=%ld", rel, m_total, m_missing);
    st->machos_done++;
    munmap(d, len);
}

struct sym_ctx { FILE *out; struct sym_stats *st; };

static void symbols_cb(const char *path, const char *rel, void *ctx) {
    struct sym_ctx *c = ctx;
    if (strstr(rel, "Watch") || strstr(rel, "watchkitapp")) return; // out of scope
    symbols_for(path, rel, c->out, c->st);
}

// ---------- main ----------

int main(int argc, char **argv) {
    const char *bundle_id = argc > 1 ? argv[1] : "com.facebook.hatch";
    g_log = fopen(LOG_PATH, "a");
    if (!g_log) return 1;
    setvbuf(g_log, NULL, _IOLBF, 0);

    int lock_fd = open(LOCK_PATH, O_CREAT | O_EXCL | O_WRONLY, 0644);
    if (lock_fd < 0) {
        say("another probe run holds %s; exiting (delete it to re-run)", LOCK_PATH);
        return 0;
    }
    close(lock_fd);

    struct utsname un;
    uname(&un);
    say("=== experiment 2+3 probe start: bundle=%s kernel=%s %s uid=%d ===",
        bundle_id, un.sysname, un.release, (int)getuid());

    char *app = find_app(bundle_id);
    if (!app) {
        say("RESULT: FAIL app-not-found (%s not installed?)", bundle_id);
        unlink(LOCK_PATH);
        return 1;
    }
    say("app path: %s", app);
    const char *app_name = strrchr(app, '/');
    app_name = app_name ? app_name + 1 : app;

    struct inventory before = {0};
    walk(app, "", inventory_cb, &before);
    say("installed app: %d Mach-O, %d encrypted, %d plain (%d watch encrypted)",
        before.machos, before.encrypted, before.plain, before.watch_encrypted);

    // Fresh work dir; the helper copies the app there and decrypts the copy.
    char cmd[MAX_PATH * 3];
    snprintf(cmd, sizeof(cmd), "rm -rf %s", WORK_DIR);
    if (run_shell(cmd) != 0) say("warning: could not clear %s", WORK_DIR);
    mkdirs(WORK_DIR);

    // Helper stdout/stderr go to the same log, bracketed by markers. The
    // helper first tries direct mremap_encrypted mapping (no app launch);
    // only what stays encrypted falls back to launching the app suspended,
    // which for an iOS 18 app on iOS 15 means repeated crash-launches.
    say("running decrypt helper (direct mapping first, launch fallback)...");
    fflush(g_log);
    snprintf(cmd, sizeof(cmd),
             "%s -v decrypt --out-dir %s '%s' %s >> %s 2>&1",
             HELPER, bundle_id, app, WORK_DIR, LOG_PATH);
    int rc = run_shell(cmd);
    say("decrypt helper exit status: %d", rc);

    char copy_dir[MAX_PATH];
    snprintf(copy_dir, sizeof(copy_dir), "%s/%s", WORK_DIR, app_name);
    struct stat st;
    if (stat(copy_dir, &st) != 0) {
        say("RESULT: FAIL decrypt-no-output (no copy at %s)", copy_dir);
        unlink(LOCK_PATH);
        return 1;
    }
    struct inventory after = {0};
    say("decrypted copy inventory:");
    walk(copy_dir, "", inventory_cb, &after);
    int main_ok = after.machos > 0 && after.encrypted - after.watch_encrypted == 0;
    say("copy: %d Mach-O, %d still encrypted (%d of them watch)",
        after.machos, after.encrypted, after.watch_encrypted);
    say("RESULT experiment2 decrypt: %s",
        main_ok ? "PASS (all non-watch Mach-O decrypted)"
                : "PARTIAL/FAIL (see macho lines above)");

    FILE *sym_out = fopen(SYM_PATH, "w");
    if (!sym_out) {
        say("cannot write %s: %s", SYM_PATH, strerror(errno));
        unlink(LOCK_PATH);
        return 1;
    }
    fprintf(sym_out, "# macho\tlibrary\tsymbol\tweak\tstatus\tprovider\n");
    struct sym_stats stats = {0};
    struct sym_ctx ctx = {sym_out, &stats};
    walk(copy_dir, "", symbols_cb, &ctx);
    fclose(sym_out);

    say("=== symbol summary (this device as baseline) ===");
    say("imports total=%ld present=%ld present-overlay=%ld "
        "present-elsewhere=%ld present-flat=%ld missing-symbol=%ld "
        "missing-library=%ld missing-timeout=%ld missing-flat=%ld "
        "internal=%ld weak-missing=%ld",
        stats.total, stats.present, stats.overlay, stats.elsewhere,
        stats.flat_present, stats.missing_sym, stats.missing_lib,
        stats.missing_timeout, stats.flat_missing, stats.internal,
        stats.weak_missing);
    say("real missing (missing-symbol+missing-library+missing-timeout+"
        "missing-flat)=%ld; overlay/elsewhere/flat hits need ordinal "
        "repointing, not shims",
        stats.missing_sym + stats.missing_lib + stats.missing_timeout +
            stats.flat_missing);
    say("machos classified=%d skipped-still-encrypted=%d",
        stats.machos_done, stats.machos_skipped_encrypted);
    for (struct lib_entry *e = g_libs; e; e = e->next) {
        if (e->total == 0) continue;
        if (!e->handle) {
            say("library %s %s imports=%ld overlay-hits=%ld dlerror=%s",
                e->timed_out ? "TIMEOUT" : "MISSING", e->path, e->total,
                e->overlay_hits, e->error ? e->error : "?");
        } else if (e->missing_sym > 0 || e->overlay_hits > 0 ||
                   e->elsewhere_hits > 0) {
            say("library %s imports=%ld present=%ld overlay=%ld elsewhere=%ld "
                "missing-symbol=%ld",
                e->path, e->total, e->present, e->overlay_hits,
                e->elsewhere_hits, e->missing_sym);
        }
    }
    say("RESULT experiment3 symbols: %s (full list in %s)",
        stats.machos_done > 0 ? "DONE" : "FAIL no Mach-O classified", SYM_PATH);
    say("=== probe done; decrypted copy kept at %s (uninstall deletes it) ===",
        copy_dir);
    unlink(LOCK_PATH);
    fclose(g_log);
    return 0;
}
