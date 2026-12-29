/* Device self-test for prototype step 1: dlopen EncoreApps15.dylib on
 * iOS 15 and check the Observation symbols Muse imports resolve.
 * Logs to /private/var/tmp/encore15-proto.log. Modifies nothing. */
#include <dlfcn.h>
#include <stdio.h>
#include <time.h>

static FILE *logf;
static void say(const char *fmt, const char *arg) {
    char buf[64];
    time_t t = time(NULL);
    strftime(buf, sizeof buf, "%Y-%m-%d %H:%M:%S", localtime(&t));
    fprintf(logf, "%s [selftest] ", buf);
    fprintf(logf, fmt, arg);
    fputc('\n', logf);
    fflush(logf);
}

int main(void) {
    logf = fopen("/private/var/tmp/encore15-proto.log", "a");
    if (!logf) logf = stdout;
    const char *path = "/var/jb/usr/lib/EncoreApps15.dylib";
    say("dlopen %s", path);
    void *h = dlopen(path, RTLD_NOW);
    if (!h) {
        say("RESULT dlopen FAIL: %s", dlerror());
        return 1;
    }
    say("dlopen ok %s", "");
    const char *syms[] = {
        "$s11Observation10ObservableMp",
        "$s11Observation0A9RegistrarVMa",
        "$s11Observation0A9RegistrarVMn",
        "_swift_observation_tls_get",
        "_swift_observation_tls_set",
        NULL,
    };
    int missing = 0;
    for (int i = 0; syms[i]; i++) {
        void *p = dlsym(h, syms[i]);
        say(p ? "symbol present %s" : "symbol MISSING %s", syms[i]);
        if (!p) missing++;
    }
    void *(*tls_get)(void) = dlsym(h, "_swift_observation_tls_get");
    void (*tls_set)(void *) = dlsym(h, "_swift_observation_tls_set");
    if (tls_get && tls_set) {
        void *old = tls_get();
        tls_set((void *)0x1234);
        int ok = tls_get() == (void *)0x1234;
        tls_set(old);
        say(ok ? "tls roundtrip ok %s" : "tls roundtrip FAIL %s", "");
        if (!ok) missing++;
    }
    say(missing ? "RESULT selftest FAIL missing=%s" : "RESULT selftest PASS %s",
        missing ? "see above" : "");
    return missing ? 1 : 0;
}
