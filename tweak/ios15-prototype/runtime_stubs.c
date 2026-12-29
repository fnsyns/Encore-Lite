/* Runtime symbols the Observation shim needs that iOS 15's libswiftCore
 * does not provide. Mirrors upstream Encore-Lite shims/runtime/compat.c
 * (ENCORE_MODERN branch) and scripts/modern/swiftrt/proto/observation_tls.c.
 *
 * _swift_observation_tls_get/set: Swift Observation stores a borrowed
 * pointer for one tracking scope; nested scopes save/restore it. Use
 * Swift's reserved TLS slot (tls_key::observation_transaction, 106) via
 * TPIDRRO_EL0, NOT a pthread key: ported SwiftUI reads/writes that slot
 * inline, so a private key would leave it never learning what a view
 * read. iOS 15/16 libswiftCore does not use the slot. Exported (default
 * visibility) so a rewritten app binary importing it from libswiftCore
 * can be ordinal-redirected here. */
#include <stdint.h>
#include <stdbool.h>

static inline void **tracking_slot(void) {
    uintptr_t base;
    __asm__("mrs %0, TPIDRRO_EL0" : "=r"(base));
    return (void **)(base & ~(uintptr_t)7) + 106;
}
void *_swift_observation_tls_get(void) { return *tracking_slot(); }
void _swift_observation_tls_set(void *value) { *tracking_slot() = value; }

/* Typed-throws runtime hook (Swift 6); upstream compat.c stubs it empty. */
void swift_willThrowTypedImpl(void) {}

/* ObservationRegistrar change hooks. Real implementations live in the
 * upstream SwiftUI/extensions shims (not compiled yet); weak no-ops so
 * dlopen succeeds now and strong definitions can replace them later. */
__attribute__((weak)) void encore_observation_changed(void) {}
__attribute__((weak)) void encore_quote_changed(void) {}
__attribute__((weak)) void encore_row_actions_changed(bool show) { (void)show; }
