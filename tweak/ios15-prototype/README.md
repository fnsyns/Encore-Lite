# Encore iOS 15 prototype — step 1

Verifies the compile foundation for an iOS 15 baseline (see
`prototype/PLAN.md` in the research notes): whether
`arm64-apple-ios15.0-macabi` still works in current Xcode, whether the
real iPhoneOS SDK accepts an iOS 15.0 target (incl. SwiftUI import),
and compiles the upstream Observation shim (`shims/observation`,
unmodified) into a minimal `EncoreApps15.dylib` whose
`LC_BUILD_VERSION` is rewritten to iOS 15.0.

The .deb installs only the dylib (`/var/jb/usr/lib/`) and a self-test
tool; postinst runs the self-test, which dlopens the dylib and checks
Observation symbols, logging to `/private/var/tmp/encore15-proto.log`.
No app is modified. Uninstall removes everything.

GPL-3.0, same as upstream. No dyld cache, no app binaries.
