# iOS 15 experiment 1: store delivery + install

Question: on iOS 15.4.1 (Dopamine rootless), will the App Store deliver an app that requires
iOS 18 (test target: Muse, `com.facebook.hatch`), and will installd accept it?

This is a minimal, standalone port of the installer half of Encore-Lite
(`tweak/installer/EncoreInstaller.m`): version spoofing towards the store (18.7/22H20),
minimum-OS check overrides in installd, and the store-page compatibility answer. It does
**not** adapt apps -- an installed app will very likely crash on launch. That is expected;
success here is "downloaded and installed", nothing more.

Build (Mac or the `Encore iOS 15 Experiment 1` GitHub Actions workflow):

    python3 tweak/ios15-experiment/build_exp.py

Produces `build/ios15-exp/dev.fnsyns.encore-lite-ios15-exp_0.1.0_iphoneos-arm64.deb`.
Install on the phone with Sileo/Filza, try one download, read
`/private/var/tmp/encore15-exp.log`, then uninstall the package. Kill switch without
uninstalling: create `/private/var/tmp/encore-installer.off` and restart installd/appstored.

GPL-3.0, same as the rest of Encore-Lite. No Apple files, no app binaries in the package.
