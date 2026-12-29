# Encore Lite iOS 15 Experiment 2+3 (in-package readme)

Experiment only. On install, a background probe runs once:

1. Finds the installed Muse app (`com.facebook.hatch`).
2. Copies it to `/private/var/tmp/encore15-work` and decrypts the copy
   on-device with the vendored ipadecrypt helper (MIT, see
   `ipadecrypt-LICENSE` / `ipadecrypt-NOTICE.md`). The installed app is
   never modified. If direct decryption leaves anything encrypted, the
   helper may briefly launch the app (it will crash on iOS 15; that is
   expected and harmless).
3. Lists which imported symbols this iOS 15 device does not provide.

Send back these two text files only:

- `/private/var/tmp/encore15-exp2.log`
- `/private/var/tmp/encore15-symbols.txt`

Do not share the decrypted copy. Uninstalling this package deletes it.
GPL-3.0 (see `LICENSE`); based on Encore-Lite's iOS 16/17 work.
