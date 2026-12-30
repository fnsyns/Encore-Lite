# Encore Lite iOS 15 ChatGPT compatibility probe (in-package readme)

Experiment only. The package does not run automatically. After reviewing the
permissions and data flow, explicitly run as root:

    /var/jb/usr/libexec/encore15/probe com.openai.chatgpt

The probe then:

1. Finds the installed ChatGPT app (`com.openai.chatgpt`).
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
This is a diagnostic supplement, not a crash fix: it does not modify or
inject into ChatGPT. It is intended to collect the missing-symbol inventory
needed to implement a real iOS 15 shim for the `AnyViewStorage`/
`AttributeGraph` crash. The helper has elevated entitlements and may briefly
launch a temporary copy of the app; only share the two text logs.

GPL-3.0 (see `LICENSE`); based on Encore-Lite's iOS 16/17 work.
