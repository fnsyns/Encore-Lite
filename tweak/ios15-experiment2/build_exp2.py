#!/usr/bin/env python3
"""Build the experiment 2+3 .deb: FairPlay decrypt probe for iOS 15, rootless.

Standalone like experiment 1: touches nothing in tweak/build.py or the
iOS 16/17 halves, needs no dyld cache and no app binaries. Run on a Mac with
Xcode's command line tools and ldid:

    python3 tweak/ios15-experiment2/build_exp2.py

Output: build/ios15-exp2/dev.fnsyns.encore-lite-ios15-chatgpt_0.2.2_iphoneos-arm64.deb

Contents (all under /var/jb):
  usr/libexec/encore15/decrypt   vendored ipadecrypt helper, rebuilt from
                                 third_party/ipadecrypt-helper (MIT) at an
                                 iOS 15 deployment target instead of iOS 16
  usr/libexec/encore15/probe     experiment driver (probe.c): finds the app,
                                 runs the helper on a copy, verifies cryptid,
                                 classifies imports against the device itself

Unlike scripts/build_decrypt_helper.sh this links libSystem/libz from the
iPhoneOS SDK instead of the iOS 16 TBD stubs: with an iOS 15 deployment
target clang only emits references the SDK marks available in iOS 15, and
the helper sources use no post-iOS 15 APIs (checked: no availability guards
in third_party/ipadecrypt-helper). If that assumption breaks, the failure
mode is a dyld missing-symbol abort on device, visible in the probe log.
"""
import hashlib
import io
import lzma
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
HELPER_SRC = ROOT / 'third_party/ipadecrypt-helper'
OUT = ROOT / 'build/ios15-exp2'
ROOTLESS = '/var/jb'
LIBEXEC = 'usr/libexec/encore15/'
TIME = 1797984000      # fixed, so the same inputs give the same package


def run(*args):
    print('+', ' '.join(str(a) for a in args), flush=True)
    subprocess.run([str(a) for a in args], check=True)


def capture(*args):
    return subprocess.check_output([str(a) for a in args], text=True).strip()


def compile_tools():
    """arm64 only, like the upstream helper: these are user-space tools, and
    an arm64 slice runs fine on arm64e devices. Nothing is injected."""
    if not shutil.which('ldid'):
        sys.exit('ldid not found (brew install ldid)')
    sdk = capture('xcrun', '--sdk', 'iphoneos', '--show-sdk-path')
    clang = capture('xcrun', '--sdk', 'iphoneos', '--find', 'clang')
    OUT.mkdir(parents=True, exist_ok=True)
    # TODO(experiment): same deployment-target caveat as experiment 1 -- if a
    # future Xcode refuses iOS 15 targets, compile for the oldest it allows
    # and check LC_BUILD_VERSION by hand; dyld enforces the minimum at exec.
    common = [clang, '-target', 'arm64-apple-ios15.0', '-isysroot', sdk,
              '-mcpu=apple-a9', '-O2', '-Wall',
              '-Wno-deprecated-declarations', '-Wno-unused-function']

    decrypt = OUT / 'decrypt'
    sources = sorted(HELPER_SRC.glob('*.c'))
    if not sources:
        sys.exit('no helper sources in %s' % HELPER_SRC)
    run(*common, '-DHELPER_VERSION="ipadecrypt-helper ios15-chatgpt"',
        *sources, '-lz', '-o', decrypt)
    run('strip', '-x', decrypt)
    # The helper's own entitlements: task_for_pid, debugger, platform app,
    # no sandbox/container, library-validation off, SpringBoard launch.
    run('ldid', '-S' + str(HELPER_SRC / 'entitlements.plist'), decrypt)

    probe = OUT / 'probe'
    run(*common, HERE / 'probe.c', '-o', probe)
    run('strip', '-x', probe)
    run('ldid', '-S' + str(HERE / 'entitlements.plist'), probe)

    for tool in (decrypt, probe):
        print(capture('file', tool))
        print(capture('otool', '-L', tool))
    return decrypt, probe


def archive(files):
    """files: path -> (bytes, mode). Returns xz-compressed tar, deterministic."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode='w', format=tarfile.GNU_FORMAT) as tar:
        def add(name, data=None, mode=0o755):
            entry = tarfile.TarInfo('./' + name if name else './')
            entry.mtime, entry.uname, entry.gname, entry.mode = TIME, 'root', 'wheel', mode
            entry.type = tarfile.DIRTYPE if data is None else tarfile.REGTYPE
            entry.size = len(data or b'')
            tar.addfile(entry, io.BytesIO(data) if data is not None else None)
        for folder in sorted({'/'.join(n.split('/')[:i]) for n in files for i in range(n.count('/') + 1)}):
            add(folder)
        for name, (data, mode) in sorted(files.items()):
            add(name, data, mode)
    return lzma.compress(raw.getvalue(), preset=9)


def package(decrypt, probe):
    prefix = ROOTLESS.lstrip('/') + '/'
    doc = prefix + 'usr/share/doc/encore-lite-ios15-chatgpt/'
    files = {
        prefix + LIBEXEC + 'decrypt': (decrypt.read_bytes(), 0o755),
        prefix + LIBEXEC + 'probe': (probe.read_bytes(), 0o755),
        doc + 'LICENSE': ((ROOT / 'LICENSE').read_bytes(), 0o644),
        doc + 'ipadecrypt-LICENSE': ((HELPER_SRC / 'LICENSE').read_bytes(), 0o644),
        doc + 'ipadecrypt-NOTICE.md': ((HELPER_SRC / 'NOTICE.md').read_bytes(), 0o644),
        doc + 'README.md': ((HERE / 'README.md').read_bytes(), 0o644),
    }
    for name, (data, _mode) in files.items():
        assert b'/Users/' not in data and b'/home/' not in data, 'local path in ' + name
    control = (HERE / 'package/control').read_text()
    size = sum(len(d) for d, _ in files.values()) // 1024
    meta = {'control': ((control.rstrip('\n') + '\nInstalled-Size: %d\n' % size).encode(), 0o644),
            'md5sums': (''.join('%s  %s\n' % (hashlib.md5(d).hexdigest(), n)
                                for n, (d, _) in sorted(files.items())).encode(), 0o644)}
    for script in ('preinst', 'postinst', 'prerm', 'postrm'):
        meta[script] = ((HERE / 'package' / script).read_text().replace('@ROOT@', ROOTLESS).encode(), 0o755)
    fields = dict(line.split(': ', 1) for line in control.splitlines() if ': ' in line and line[0] != ' ')
    out = OUT / ('%s_%s_%s.deb' % (fields['Package'], fields['Version'], fields['Architecture']))
    deb = b'!<arch>\n'
    for name, data in (('debian-binary', b'2.0\n'), ('control.tar.xz', archive(meta)),
                       ('data.tar.xz', archive(files))):
        deb += ('%-16s%-12d%-6d%-6d%-8s%-10d`\n' % (name, TIME, 0, 0, '100644', len(data))).encode()
        deb += data + b'\n' * (len(data) % 2)
    out.write_bytes(deb)
    print('%s: %d files, %.1f KB, sha256 %s' % (out, len(files), len(deb) / 1e3, hashlib.sha256(deb).hexdigest()))
    return out


if __name__ == '__main__':
    if sys.argv[1:]:
        sys.exit('usage: build_exp2.py')
    package(*compile_tools())
