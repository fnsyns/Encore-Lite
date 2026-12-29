#!/usr/bin/env python3
"""Build the experiment-1 .deb: EncoreInstaller15 for iOS 15, rootless (iphoneos-arm64).

Standalone on purpose: it does not touch tweak/build.py or the iOS 16/17 halves, and needs
nothing from build/ (no dyld cache, no compatibility libraries). Run on a Mac with Xcode's
command line tools and ldid:

    python3 tweak/ios15-experiment/build_exp.py

Output: build/ios15-exp/dev.fnsyns.encore-lite-ios15-exp_0.2.0_iphoneos-arm64.deb

Unlike the main package, which compiles with the Catalyst (macabi) target and re-marks the
result as iOS, this compiles straight against the iPhoneOS SDK: the tweak only needs
Foundation, and every private class is looked up at runtime. If the runner's Xcode has dropped
the iOS 15 deployment target this is the first thing that will fail -- see TODO below.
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
OUT = ROOT / 'build/ios15-exp'
ROOTLESS = '/var/jb'
TWEAKS = 'Library/MobileSubstrate/DynamicLibraries/'
TIME = 1797984000      # fixed, so the same inputs give the same package (as in tweak/build.py)


def run(*args):
    print('+', ' '.join(str(a) for a in args), flush=True)
    subprocess.run([str(a) for a in args], check=True)


def capture(*args):
    return subprocess.check_output([str(a) for a in args], text=True).strip()


def compile_dylib():
    """Fat arm64 + arm64e: installd/appstored are arm64e on A12 and later (the tester's A14
    included), arm64 on older chips. An app-side slice alone would not load into them."""
    if not shutil.which('ldid'):
        sys.exit('ldid not found (brew install ldid)')
    sdk = capture('xcrun', '--sdk', 'iphoneos', '--show-sdk-path')
    clang = capture('xcrun', '--sdk', 'iphoneos', '--find', 'clang')
    OUT.mkdir(parents=True, exist_ok=True)
    parts = []
    for arch in ('arm64', 'arm64e'):
        part = OUT / ('EncoreInstaller15.dylib.' + arch)
        # TODO(experiment): -target ...-apple-ios15.0 needs an SDK that still accepts an iOS 15
        # deployment target. If a future Xcode refuses, compile for the oldest target it allows
        # and check the LC_BUILD_VERSION minimum by hand; the constructor already refuses to run
        # on anything but iOS 15, but dyld also enforces the minimum version at load time.
        run(clang, '-target', arch + '-apple-ios15.0', '-isysroot', sdk,
            '-mcpu=' + {'arm64': 'apple-a9', 'arm64e': 'apple-a12'}[arch],
            '-fobjc-arc', '-O2', '-Wall', '-dynamiclib',
            '-install_name', ROOTLESS + '/' + TWEAKS + 'EncoreInstaller15.dylib',
            '-framework', 'Foundation', HERE / 'EncoreInstaller15.m', '-o', part)
        run('strip', '-x', part)
        parts.append(part)
    dylib = OUT / 'EncoreInstaller15.dylib'
    run('lipo', '-create', *parts, '-output', dylib)
    for part in parts:
        part.unlink()
    run('ldid', '-S', dylib)      # ad-hoc signature, no entitlements: ElleKit does the injection
    print(capture('lipo', '-info', dylib))
    print(capture('otool', '-L', dylib))
    return dylib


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


def package(dylib):
    prefix = ROOTLESS.lstrip('/') + '/'
    files = {
        prefix + TWEAKS + 'EncoreInstaller15.dylib': (dylib.read_bytes(), 0o755),
        prefix + TWEAKS + 'EncoreInstaller15.plist': ((HERE / 'EncoreInstaller15.plist').read_bytes(), 0o644),
        prefix + 'usr/share/doc/encore-lite-ios15-exp/LICENSE': ((ROOT / 'LICENSE').read_bytes(), 0o644),
        prefix + 'usr/share/doc/encore-lite-ios15-exp/README.md': ((HERE / 'README.md').read_bytes(), 0o644),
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
        sys.exit('usage: build_exp.py')
    package(compile_dylib())
