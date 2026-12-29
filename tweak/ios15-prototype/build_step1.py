#!/usr/bin/env python3
"""Prototype step 1: verify iOS 15 compile routes + Observation shim.

Tests, each recorded in build/ios15-prototype/step1-report.txt:
  A. clang/swiftc -target arm64-apple-ios15.0-macabi (Catalyst borrow,
     upstream route retargeted 16 -> 15), incl. importing SwiftUI.
  B. swiftc -target arm64-apple-ios15.0 with the real iPhoneOS SDK.
  C. swiftc -target arm64-apple-macosx12.0 (desktop route upstream uses
     for Observation, retargeted 13 -> 12).

Then compiles shims/observation (upstream, unmodified) via the first
route that works (B preferred: true iOS baseline; then C; then A),
links EncoreApps15.dylib, rewrites LC_BUILD_VERSION to iOS 15.0 and
normalizes iOSSupport paths, verifies Observation exports, builds a
device self-test tool, and packages a rootless .deb. The .deb only
installs the dylib + self-test; it modifies no app. postinst runs the
self-test, which dlopens the dylib on-device and logs to
/private/var/tmp/encore15-proto.log.

No dyld cache, no app binaries, no secrets.
"""
import hashlib
import io
import lzma
import re
import shutil
import struct
import subprocess
import sys
import tarfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
OUT = ROOT / 'build/ios15-prototype'
ROOTLESS = '/var/jb'
TIME = 1797984000
REPORT = []


def log(line=''):
    print(line, flush=True)
    REPORT.append(line)


def attempt(name, args):
    """Run a probe compile; record pass/fail + first error lines."""
    log(f'--- {name}')
    log('+ ' + ' '.join(str(a) for a in args))
    p = subprocess.run([str(a) for a in args], capture_output=True, text=True)
    ok = p.returncode == 0
    log(f'{name}: {"PASS" if ok else "FAIL rc=%d" % p.returncode}')
    if not ok:
        for line in (p.stderr or p.stdout).splitlines()[:15]:
            log('  ' + line)
    return ok


def capture(*args):
    return subprocess.check_output([str(a) for a in args], text=True).strip()


def rewrite_platform(path):
    """LC_BUILD_VERSION -> iOS (2) min 15.0; normalize Catalyst paths."""
    data = bytearray(path.read_bytes())
    assert struct.unpack_from('<II', data) == (0xfeedfacf, 0x100000C), 'thin arm64 expected'
    offset = 32
    for _ in range(struct.unpack_from('<I', data, 16)[0]):
        command, size = struct.unpack_from('<II', data, offset)
        if command == 0x32:  # LC_BUILD_VERSION
            struct.pack_into('<II', data, offset + 8, 2, 0xF0000)
        if command in (0xC, 0x80000018, 0x8000001F, 0x20, 0x80000023):
            start = offset + struct.unpack_from('<I', data, offset + 8)[0]
            end = offset + size
            old = data[start:data.index(0, start, end)].decode()
            new = re.sub(r'^(?:/System/iOSSupport)?(/System/Library/Frameworks/[^/]+\.framework)/Versions/[^/]+/', r'\1/', old)
            new = re.sub(r'^/System/iOSSupport(/usr/lib/swift/)', r'\1', new)
            new = re.sub(r'^/System/iOSSupport(/System/Library/Frameworks/[^/]+/[^/]+)$', r'\1', new)
            if new != old:
                log(f'  path {old} -> {new}')
                data[start:end] = (new.encode() + b'\0').ljust(end - start, b'\0')
        offset += size
    path.write_bytes(data)


def archive(files):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode='w', format=tarfile.GNU_FORMAT) as tar:
        def add(name, data=None, mode=0o755):
            e = tarfile.TarInfo('./' + name if name else './')
            e.mtime, e.uname, e.gname, e.mode = TIME, 'root', 'wheel', mode
            e.type = tarfile.DIRTYPE if data is None else tarfile.REGTYPE
            e.size = len(data or b'')
            tar.addfile(e, io.BytesIO(data) if data is not None else None)
        for folder in sorted({'/'.join(n.split('/')[:i]) for n in files for i in range(n.count('/') + 1)}):
            add(folder)
        for name, (data, mode) in sorted(files.items()):
            add(name, data, mode)
    return lzma.compress(raw.getvalue(), preset=9)


def main():
    if not shutil.which('ldid'):
        sys.exit('ldid not found (brew install ldid)')
    OUT.mkdir(parents=True, exist_ok=True)
    work = OUT / 'work'
    work.mkdir(exist_ok=True)
    mac_sdk = capture('xcrun', '--sdk', 'macosx', '--show-sdk-path')
    ios_sdk = capture('xcrun', '--sdk', 'iphoneos', '--show-sdk-path')
    log('macosx sdk: ' + mac_sdk)
    log('iphoneos sdk: ' + ios_sdk)
    log(capture('xcodebuild', '-version').replace('\n', ' '))
    log(capture('swiftc', '--version').splitlines()[0])

    trivial_c = work / 'trivial.c'
    trivial_c.write_text('int encore15_trivial(void) { return 15; }\n')
    trivial_swift = work / 'trivial.swift'
    trivial_swift.write_text('public func encore15Trivial() -> Int { 15 }\n')
    swiftui_swift = work / 'swiftui_probe.swift'
    swiftui_swift.write_text('import SwiftUI\npublic func encore15Probe() -> some View { Text("x") }\n')

    results = {}
    results['A1 clang macabi15'] = attempt('A1 clang macabi15',
        ['clang', '-target', 'arm64-apple-ios15.0-macabi', '-isysroot', mac_sdk,
         '-c', trivial_c, '-o', work / 'a1.o'])
    results['A2 swiftc macabi15'] = attempt('A2 swiftc macabi15',
        ['swiftc', '-sdk', mac_sdk, '-target', 'arm64-apple-ios15.0-macabi',
         '-parse-as-library', '-emit-object', trivial_swift, '-o', work / 'a2.o'])
    ios_support_fw = Path(mac_sdk) / 'System/iOSSupport/System/Library/Frameworks'
    results['A3 swiftc macabi15 SwiftUI'] = attempt('A3 swiftc macabi15 SwiftUI',
        ['swiftc', '-sdk', mac_sdk, '-target', 'arm64-apple-ios15.0-macabi',
         '-F', ios_support_fw, '-parse-as-library', '-emit-object',
         swiftui_swift, '-o', work / 'a3.o'])
    results['B1 swiftc iphoneos ios15'] = attempt('B1 swiftc iphoneos ios15',
        ['swiftc', '-sdk', ios_sdk, '-target', 'arm64-apple-ios15.0',
         '-parse-as-library', '-emit-object', trivial_swift, '-o', work / 'b1.o'])
    results['B2 swiftc iphoneos ios15 SwiftUI'] = attempt('B2 swiftc iphoneos ios15 SwiftUI',
        ['swiftc', '-sdk', ios_sdk, '-target', 'arm64-apple-ios15.0',
         '-parse-as-library', '-emit-object', swiftui_swift, '-o', work / 'b2.o'])
    results['C1 swiftc macosx12'] = attempt('C1 swiftc macosx12',
        ['swiftc', '-sdk', mac_sdk, '-target', 'arm64-apple-macosx12.0',
         '-parse-as-library', '-emit-object', trivial_swift, '-o', work / 'c1.o'])

    # Observation shim via first working route: B (true iOS), C (desktop), A.
    obs_src = sorted((ROOT / 'shims/observation').glob('*.swift'))
    log('observation sources: ' + ', '.join(p.name for p in obs_src))
    routes = [
        ('B iphoneos ios15.0', ['swiftc', '-sdk', ios_sdk, '-target', 'arm64-apple-ios15.0']),
        ('C macosx12.0', ['swiftc', '-sdk', mac_sdk, '-target', 'arm64-apple-macosx12.0']),
        ('A macabi15.0', ['swiftc', '-sdk', mac_sdk, '-target', 'arm64-apple-ios15.0-macabi',
                          '-F', ios_support_fw]),
    ]
    obs_obj = work / 'observation.o'
    route_used = None
    for name, flags in routes:
        ok = attempt('Observation via ' + name,
                     flags + ['-O', '-whole-module-optimization', '-enable-library-evolution',
                              '-parse-as-library', '-module-name', 'Observation',
                              '-emit-object', *obs_src, '-o', obs_obj])
        results['Observation ' + name] = ok
        if ok:
            route_used = name
            break
    if not route_used:
        log('RESULT step1: FAIL - Observation compiles on no iOS 15 route')
        (OUT / 'step1-report.txt').write_text('\n'.join(REPORT) + '\n')
        sys.exit(1)
    log('Observation route used: ' + route_used)

    dylib = work / 'EncoreApps15.dylib'
    link_target = 'arm64-apple-ios15.0' if route_used.startswith('B') else 'arm64-apple-macosx12.0'
    link_sdk = ios_sdk if route_used.startswith('B') else mac_sdk
    # Runtime stubs iOS 15 libswiftCore lacks (observation TLS slot 106,
    # typed-throws hook, ObservationRegistrar change hooks). Without them
    # device dlopen fails: symbol not found '__swift_observation_tls_get'.
    stubs_obj = work / 'runtime_stubs.o'
    ok = attempt('compile runtime_stubs.c',
                 ['clang', '-target', link_target, '-isysroot', link_sdk, '-O2',
                  '-c', HERE / 'runtime_stubs.c', '-o', stubs_obj])
    assert ok
    attempt('link EncoreApps15.dylib',
            ['clang', '-target', link_target, '-isysroot', link_sdk, '-dynamiclib',
             '-install_name', '/usr/lib/EncoreApps15.dylib',
             '-Wl,-undefined,dynamic_lookup', '-Wl,-not_for_dyld_shared_cache',
             obs_obj, stubs_obj, '-o', dylib])
    undef = capture('nm', '-u', dylib).splitlines()
    log(f'undefined symbols: {len(undef)}')
    for s in undef:
        log('  undef ' + s)
    rewrite_platform(dylib)
    log(capture('otool', '-L', dylib))
    bv = [l for l in capture('otool', '-l', dylib).splitlines()
          if 'LC_BUILD_VERSION' in l or 'platform' in l or 'minos' in l]
    log('\n'.join(bv))
    exports = [s for s in capture('nm', '-gjU', dylib).splitlines() if 'Observation' in s]
    log(f'Observation exports: {len(exports)}')
    for s in exports[:20]:
        log('  ' + s)
    assert any('10ObservableMp' in s for s in exports), 'ObservableMp missing'
    subprocess.run(['ldid', '-S', str(dylib)], check=True)

    selftest = work / 'encore15-selftest'
    ok = attempt('build selftest',
                 ['clang', '-target', 'arm64-apple-ios15.0', '-isysroot', ios_sdk, '-O2',
                  HERE / 'selftest.c', '-o', selftest])
    assert ok
    subprocess.run(['ldid', '-S', str(selftest)], check=True)

    prefix = ROOTLESS.lstrip('/') + '/'
    doc = prefix + 'usr/share/doc/encore-lite-ios15-prototype/'
    files = {
        prefix + 'usr/lib/EncoreApps15.dylib': (dylib.read_bytes(), 0o755),
        prefix + 'usr/libexec/encore15/selftest': (selftest.read_bytes(), 0o755),
        doc + 'LICENSE': ((ROOT / 'LICENSE').read_bytes(), 0o644),
        doc + 'README.md': ((HERE / 'README.md').read_bytes(), 0o644),
        doc + 'step1-report.txt': (('\n'.join(REPORT) + '\n').encode(), 0o644),
    }
    control = (HERE / 'package/control').read_text()
    size = sum(len(d) for d, _ in files.values()) // 1024
    meta = {'control': ((control.rstrip('\n') + '\nInstalled-Size: %d\n' % size).encode(), 0o644),
            'md5sums': (''.join('%s  %s\n' % (hashlib.md5(d).hexdigest(), n)
                                for n, (d, _) in sorted(files.items())).encode(), 0o644)}
    for script in ('preinst', 'postinst', 'prerm', 'postrm'):
        meta[script] = ((HERE / 'package' / script).read_text().replace('@ROOT@', ROOTLESS).encode(), 0o755)
    fields = dict(l.split(': ', 1) for l in control.splitlines() if ': ' in l and l[0] != ' ')
    out = OUT / ('%s_%s_%s.deb' % (fields['Package'], fields['Version'], fields['Architecture']))
    deb = b'!<arch>\n'
    for name, data in (('debian-binary', b'2.0\n'), ('control.tar.xz', archive(meta)),
                       ('data.tar.xz', archive(files))):
        deb += ('%-16s%-12d%-6d%-6d%-8s%-10d`\n' % (name, TIME, 0, 0, '100644', len(data))).encode()
        deb += data + b'\n' * (len(data) % 2)
    out.write_bytes(deb)
    log(f'{out.name}: {len(deb)} bytes sha256 {hashlib.sha256(deb).hexdigest()}')
    log('RESULT step1: PASS (compile side; device dlopen pending user install)')
    (OUT / 'step1-report.txt').write_text('\n'.join(REPORT) + '\n')
    print('\n'.join(REPORT[-5:]))


if __name__ == '__main__':
    main()
