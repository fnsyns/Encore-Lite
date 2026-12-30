import tarfile, os
def make_tar(path, root, arc):
    with tarfile.open(path, 'w:gz') as t:
        for dp, dns, fns in os.walk(root):
            for fn in fns:
                full = os.path.join(dp, fn)
                t.add(full, arcname=os.path.join(arc, os.path.relpath(full, root)))
make_tar('control.tar.gz', 'pkg/DEBIAN', '.')
make_tar('data.tar.gz', 'pkg/var', './var')
with open('exp.deb', 'wb') as f:
    f.write(b'!<arch>\n')
    for name, data in [('debian-binary', b'2.0\n'), ('control.tar.gz', open('control.tar.gz','rb').read()), ('data.tar.gz', open('data.tar.gz','rb').read())]:
        f.write(f'{name:<16}{0:<12}{0:<6}{0:<6}{0o100644:<8}{len(data):<10}`\n'.encode())
        f.write(data)
        if len(data) % 2: f.write(b'\n')
