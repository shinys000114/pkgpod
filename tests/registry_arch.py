# SPDX-License-Identifier: AGPL-3.0-only
"""Install a small package and query its file list in a disposable pacman container."""
import gzip
import hashlib
import io
import os
import tarfile

import registry


def package(version="1.2.3-1"):
    info = f"""pkgname = pkgpod-probe
pkgbase = pkgpod-probe
pkgver = {version}
pkgdesc = Pacman test package
url = https://example.org/
builddate = 1700000000
packager = pkgpod
size = 5
arch = any
license = MIT
""".encode()
    raw = io.BytesIO()
    with tarfile.open(mode="w", fileobj=raw) as archive:
        for path, data in ((".PKGINFO", info), ("usr/", None), ("usr/share/", None),
                           ("usr/share/pkgpod-probe", b"hello")):
            entry = tarfile.TarInfo(path)
            if data is None:
                entry.mode = 0o755
                entry.type = tarfile.DIRTYPE
                archive.addfile(entry)
            else:
                entry.size = len(data)
                archive.addfile(entry, io.BytesIO(data))
    return gzip.compress(raw.getvalue(), mtime=0)


class Arch(registry.Fixture):
    def test_sync_files_and_install(self):
        filename = "pkgpod-probe-1.2.3-1-any.pkg.tar.gz"
        blob = package()
        base = self.distribute("arch", {"pool/" + filename: blob})
        status, _, db = self.request("GET", "/arch/pkgpod.db")
        self.assertEqual(status, 200)
        with tarfile.open(mode="r:gz", fileobj=io.BytesIO(db)) as archive:
            desc = archive.extractfile("pkgpod-probe-1.2.3-1/desc").read().decode()
        self.assertIn(f"%SHA256SUM%\n{hashlib.sha256(blob).hexdigest()}\n", desc)
        self.assertIn(f"%FILENAME%\n{filename}\n", desc)
        log = self.run_tool(
            "docker", "run", "--rm", "--network", "host",
            os.getenv("PKGPOD_PACMAN_IMAGE", "archlinux:base"), "sh", "-ec", """
                cat > /tmp/pkgpod.conf <<EOF
[options]
Architecture = auto
SigLevel = Never
[pkgpod]
Server = $1
EOF
                pacman --config /tmp/pkgpod.conf -Sy --noconfirm pkgpod-probe
                pacman --config /tmp/pkgpod.conf -Fy
                pacman --config /tmp/pkgpod.conf -Fl pkgpod-probe
                cat /usr/share/pkgpod-probe
            """, "sh", base.rstrip("/"),
        )
        self.assertIn("usr/share/pkgpod-probe", log)
        self.assertTrue(log.endswith("hello"), log)


if __name__ == "__main__":
    registry.main(Arch)
