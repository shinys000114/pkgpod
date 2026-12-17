# SPDX-License-Identifier: AGPL-3.0-only
"""Resolve an unsigned OpenWrt feed with opkg in a disposable container."""
import gzip
import hashlib
import io
import os
import tarfile

import registry


def tgz(entries):
    raw = io.BytesIO()
    with tarfile.open(mode="w", fileobj=raw, format=tarfile.GNU_FORMAT) as archive:
        for path, data in [(".", None), *entries]:
            entry = tarfile.TarInfo(path)
            if data is None:
                entry.mode = 0o755
                entry.type = tarfile.DIRTYPE
                archive.addfile(entry)
            else:
                entry.size = len(data)
                archive.addfile(entry, io.BytesIO(data))
    return gzip.compress(raw.getvalue(), mtime=0)


def package():
    info = b"""Package: pkgpod-probe
Version: 1.2.3-r1
Architecture: all
Maintainer: pkgpod
Installed-Size: 5
Section: utils
Priority: optional
Description: Tiny OpenWrt probe
 Test package
"""
    control = tgz([("./control", info)])
    data = tgz([("./usr/", None), ("./usr/share/", None), ("./usr/share/pkgpod-probe", b"hello")])
    return tgz([("./debian-binary", b"2.0\n"), ("./data.tar.gz", data),
                ("./control.tar.gz", control)])


class OpenWrt(registry.Fixture):
    def test_feed_and_install(self):
        blob = package()
        base = self.distribute("ipk", {"pool/fixture.ipk": blob})
        status, _, raw = self.request("GET", "/ipk/Packages")
        self.assertEqual(status, 200)
        status, _, zipped = self.request("GET", "/ipk/Packages.gz")
        self.assertEqual(status, 200)
        self.assertEqual(gzip.decompress(zipped), raw)
        self.assertIn(b"Filename: pkgpod-probe_1.2.3-r1_all.ipk\n", raw)
        self.assertIn(f"SHA256sum: {hashlib.sha256(blob).hexdigest()}\n".encode(), raw)
        log = self.run_tool(
            "docker", "run", "--rm", "--network", "host", "--platform", "linux/amd64",
            os.getenv("PKGPOD_OPENWRT_IMAGE", "openwrt/rootfs:x86-64-24.10.4"), "sh", "-ec", """
                printf 'dest root /\\nlists_dir ext /tmp/lists\\n' > /etc/opkg.conf
                printf 'src/gz pkgpod %s\\n' "$1" > /etc/opkg/distfeeds.conf
                mkdir -p /tmp/lists /tmp/lock
                opkg update
                opkg install pkgpod-probe
                cat /usr/share/pkgpod-probe
            """, "sh", base.rstrip("/"),
        )
        self.assertTrue(log.endswith("hello"), log)


if __name__ == "__main__":
    registry.main(OpenWrt)
