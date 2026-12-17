# SPDX-License-Identifier: AGPL-3.0-only
"""Install an unsigned APK v2 fixture in a disposable Alpine container."""
import base64
import gzip
import hashlib
import io
import os
import tarfile

import registry


def apk(name, arch, marker, dependency=""):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for path in ("usr/", "usr/share/", "usr/share/" + name):
            entry = tarfile.TarInfo(path)
            if path.endswith("/"):
                entry.type = tarfile.DIRTYPE
                entry.mode = 0o755
                archive.addfile(entry)
            else:
                entry.size = len(marker)
                entry.pax_headers["APK-TOOLS.checksum.SHA1"] = hashlib.sha1(marker).hexdigest()
                archive.addfile(entry, io.BytesIO(marker))
    data = gzip.compress(raw.getvalue(), mtime=0)
    info = f"""pkgname = {name}
pkgver = 1.0-r0
pkgdesc = Tiny Alpine fixture
url = https://example.org/
builddate = 1700000000
size = 4096
arch = {arch}
origin = {name}
license = MIT
datahash = {hashlib.sha256(data).hexdigest()}
"""
    if dependency:
        info += f"depend = {dependency}\n"
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        entry = tarfile.TarInfo(".PKGINFO")
        entry.size = len(info)
        archive.addfile(entry, io.BytesIO(info.encode()))
        end = archive.offset  # V2 control tar has no end blocks.
    control = gzip.compress(raw.getvalue()[:end], mtime=0)
    return control + data, b"Q1" + base64.b64encode(hashlib.sha1(control).digest())


class Alpine(registry.Fixture):
    def test_native_install_and_arch_selection(self):
        common = apk("pkgpod-probe", "noarch", b"generic")
        specific = apk("pkgpod-probe", "x86_64", b"native", "pkgpod-data")
        data = apk("pkgpod-data", "noarch", b"shared")
        url = self.distribute("apk", {"generic.apk": common[0], "native.apk": specific[0],
                                      "data.apk": data[0]})
        for arch, (package, checksum) in (("x86_64", specific), ("aarch64", common)):
            status, _, body = self.request("GET", f"/apk/{arch}/APKINDEX.tar.gz")
            self.assertEqual(status, 200)
            with tarfile.open(fileobj=io.BytesIO(body), mode="r:gz") as archive:
                index = archive.extractfile("APKINDEX").read()
            self.assertEqual(index.count(b"P:pkgpod-probe\n"), 1)
            self.assertIn(b"C:" + checksum + b"\nP:pkgpod-probe\n", index)
            self.assertIn(b"C:" + data[1], index)
            status, _, body = self.request("GET", f"/apk/{arch}/pkgpod-probe-1.0-r0.apk")
            self.assertEqual((status, body), (200, package))

        log = self.run_tool(
            "docker", "run", "--rm", "--network", "host", "--platform", "linux/amd64",
            os.getenv("PKGPOD_ALPINE_IMAGE", "alpine:3.22"), "sh", "-ec", """
                apk --repositories-file /dev/null --repository "$1" --no-cache \
                    --allow-untrusted add pkgpod-probe
                cat /usr/share/pkgpod-probe /usr/share/pkgpod-data
            """, "sh", url.rstrip("/"),
        )
        self.assertTrue(log.endswith("nativeshared"), log)


if __name__ == "__main__":
    registry.main(Alpine)
