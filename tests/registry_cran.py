#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Publish two R sources and install the current one into a private library."""
import gzip
import hashlib
import io
import shutil
import tarfile

import registry


def package(version):
    desc = f"""Package: podsample
Version: {version}
Title: Local R Package Example
Description: A small fixture to test an R package repository.
Author: Package Test
Maintainer: Package Test <test@example.invalid>
License: MIT
Imports: stats,
    utils
NeedsCompilation: no
"""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for path, text in [("DESCRIPTION", desc), ("NAMESPACE", "export(answer)\n"),
                           ("R/answer.R", "answer <- function() 42L\n")]:
            entry = tarfile.TarInfo("podsample/" + path)
            data = text.encode()
            entry.size = len(data)
            tar.addfile(entry, io.BytesIO(data))
    return buffer.getvalue()


class Cran(registry.Fixture):
    def test_source_repository(self):
        first, latest = package("1.9"), package("1.10")
        base = self.distribute("cran", {"first.tar.gz": first, "second.tar.gz": latest})

        def get(path):
            status, _, data = self.request("GET", "/cran/src/contrib/" + path)
            self.assertEqual(status, 200)
            return data

        text = get("PACKAGES")
        self.assertEqual(text, gzip.decompress(get("PACKAGES.gz")))
        self.assertIn(b"Version: 1.10\n", text)
        self.assertIn(b"Imports: stats, utils\n", text)
        self.assertNotIn(b"Version: 1.9", text)
        self.assertIn(hashlib.md5(latest).hexdigest().encode(), text)
        self.assertEqual(get("podsample_1.10.tar.gz"), latest)
        self.assertEqual(get("Archive/podsample/podsample_1.9.tar.gz"), first)

        if shutil.which("R"):
            self.run_tool("R", "--vanilla", "--slave", "-e", """
                repo <- Sys.getenv("LOCAL_CRAN")
                dir.create("library")
                available <- available.packages(repos=repo, type="source")
                stopifnot(available["podsample", "Version"] == "1.10")
                install.packages("podsample", lib="library", repos=repo, type="source")
                library(podsample, lib.loc="library")
                stopifnot(answer() == 42L)
            """, env={"LOCAL_CRAN": base})


if __name__ == "__main__":
    registry.main(Cran)
