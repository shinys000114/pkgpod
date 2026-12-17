#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Download a module through the native Go proxy protocol, entirely locally."""
from io import BytesIO
import json
from pathlib import Path
from zipfile import ZipFile, ZIP_DEFLATED

import registry
import files


class Go(registry.Fixture):
    def test_module_proxy(self):
        module = "example.com/Tools/lib/v2"
        mod = f"module {module}\n\ngo 1.20\n".encode()
        source = b'package lib\nconst Value = "pkgpod"\n'

        def archive(version, *, nested=False):
            raw = BytesIO()
            with ZipFile(raw, "w", compression=ZIP_DEFLATED) as out:
                out.writestr(f"{module}@{version}/go.mod", mod)
                out.writestr(f"{module}@{version}/lib.go", source)
                if nested:
                    out.writestr(f"{module}@{version}/sub/go.mod", b"module example.com/sub\n")
            return raw.getvalue()

        release = archive("v2.10.0")
        base = self.distribute("go", {
            "inbox/release.zip": release,
            "inbox/old.zip": archive("v2.2.0"),
            "inbox/rc.zip": archive("v2.11.0-rc.1"),
        })
        if not (files.options.group or files.options.proxy):
            self.reject_revision("go", "inbox/next.zip", archive("v2.12.0", nested=True),
                                 "expected go.mod only at module root")
        env = {"GOENV": "off", "GOWORK": "off", "GOFLAGS": "", "GOPRIVATE": "",
               "GOPROXY": base.rstrip("/"), "GOSUMDB": "off", "GONOPROXY": "none",
               "GOPATH": str(self.root / "gopath"), "GOTOOLCHAIN": "local",
               "GOMODCACHE": str(self.root / "modcache"), "GO111MODULE": "on"}

        def go(*args):
            return self.run_tool("go", *args, env=env).strip()

        go("mod", "init", "example.com/consumer")
        self.assertEqual(go("list", "-m", "-versions", module),
                         module + " v2.2.0 v2.10.0 v2.11.0-rc.1")
        self.assertEqual(go("list", "-m", "-f", "{{.Version}}", module + "@latest"), "v2.10.0")
        go("mod", "edit", "-require=" + module + "@v2.10.0")
        result = json.loads(go("mod", "download", "-json", module + "@v2.10.0"))
        self.assertEqual(Path(result["Zip"]).read_bytes(), release)
        self.assertEqual(Path(result["GoMod"]).read_bytes(), mod)
        self.assertEqual((Path(result["Dir"]) / "lib.go").read_bytes(), source)
        go("mod", "verify")


if __name__ == "__main__":
    registry.main(Go)
