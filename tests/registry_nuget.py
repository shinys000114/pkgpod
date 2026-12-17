# SPDX-License-Identifier: AGPL-3.0-only
"""Build real local NuGet packages, then restore them through the v3 service."""
import json

import registry


class Nuget(registry.Fixture):
    def test_restore(self):
        env = {"DOTNET_CLI_TELEMETRY_OPTOUT": "1", "DOTNET_NOLOGO": "1",
               "DOTNET_CLI_HOME": str(self.root), "DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE": "1",
               "NUGET_PACKAGES": str(self.root / "packages")}
        sdk = self.run_tool("dotnet", "--version", env=env).split(".")[0]
        config = self.root / "NuGet.Config"
        config.write_text("<configuration><packageSources><clear/></packageSources></configuration>")

        def project(name, reference):
            folder = self.root / name
            folder.mkdir()
            file = folder / f"{name}.csproj"
            file.write_text(f"""<Project Sdk="Microsoft.NET.Sdk">
                <PropertyGroup><TargetFramework>net{sdk}.0</TargetFramework>
                <Version>1.0.0</Version><NuGetAudit>false</NuGetAudit></PropertyGroup>
                <ItemGroup>{reference}</ItemGroup></Project>""")
            (folder / "Sample.cs").write_text(f"namespace {name}; public class Sample {{}}")
            return file

        core = project("Pod.Core", "")
        wrapper = project("Pod.Wrapper", '<ProjectReference Include="../Pod.Core/Pod.Core.csproj"/>')
        for package in (core, wrapper):
            self.run_tool("dotnet", "pack", package, "-o", self.root / "archives", env=env)
        files = {p.name: p.read_bytes() for p in (self.root / "archives").glob("*.nupkg")}
        self.assertEqual(len(files), 2)
        base = self.distribute("nuget", files)
        config.write_text(f"""<configuration><packageSources><clear/>
            <add key="fixture" value="{base}index.json" allowInsecureConnections="true"/>
            </packageSources></configuration>""")
        consumer = project("Consumer", '<PackageReference Include="Pod.Wrapper" Version="1.0.0"/>')
        self.run_tool("dotnet", "restore", consumer, "--configfile", config, env=env)
        assets = json.loads((consumer.parent / "obj/project.assets.json").read_text())
        for name in ("Pod.Core", "Pod.Wrapper"):
            self.assertIn(f"{name}/1.0.0", assets["libraries"])
            archive = f"{name}.1.0.0.nupkg"
            cached = self.root / "packages" / name.lower() / "1.0.0" / archive.lower()
            self.assertEqual(cached.read_bytes(), files[archive])
        status, _, body = self.request("GET", "/nuget/registration/pod.wrapper/index.json")
        self.assertEqual(status, 200)
        metadata = json.loads(body)["items"][0]["items"][0]["catalogEntry"]
        self.assertEqual(metadata["dependencyGroups"][0]["dependencies"][0]["id"], "Pod.Core")


if __name__ == "__main__":
    registry.main(Nuget)
