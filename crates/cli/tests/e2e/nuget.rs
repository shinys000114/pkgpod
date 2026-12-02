// SPDX-License-Identifier: AGPL-3.0-only

//! NuGet feeds, with dotnet.

use std::process::Command;

use pkgpod_deb::testutil::have;
use serde_json::{Value, json};

use crate::common::*;

const DOTNET_IMAGE: &str = "mcr.microsoft.com/dotnet/sdk:10.0";

#[test]
fn nuget_with_dotnet() {
    if images_here(&[DOTNET_IMAGE]).is_empty() {
        return;
    }
    let s = Server::start();
    s.cli(&["repo", "create", "feed", "-f", "nuget"]).unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "feed", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let base = s.url("/feed/");
    let work = s.dir.path().join("nugetwork");
    std::fs::create_dir_all(work.join("hello")).unwrap();
    std::fs::create_dir_all(work.join("app")).unwrap();
    let config = |at: &str| {
        format!(
            "<configuration>\n  <packageSources>\n    <clear />\n    \
             <add key=\"pk\" value=\"{base}{at}index.json\" allowInsecureConnections=\"true\" />\n  \
             </packageSources>\n  <packageSourceCredentials>\n    <pk>\n      \
             <add key=\"Username\" value=\"token\" />\n      <add key=\"ClearTextPassword\" value=\"{tok}\" />\n    \
             </pk>\n  </packageSourceCredentials>\n</configuration>\n"
        )
    };
    std::fs::write(work.join("nuget.config"), config("")).unwrap();
    std::fs::write(
        work.join("hello/Hello.Pk.csproj"),
        "<Project Sdk=\"Microsoft.NET.Sdk\">\n  <PropertyGroup>\n    <TargetFramework>net10.0</TargetFramework>\n    \
         <PackageId>Hello.Pk</PackageId>\n    <Authors>t</Authors>\n    <Description>test</Description>\n  \
         </PropertyGroup>\n</Project>\n",
    )
    .unwrap();
    let dotnet = "export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1; cd /work";
    let pack_push = |version: &str| {
        std::fs::write(
            work.join("hello/Greet.cs"),
            format!("namespace Hello.Pk;\npublic static class Greet {{ public static string Hi() => \"hello-pk {version}\"; }}\n"),
        )
        .unwrap();
        docker_sh_in(
            DOTNET_IMAGE,
            Some(&work),
            &format!(
                "{dotnet}; set -e; dotnet pack hello -c Release -p:Version={version} \\
                 -p:IncludeSymbols=true -p:SymbolPackageFormat=snupkg -o out >/dev/null; \
                 dotnet nuget push out/Hello.Pk.{version}.nupkg -s pk -k {tok}"
            ),
        )
    };
    let (ok, out) = pack_push("1.0.0");
    // The symbols go along, to SymbolPackagePublish.
    assert!(
        ok && out.contains("Hello.Pk.1.0.0.snupkg") && !out.contains("warn"),
        "{out}"
    );
    s.cli(&["label", "feed", "first"]).unwrap();
    let (ok, out) = pack_push("1.1.0");
    assert!(ok, "{out}");
    // A version is pushed once.
    let (ok, out) = pack_push("1.0.0");
    assert!(!ok && out.contains("409"), "{out}");
    // An app that uses it, restored from the feed (or a label's).
    let run = |version: &str, at: &str| {
        std::fs::write(work.join("nuget.config"), config(at)).unwrap();
        std::fs::write(
            work.join("app/App.csproj"),
            format!(
                "<Project Sdk=\"Microsoft.NET.Sdk\">\n  <PropertyGroup>\n    <OutputType>Exe</OutputType>\n    \
                 <TargetFramework>net10.0</TargetFramework>\n  </PropertyGroup>\n  <ItemGroup>\n    \
                 <PackageReference Include=\"Hello.Pk\" Version=\"[{version}]\" />\n  </ItemGroup>\n</Project>\n"
            ),
        )
        .unwrap();
        std::fs::write(
            work.join("app/Program.cs"),
            "System.Console.WriteLine(Hello.Pk.Greet.Hi());\n",
        )
        .unwrap();
        docker_sh_in(
            DOTNET_IMAGE,
            Some(&work),
            &format!("{dotnet}; dotnet run --project app"),
        )
    };
    let (ok, out) = run("1.1.0", "");
    assert!(ok && out.contains("hello-pk 1.1.0"), "{out}");
    let (ok, out) = run("1.0.0", "@first/");
    assert!(ok && out.contains("hello-pk 1.0.0"), "{out}");
    let (ok, _) = run("1.1.0", "@first/");
    assert!(!ok, "the label has no 1.1.0");
    // Deleting unlists: out of search, still there for builds naming it.
    std::fs::write(work.join("nuget.config"), config("")).unwrap();
    let (ok, out) = docker_sh_in(
        DOTNET_IMAGE,
        Some(&work),
        &format!("{dotnet}; dotnet nuget delete Hello.Pk 1.1.0 -s pk -k {tok} --non-interactive"),
    );
    assert!(ok, "{out}");
    let found: Value = reqwest::blocking::Client::new()
        .get(format!("{base}query?q=hello"))
        .basic_auth("token", Some(&tok))
        .send()
        .unwrap()
        .json()
        .unwrap();
    assert_eq!(found["data"][0]["version"], "1.0.0", "{found}");
    let (ok, out) = run("1.1.0", "");
    assert!(ok && out.contains("hello-pk 1.1.0"), "{out}");
}

#[test]
fn nuget_symbols_are_pushed_once() {
    if !have("zip") {
        return;
    }
    let s = Server::start();
    s.cli(&["repo", "create", "feed", "-f", "nuget"]).unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "feed", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let work = s.dir.path().join("nugetsym");
    // A package or a symbol package zipped by hand: its .nuspec at the
    // top, and a file that makes the content differ.
    let make = |dir: &str, symbols: bool, text: &str| {
        let d = work.join(dir);
        std::fs::create_dir_all(&d).unwrap();
        let kind = if symbols {
            "<packageTypes><packageType name=\"SymbolsPackage\" /></packageTypes>"
        } else {
            ""
        };
        std::fs::write(
            d.join("Hello.Sym.nuspec"),
            format!(
                "<?xml version=\"1.0\"?><package><metadata><id>Hello.Sym</id><version>1.0.0</version>\
                 <authors>t</authors><description>test</description>{kind}</metadata></package>"
            ),
        )
        .unwrap();
        std::fs::write(d.join("readme.txt"), text).unwrap();
        let out = work.join(format!("{dir}.zip"));
        let ok = Command::new("zip")
            .arg("-qr")
            .arg(&out)
            .arg(".")
            .current_dir(&d)
            .status()
            .unwrap();
        assert!(ok.success());
        std::fs::read(out).unwrap()
    };
    let c = reqwest::blocking::Client::new();
    let push = |what: &str, data: Vec<u8>| {
        let form = reqwest::blocking::multipart::Form::new().part(
            "package",
            reqwest::blocking::multipart::Part::bytes(data).file_name("p.nupkg"),
        );
        let r = c
            .put(s.url(&format!("/feed/api/v2/{what}")))
            .basic_auth("token", Some(&tok))
            .multipart(form)
            .send()
            .unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    let (st, out) = push("package", make("pkg", false, "a"));
    assert_eq!(st, 201, "{out}");
    let sym = make("sym", true, "b");
    let (st, out) = push("symbolpackage", sym.clone());
    assert_eq!(st, 201, "{out}");
    let versions = || s.json(&["versions", "feed"]).as_array().unwrap().len();
    let n = versions();
    // The same symbols again make no new version.
    let (st, out) = push("symbolpackage", sym);
    assert_eq!(st, 202, "{out}");
    assert!(out.contains("already there"), "{out}");
    assert_eq!(versions(), n);
    // Other symbols for that version are refused; the first stay.
    let (st, out) = push("symbolpackage", make("sym2", true, "c"));
    assert_eq!(st, 409, "{out}");
    assert_eq!(versions(), n);
}

/// The leaves registrations and search point at are there; search
/// lists a package's authors one by one; a package whose description
/// names SymbolsPackage is a package; symbols pushed before their
/// package are not found (404), not a bad request.
#[test]
fn nuget_bug_registration_leaves_authors_and_symbols() {
    if !have("zip") {
        return;
    }
    let s = Server::start();
    s.cli(&["repo", "create", "feed", "-f", "nuget"]).unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "feed", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let work = s.dir.path().join("nugetbug");
    let make = |id: &str, kind: &str, description: &str| {
        let d = work.join(id);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(
            d.join(format!("{id}.nuspec")),
            format!(
                "<?xml version=\"1.0\"?><package><metadata><id>{id}</id><version>1.0</version>\
                 <authors>t, u</authors><description>{description}</description>{kind}\
                 </metadata></package>"
            ),
        )
        .unwrap();
        let out = work.join(format!("{id}.zip"));
        let ok = Command::new("zip")
            .arg("-qr")
            .arg(&out)
            .arg(".")
            .current_dir(&d)
            .status()
            .unwrap();
        assert!(ok.success());
        std::fs::read(out).unwrap()
    };
    let c = reqwest::blocking::Client::new();
    let push = |what: &str, data: Vec<u8>| {
        let form = reqwest::blocking::multipart::Form::new().part(
            "package",
            reqwest::blocking::multipart::Part::bytes(data).file_name("p.nupkg"),
        );
        let r = c
            .put(s.url(&format!("/feed/api/v2/{what}")))
            .basic_auth("token", Some(&tok))
            .multipart(form)
            .send()
            .unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    let read = |url: &str| {
        let r = c.get(url).basic_auth("token", Some(&tok)).send().unwrap();
        let st = r.status().as_u16();
        (st, r.json::<Value>().unwrap_or(Value::Null))
    };
    let (st, out) = push("package", make("Hello.Pk", "", "says SymbolsPackage"));
    assert_eq!(st, 201, "{out}");
    let (st, index) = read(&s.url("/feed/registration/hello.pk/index.json"));
    assert_eq!(st, 200);
    let leaf = index["items"][0]["items"][0]["@id"].as_str().unwrap();
    assert!(
        leaf.ends_with("/feed/registration/hello.pk/1.0.0.json"),
        "{leaf}"
    );
    let (st, doc) = read(leaf);
    assert_eq!(st, 200, "{leaf}");
    assert_eq!(doc["@id"], leaf);
    assert_eq!(doc["catalogEntry"]["version"], "1.0.0");
    assert!(
        doc["packageContent"]
            .as_str()
            .unwrap()
            .ends_with("/hello.pk/1.0.0/hello.pk.1.0.0.nupkg"),
        "{doc}"
    );
    let (st, found) = read(&s.url("/feed/query?q=hello"));
    assert_eq!(st, 200);
    assert_eq!(found["data"][0]["authors"], json!(["t", "u"]));
    let leaf = found["data"][0]["versions"][0]["@id"].as_str().unwrap();
    assert_eq!(read(leaf).0, 200, "{leaf}");
    assert_eq!(
        read(&s.url("/feed/registration/hello.pk/2.0.0.json")).0,
        404
    );
    let symbols = "<packageTypes><packageType name=\"SymbolsPackage\" /></packageTypes>";
    let (st, out) = push("symbolpackage", make("Other.Pk", symbols, "x"));
    assert_eq!(st, 404, "{out}");
    assert!(out.contains("push the package before its symbols"), "{out}");
}

/// A token sent as NuGet's API key (X-NuGet-ApiKey, which a client may
/// send with every request) makes the answer the key holder's, as one
/// to Authorization is: a cache in between keeps it for no one else,
/// and the client's own cache asks again for another key. A private
/// feed's answer and a public one's alike; the public one's answer to
/// no one in particular stays everyone's.
#[test]
fn nuget_key_cache_keeps_a_key_holders_answer_private() {
    let s = Server::start();
    s.cli(&["repo", "create", "feed", "-f", "nuget"]).unwrap();
    s.cli(&[
        "repo",
        "create",
        "open",
        "-f",
        "nuget",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "feed,open"])
        .unwrap()
        .trim()
        .to_string();
    let c = reqwest::blocking::Client::new();
    // The status, Cache-Control and the names Vary gives (on any of
    // its lines), as the server answers a GET of `path`.
    let ask = |path: &str, key: Option<&str>| {
        let mut r = c.get(s.url(path));
        if let Some(k) = key {
            r = r.header("X-NuGet-ApiKey", k);
        }
        let r = r.send().unwrap();
        let cache = r
            .headers()
            .get("cache-control")
            .map(|v| v.to_str().unwrap().to_string());
        let mut vary: Vec<String> = r
            .headers()
            .get_all("vary")
            .iter()
            .flat_map(|v| v.to_str().unwrap().split(','))
            .map(|n| n.trim().to_ascii_lowercase())
            .collect();
        vary.sort();
        (r.status().as_u16(), cache, vary)
    };
    let private = Some("private, no-cache".to_string());
    let keyed = (
        200,
        private,
        vec!["authorization".to_string(), "x-nuget-apikey".to_string()],
    );
    for path in [
        "/feed/index.json",
        "/feed/query?q=hello",
        "/open/index.json",
        "/open/query?q=hello",
    ] {
        assert_eq!(ask(path, Some(&tok)), keyed, "{path} with the key");
    }
    let shared = (200, Some("no-cache".to_string()), Vec::new());
    for path in ["/open/index.json", "/open/query?q=hello"] {
        assert_eq!(ask(path, None), shared, "{path} without a key");
    }
}

/// NuGet's key (X-NuGet-ApiKey), which dotnet sends alone in place of
/// credentials, is who asks at every route of a feed, read before the
/// label is taken: a key that may read a private feed reads its label,
/// as the same token sent as a password does, and is told a push there
/// is to a read-only version; the feed's address answers the key's
/// caller (its note, or a 404 to one without a role there); a key that
/// is no one's is refused 403 there as at the feed's other routes.
#[test]
fn nuget_key_label_is_taken_with_the_key_s_role() {
    if !have("zip") {
        return;
    }
    let s = Server::start();
    s.cli(&["repo", "create", "feed", "-f", "nuget"]).unwrap();
    s.cli(&[
        "repo",
        "create",
        "open",
        "-f",
        "nuget",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let token = |name: &str, repo: &str, write: bool| {
        let mut args = vec!["token", "create", name, "--repos", repo];
        if write {
            args.push("--write");
        }
        s.cli(&args).unwrap().trim().to_string()
    };
    let write = token("ci", "feed", true);
    let read = token("ro", "feed", false);
    let elsewhere = token("other", "open", false);
    // Hello.Key 1.0.0, zipped by hand, pushed with the key; labelled.
    let d = s.dir.path().join("nugetkey");
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(
        d.join("Hello.Key.nuspec"),
        "<?xml version=\"1.0\"?><package><metadata><id>Hello.Key</id><version>1.0.0</version>\
         <authors>t</authors><description>test</description></metadata></package>",
    )
    .unwrap();
    let zip = s.dir.path().join("hello.key.zip");
    let ok = Command::new("zip")
        .arg("-qr")
        .arg(&zip)
        .arg(".")
        .current_dir(&d)
        .status()
        .unwrap();
    assert!(ok.success());
    let nupkg = std::fs::read(zip).unwrap();
    let c = reqwest::blocking::Client::new();
    let push = |path: &str, key: &str| {
        let form = reqwest::blocking::multipart::Form::new().part(
            "package",
            reqwest::blocking::multipart::Part::bytes(nupkg.clone()).file_name("p.nupkg"),
        );
        let r = c
            .put(s.url(path))
            .header("x-nuget-apikey", key)
            .multipart(form)
            .send()
            .unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    let get = |path: &str, key: Option<&str>| {
        let mut r = c.get(s.url(path));
        if let Some(k) = key {
            r = r.header("x-nuget-apikey", k);
        }
        let r = r.send().unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    let (st, out) = push("/feed/api/v2/package", &write);
    assert_eq!(st, 201, "{out}");
    s.cli(&["label", "feed", "first"]).unwrap();

    // The label with the key alone: its own feed.
    let (st, index) = get("/feed/@first/index.json", Some(&read));
    assert_eq!(st, 200, "{index}");
    assert!(
        index.contains(&s.url("/feed/@first/v3-flatcontainer/")),
        "{index}"
    );
    let (st, out) = get(
        "/feed/@first/v3-flatcontainer/hello.key/index.json",
        Some(&read),
    );
    assert_eq!(st, 200, "{out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["versions"], json!(["1.0.0"]), "{out}");
    // A push there: the label is read-only, to whoever's key takes it.
    for key in [&write, &read] {
        assert_eq!(
            push("/feed/@first/api/v2/package", key),
            (405, "a labelled version is read-only".to_string())
        );
    }
    // No key, or one that may not read the feed: as before.
    assert_eq!(
        get("/feed/@first/index.json", None),
        (401, "authentication required".to_string())
    );
    assert_eq!(
        get("/feed/@first/index.json", Some(&elsewhere)),
        (404, "not found".to_string())
    );

    // The feed's address: the key's caller.
    let (st, note) = get("/feed/", Some(&read));
    assert_eq!(st, 200, "{note}");
    assert!(note.starts_with("feed: a NuGet feed."), "{note}");
    assert_eq!(
        get("/feed/", Some(&elsewhere)),
        (404, "Not Found".to_string())
    );
    assert_eq!(get("/feed/", None).0, 401);
    // A key that is no one's: refused, at the address too.
    for path in [
        "/feed/",
        "/open/",
        "/feed/index.json",
        "/open/index.json",
        "/feed/@first/index.json",
    ] {
        assert_eq!(
            get(path, Some("no-such-key")),
            (403, "the API key is not valid".to_string()),
            "{path}"
        );
    }
}
