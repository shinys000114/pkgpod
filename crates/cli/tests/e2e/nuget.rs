// SPDX-License-Identifier: AGPL-3.0-only

//! NuGet feeds, with dotnet.

use std::path::Path;

use pkgpod_deb::testutil::have;
use serde_json::{Value, json};

use crate::common::*;
use crate::formats::{answered, repo_token, repos, succeeded, token, write_files, zip_of};

const DOTNET_IMAGE: &str = "mcr.microsoft.com/dotnet/sdk:10.0";

const SYMBOLS: &str = "<packageTypes><packageType name=\"SymbolsPackage\" /></packageTypes>";

/// A package zipped by hand in `dir`: `id` `version`'s .nuspec at the top
/// (authors t and u, `description`, `more` in its metadata), and a file
/// with `text`, which makes the content differ.
fn nupkg(
    dir: &Path,
    id: &str,
    version: &str,
    description: &str,
    more: &str,
    text: &str,
) -> Vec<u8> {
    let nuspec = format!(
        "<?xml version=\"1.0\"?><package><metadata><id>{id}</id><version>{version}</version>\
         <authors>t, u</authors><description>{description}</description>{more}</metadata></package>"
    );
    write_files(
        dir,
        &[(&format!("{id}.nuspec"), &nuspec), ("readme.txt", text)],
    );
    zip_of(dir, &["."])
}

/// A push of `data` to `path` with `key`, a header (its name, its value)
/// that says who pushes: the status and the text.
fn push(s: &Server, path: &str, key: (&str, &str), data: Vec<u8>) -> (u16, String) {
    let part = reqwest::blocking::multipart::Part::bytes(data).file_name("p.nupkg");
    let form = reqwest::blocking::multipart::Form::new().part("package", part);
    let r = reqwest::blocking::Client::new().put(s.url(path));
    let r = r.header(key.0, key.1).multipart(form).send().unwrap();
    (r.status().as_u16(), r.text().unwrap())
}

/// The Authorization of the token as Basic credentials (user "token").
fn basic(tok: &str) -> String {
    format!("Basic {}", b64(format!("token:{tok}").as_bytes()))
}

/// The server's own failures are told in words that name nothing of
/// the server: a push and an unlisting the database does not record
/// answer 500 "internal error".
#[test]
fn nuget_error_bodies_name_no_path() {
    if !have("zip") {
        return;
    }
    let s = Server::start();
    let tok = repo_token(&s, "feed --format nuget");
    let key = basic(&tok);
    let work = s.dir.path().join("nugetfail");
    let push = |v: &str| {
        let data = nupkg(&work.join(v), "Hello.Fail", v, "test", "", v);
        push(&s, "/feed/api/v2/package", ("authorization", &key), data)
    };
    answered(201, push("1.0.0"));
    no_versions(&s);
    let failed = (500, "internal error".to_string());
    assert_eq!(push("1.1.0"), failed);
    let r = reqwest::blocking::Client::new()
        .delete(s.url("/feed/api/v2/package/Hello.Fail/1.0.0"))
        .header("authorization", &key)
        .send()
        .unwrap();
    assert_eq!((r.status().as_u16(), r.text().unwrap()), failed);
}

#[test]
fn nuget_with_dotnet() {
    if images_here(&[DOTNET_IMAGE]).is_empty() {
        return;
    }
    let s = Server::start();
    let tok = repo_token(&s, "feed --format nuget");
    let base = s.url("/feed/");
    let work = s.dir.path().join("nugetwork");
    let config = |at: &str| {
        let config = format!(
            "<configuration>\n  <packageSources>\n    <clear />\n    \
             <add key=\"pk\" value=\"{base}{at}index.json\" allowInsecureConnections=\"true\" />\n  \
             </packageSources>\n  <packageSourceCredentials>\n    <pk>\n      \
             <add key=\"Username\" value=\"token\" />\n      <add key=\"ClearTextPassword\" value=\"{tok}\" />\n    \
             </pk>\n  </packageSourceCredentials>\n</configuration>\n"
        );
        write_files(&work, &[("nuget.config", &config)]);
    };
    config("");
    write_files(
        &work,
        &[(
            "hello/Hello.Pk.csproj",
            "<Project Sdk=\"Microsoft.NET.Sdk\">\n  <PropertyGroup>\n    <TargetFramework>net10.0</TargetFramework>\n    \
             <PackageId>Hello.Pk</PackageId>\n    <Authors>t</Authors>\n    <Description>test</Description>\n  \
             </PropertyGroup>\n</Project>\n",
        )],
    );
    let dotnet = "export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1; cd /work";
    let pack_push = |version: &str| {
        let greet = format!(
            "namespace Hello.Pk;\npublic static class Greet {{ public static string Hi() => \"hello-pk {version}\"; }}\n"
        );
        write_files(&work, &[("hello/Greet.cs", &greet)]);
        let script = format!(
            "{dotnet}; set -e; dotnet pack hello -c Release -p:Version={version} \\
             -p:IncludeSymbols=true -p:SymbolPackageFormat=snupkg -o out >/dev/null; \
             dotnet nuget push out/Hello.Pk.{version}.nupkg -s pk -k {tok}"
        );
        docker_sh_in(DOTNET_IMAGE, Some(&work), &script)
    };
    let (ok, out) = pack_push("1.0.0");
    // The symbols go along, to SymbolPackagePublish.
    let symbols = out.contains("Hello.Pk.1.0.0.snupkg") && !out.contains("warn");
    assert!(ok && symbols, "{out}");
    s.cli(&["label", "set", "feed", "first"]).unwrap();
    succeeded(pack_push("1.1.0"));
    // A version is pushed once.
    let (ok, out) = pack_push("1.0.0");
    assert!(!ok && out.contains("409"), "{out}");
    // An app that uses it, restored from the feed (or a label's).
    let run = |version: &str, at: &str| {
        config(at);
        let csproj = format!(
            "<Project Sdk=\"Microsoft.NET.Sdk\">\n  <PropertyGroup>\n    <OutputType>Exe</OutputType>\n    \
             <TargetFramework>net10.0</TargetFramework>\n  </PropertyGroup>\n  <ItemGroup>\n    \
             <PackageReference Include=\"Hello.Pk\" Version=\"[{version}]\" />\n  </ItemGroup>\n</Project>\n"
        );
        let main = "System.Console.WriteLine(Hello.Pk.Greet.Hi());\n";
        write_files(
            &work,
            &[("app/App.csproj", &csproj), ("app/Program.cs", main)],
        );
        let script = format!("{dotnet}; dotnet run --project app");
        docker_sh_in(DOTNET_IMAGE, Some(&work), &script)
    };
    let (ok, out) = run("1.1.0", "");
    assert!(ok && out.contains("hello-pk 1.1.0"), "{out}");
    let (ok, out) = run("1.0.0", "@first/");
    assert!(ok && out.contains("hello-pk 1.0.0"), "{out}");
    let (ok, _) = run("1.1.0", "@first/");
    assert!(!ok, "the label has no 1.1.0");
    // Deleting unlists: out of search, still there for builds naming it.
    config("");
    let delete =
        format!("{dotnet}; dotnet nuget delete Hello.Pk 1.1.0 -s pk -k {tok} --non-interactive");
    succeeded(docker_sh_in(DOTNET_IMAGE, Some(&work), &delete));
    let (_, found) = get(&format!("{base}query?q=hello"), Some(("token", &tok)));
    let found: Value = serde_json::from_str(&found).unwrap();
    assert_eq!(found["data"][0]["version"], "1.0.0", "{found}");
    let (ok, out) = run("1.1.0", "");
    assert!(ok && out.contains("hello-pk 1.1.0"), "{out}");
}

/// Symbols are pushed once: the same again make no new version, other
/// symbols for that version are refused and the first stay; symbols
/// pushed before their package are not found (404), not a bad request.
/// The leaves registrations and search point at are there; search lists
/// a package's authors one by one; a package whose description names
/// SymbolsPackage is a package.
#[test]
fn nuget_symbols_once_and_registration_leaves() {
    if !have("zip") {
        return;
    }
    let s = Server::start();
    let tok = repo_token(&s, "feed --format nuget");
    let key = basic(&tok);
    let work = s.dir.path().join("nuget");
    let push = |what: &str, data| {
        push(
            &s,
            &format!("/feed/api/v2/{what}"),
            ("authorization", &key),
            data,
        )
    };
    let sym =
        |dir: &str, text: &str| nupkg(&work.join(dir), "Hello.Sym", "1.0.0", "test", SYMBOLS, text);
    let (st, out) = push(
        "package",
        nupkg(&work.join("pkg"), "Hello.Sym", "1.0.0", "test", "", "a"),
    );
    assert_eq!(st, 201, "{out}");
    let symbols = sym("sym", "b");
    answered(201, push("symbolpackage", symbols.clone()));
    let versions = || s.json(&["versions", "feed"]).as_array().unwrap().len();
    let n = versions();
    // The same symbols again make no new version.
    let (st, out) = push("symbolpackage", symbols);
    assert!(st == 202 && out.contains("already there"), "{st} {out}");
    assert_eq!(versions(), n);
    // Other symbols for that version are refused; the first stay.
    answered(409, push("symbolpackage", sym("sym2", "c")));
    assert_eq!(versions(), n);

    let says = "says SymbolsPackage";
    let pkg = nupkg(&work.join("Hello.Pk"), "Hello.Pk", "1.0", says, "", "");
    let (st, out) = push("package", pkg);
    assert_eq!(st, 201, "{out}");
    let read = |url: &str| {
        let (st, body) = get(url, Some(("token", &tok)));
        (st, serde_json::from_str(&body).unwrap_or(Value::Null))
    };
    let (st, index) = read(&s.url("/feed/registration/hello.pk/index.json"));
    assert_eq!(st, 200);
    let leaf = index["items"][0]["items"][0]["@id"].as_str().unwrap();
    assert!(
        leaf.ends_with("/feed/registration/hello.pk/1.0.0.json"),
        "{leaf}"
    );
    let (st, doc) = read(leaf);
    assert_eq!(st, 200, "{leaf}");
    assert_eq!(
        (&doc["@id"], &doc["catalogEntry"]["version"]),
        (&json!(leaf), &json!("1.0.0"))
    );
    let content = doc["packageContent"].as_str().unwrap();
    assert!(
        content.ends_with("/hello.pk/1.0.0/hello.pk.1.0.0.nupkg"),
        "{doc}"
    );
    let (st, found) = read(&s.url("/feed/query?q=hello"));
    assert_eq!(st, 200);
    let hello = found["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"] == "Hello.Pk");
    let hello = hello.unwrap_or_else(|| panic!("{found}"));
    assert_eq!(hello["authors"], json!(["t", "u"]), "{found}");
    let leaf = hello["versions"][0]["@id"].as_str().unwrap();
    assert_eq!(read(leaf).0, 200, "{leaf}");
    assert_eq!(
        read(&s.url("/feed/registration/hello.pk/2.0.0.json")).0,
        404
    );
    let other = nupkg(&work.join("Other.Pk"), "Other.Pk", "1.0", "x", SYMBOLS, "");
    let (st, out) = push("symbolpackage", other);
    let before = out.contains("push the package before its symbols");
    assert!(st == 404 && before, "{st} {out}");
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
    repos(
        &s,
        &[
            "feed --format nuget",
            "open --format nuget -s visibility=public",
        ],
    );
    let tok = token(&s, "ci", "feed,open", false);
    let c = reqwest::blocking::Client::new();
    // The status, Cache-Control and the names Vary gives (on any of
    // its lines), as the server answers a GET of `path`.
    let ask = |path: &str, key: Option<&str>| {
        let mut r = c.get(s.url(path));
        if let Some(k) = key {
            r = r.header("X-NuGet-ApiKey", k);
        }
        let r = r.send().unwrap();
        let cache = r.headers().get("cache-control");
        let cache = cache.map(|v| v.to_str().unwrap().to_string());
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
    let both = vec!["authorization".to_string(), "x-nuget-apikey".to_string()];
    let keyed = (200, private, both);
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
    repos(
        &s,
        &[
            "feed --format nuget",
            "open --format nuget -s visibility=public",
        ],
    );
    let write = token(&s, "ci", "feed", true);
    let read = token(&s, "ro", "feed", false);
    let elsewhere = token(&s, "other", "open", false);
    // Hello.Key 1.0.0, zipped by hand, pushed with the key; labelled.
    let nupkg = nupkg(
        &s.dir.path().join("nugetkey"),
        "Hello.Key",
        "1.0.0",
        "test",
        "",
        "",
    );
    let push = |path: &str, key: &str| push(&s, path, ("x-nuget-apikey", key), nupkg.clone());
    let get = |path: &str, key: Option<&str>| {
        let mut r = reqwest::blocking::Client::new().get(s.url(path));
        if let Some(k) = key {
            r = r.header("x-nuget-apikey", k);
        }
        let r = r.send().unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    answered(201, push("/feed/api/v2/package", &write));
    s.cli(&["label", "set", "feed", "first"]).unwrap();

    // The label with the key alone: its own feed.
    let (st, index) = get("/feed/@first/index.json", Some(&read));
    assert_eq!(st, 200, "{index}");
    let flat = s.url("/feed/@first/v3-flatcontainer/");
    assert!(index.contains(&flat), "{index}");
    let (st, out) = get(
        "/feed/@first/v3-flatcontainer/hello.key/index.json",
        Some(&read),
    );
    assert_eq!(st, 200, "{out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["versions"], json!(["1.0.0"]), "{out}");
    // A push there: the label is read-only, to whoever's key takes it.
    let read_only = (405, "a labelled version is read-only".to_string());
    for key in [&write, &read] {
        assert_eq!(push("/feed/@first/api/v2/package", key), read_only);
    }
    // No key: asked for one; one that may not read the feed: the
    // server's 404, as of a path no repository holds.
    let at = "/feed/@first/index.json";
    assert_eq!(get(at, None), (401, "authentication required".to_string()));
    assert_eq!(get(at, Some(&elsewhere)), (404, "Not Found".to_string()));

    // The feed's address: the key's caller.
    let (st, note) = get("/feed/", Some(&read));
    assert!(
        st == 200 && note.starts_with("feed: a NuGet feed."),
        "{st} {note}"
    );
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
        let refused = (403, "the API key is not valid".to_string());
        assert_eq!(get(path, Some("no-such-key")), refused, "{path}");
    }
}
