// SPDX-License-Identifier: AGPL-3.0-only

//! Maven repositories: hosted, proxies and groups, with mvn.

use std::path::Path;
use std::process::Command;

use crate::common::*;
use crate::formats::{outcome, repo, repo_token, repos, succeeded, token};

const MAVEN_IMAGE: &str = "maven:3.9-eclipse-temurin-21";

/// Runs mvn's `script` in the Maven image with `work` at /work. Plugins
/// from Maven Central are kept between runs in the volume pkgpod-e2e-m2,
/// in a local repository for each test (/m2/<test>): Maven does not lock
/// one against other processes, and the tests run at once. What the
/// tests deploy has a group of its own each run, so nothing kept there
/// stands in for the server.
fn mvn_sh(work: &Path, script: &str) -> (bool, String) {
    let uid = rustix::process::getuid().as_raw();
    let gid = rustix::process::getgid().as_raw();
    let mut c = Command::new("docker");
    c.args(["run", "--rm", "--network", "host", "--entrypoint", "sh"])
        .arg("-v")
        .arg(format!("{}:/work", work.display()))
        .args(["-v", "pkgpod-e2e-m2:/m2", "-w", "/work", MAVEN_IMAGE, "-c"])
        .arg(format!(
            "{script}; s=$?; chown -R {uid}:{gid} /work; exit $s"
        ));
    outcome(c.output().unwrap())
}

/// mvn, quiet, with /work/settings.xml and the local repository
/// /m2/`local`, keeping what it fetched apart by the repository it came
/// from (so one repository's artifacts do not stand in for another's).
fn mvn(local: &str) -> String {
    format!(
        "mvn -B -q -s /work/settings.xml -Dmaven.repo.local=/m2/{local} -Dmaven.test.skip=true \
         -Daether.enhancedLocalRepository.split=true \
         -Daether.enhancedLocalRepository.splitRemoteRepository=true"
    )
}

/// A group id of its own for this run.
fn group_id(prefix: &str) -> String {
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    format!("org.example.{prefix}{}", t.unwrap().as_nanos())
}

/// settings.xml with `servers` (id, token) as token's credentials.
fn settings(work: &Path, servers: &[(&str, &str)]) {
    let servers: String = servers
        .iter()
        .map(|(id, t)| {
            format!(
                "<server><id>{id}</id><username>token</username><password>{t}</password></server>"
            )
        })
        .collect();
    std::fs::create_dir_all(work).unwrap();
    let xml = format!("<settings><servers>{servers}</servers></settings>\n");
    std::fs::write(work.join("settings.xml"), xml).unwrap();
}

/// A project in `dir` of `gav` (group:artifact:version) with one class,
/// `body` (the word after `class` names it), and `extra` in its pom.
fn project(dir: &Path, gav: &str, body: &str, extra: &str) {
    let [g, a, v]: [&str; 3] = gav.split(':').collect::<Vec<_>>().try_into().unwrap();
    std::fs::create_dir_all(dir.join("src/main/java/demo")).unwrap();
    std::fs::write(
        dir.join("pom.xml"),
        format!(
            "<project xmlns=\"http://maven.apache.org/POM/4.0.0\">\n<modelVersion>4.0.0</modelVersion>\n\
             <groupId>{g}</groupId><artifactId>{a}</artifactId><version>{v}</version>\n\
             <properties><maven.compiler.release>17</maven.compiler.release>\
             <project.build.sourceEncoding>UTF-8</project.build.sourceEncoding></properties>\n{extra}\n</project>\n"
        ),
    )
    .unwrap();
    let class = body.split_whitespace().skip_while(|w| *w != "class").nth(1);
    let java = dir.join(format!("src/main/java/demo/{}.java", class.unwrap()));
    std::fs::write(java, body).unwrap();
}

/// A pom's `<repositories>` of `id` at `url`, and `deps` of `group`
/// (artifact, version).
fn depends(id: &str, url: &str, group: &str, deps: &[(&str, &str)]) -> String {
    let deps: String = deps
        .iter()
        .map(|(a, v)| format!("<dependency><groupId>{group}</groupId><artifactId>{a}</artifactId><version>{v}</version></dependency>"))
        .collect();
    format!(
        "<repositories><repository><id>{id}</id><url>{url}</url><snapshots><enabled>true</enabled></snapshots>\
         </repository></repositories><dependencies>{deps}</dependencies>"
    )
}

/// A Maven group does not ask a proxy member's upstream for an
/// artifact the proxy excludes (`groupId:artifactId`).
#[test]
fn maven_group_keeps_its_proxy_member_s_exclude() {
    let s = Server::start();
    let meta =
        b"<metadata><groupId>org.example</groupId><artifactId>public-tool</artifactId></metadata>";
    let path = "/org/example/public-tool/maven-metadata.xml";
    let (port, log) = stub_upstream_log(0, vec![(path.into(), meta.to_vec())]);
    let up = format!("upstream=http://127.0.0.1:{port}/ -s exclude=org.example:secret-tool");
    let spec = format!("mp -f maven -k proxy -s {up} -s visibility=public");
    repos(
        &s,
        &[
            &spec,
            "mg -f maven -k group -s members=mp -s visibility=public",
        ],
    );
    for (p, want) in [
        ("/mg/org/example/public-tool/maven-metadata.xml", 200),
        ("/mg/org/example/secret-tool/maven-metadata.xml", 404),
        ("/mg/org/example/secret-tool/1.0/secret-tool-1.0.jar", 404),
    ] {
        assert_eq!(get(&s.url(p), None).0, want, "{p}");
    }
    let asked = log.lock().unwrap().clone();
    assert!(asked.iter().any(|p| p.contains("public-tool")), "{asked:?}");
    let secret = asked.iter().any(|p| p.contains("secret-tool"));
    assert!(!secret, "{asked:?}");
}

/// A group of Maven repositories with mvn: each artifact from the first
/// member that has it, the metadata the first member's.
#[test]
fn group_of_maven_repositories() {
    if images_here(&[MAVEN_IMAGE]).is_empty() {
        return;
    }
    let s = Server::start();
    repos(
        &s,
        &[
            "m1 -f maven",
            "m2 -f maven",
            "mg -f maven -k group -s members=m1,m2",
        ],
    );
    let w = token(&s, "w", "m1,m2", true);
    let gt = token(&s, "r", "mg", false);
    let group = group_id("g");
    let work = s.dir.path().join("mvnwork");
    settings(&work, &[("m1", &w), ("m2", &w), ("mg", &gt)]);
    let mvn = mvn("group");
    for (r, artifact, class, version) in [
        ("m1", "greet", "Greet", "1.0.0"),
        ("m2", "greet", "Greet", "2.0.0"),
        ("m2", "other", "Other", "1.0.0"),
    ] {
        let url = s.url(&format!("/{r}/"));
        let dir = format!("{r}-{artifact}");
        let method = version.replace('.', "_");
        let body = format!(
            "package demo; public class {class} {{ public static String v{method}() {{ return \"{version}\"; }} }}\n"
        );
        let to = format!(
            "<distributionManagement><repository><id>{r}</id><url>{url}</url></repository></distributionManagement>"
        );
        project(
            &work.join(&dir),
            &format!("{group}:{artifact}:{version}"),
            &body,
            &to,
        );
        let deploy = format!("cd {dir} && {mvn} -Dmaven.install.skip=true deploy");
        succeeded(mvn_sh(&work, &deploy));
    }
    let base = s.url("/mg/");
    let depend = |dir: &str, deps: &[(&str, &str)], uses: &str| {
        let app = format!("package demo; public class App {{ String s = {uses}; }}\n");
        let extra = depends("mg", &base, &group, deps);
        project(
            &work.join(dir),
            &format!("{group}:{dir}:1.0.0"),
            &app,
            &extra,
        );
        mvn_sh(&work, &format!("cd {dir} && {mvn} compile"))
    };
    let both = [("greet", "1.0.0"), ("other", "1.0.0")];
    succeeded(depend("app1", &both, "Greet.v1_0_0() + Other.v1_0_0()"));
    let (ok, _) = depend("app2", &[("greet", "2.0.0")], "Greet.v2_0_0()");
    assert!(!ok, "a later member's version");
    // The metadata is the first member's.
    let gpath = group.replace('.', "/");
    let url = format!("{base}{gpath}/greet/maven-metadata.xml");
    let (_, meta) = get(&url, Some(("token", &gt)));
    let first = meta.contains("<release>1.0.0</release>") && !meta.contains("2.0.0");
    assert!(first, "{meta}");
}

/// A Maven proxy of another pkgpod's repository, with mvn; a file whose
/// SHA-1 is not the upstream's is refused and not kept.
#[test]
fn maven_proxy_cache() {
    if images_here(&[MAVEN_IMAGE]).is_empty() {
        return;
    }
    let up = Server::start();
    let ut = repo_token(&up, "up -f maven -s visibility=public");
    let s = Server::start();
    let upstream = format!("upstream=http://127.0.0.1:{}/up/", up.serve_port);
    let spec = format!("mp -f maven -k proxy -s {upstream} -s visibility=public");
    repo(&s, &spec);
    let group = group_id("p");
    let work = s.dir.path().join("mvnwork");
    settings(&work, &[("up", &ut)]);
    // One local repository for both runs below, kept apart by the
    // repository an artifact came from: another id fetches again.
    let mvn = mvn("proxy");
    let greet =
        "package demo; public class Greet { public static String hello() { return \"hi\"; } }\n";
    let to = format!(
        "<distributionManagement><repository><id>up</id><url>{}</url></repository></distributionManagement>",
        up.url("/up/")
    );
    project(
        &work.join("greet"),
        &format!("{group}:greet:1.0.0"),
        greet,
        &to,
    );
    let deploy = format!("cd greet && {mvn} -Dmaven.install.skip=true deploy");
    succeeded(mvn_sh(&work, &deploy));
    let app = |id: &str| {
        let uses = "package demo; public class App { String s = Greet.hello(); }\n";
        let extra = depends(id, &s.url("/mp/"), &group, &[("greet", "1.0.0")]);
        project(
            &work.join("app"),
            &format!("{group}:app:1.0.0"),
            uses,
            &extra,
        );
    };
    app("mp");
    // Cold, then warm with the upstream gone (a local repository of its
    // own each time).
    succeeded(mvn_sh(&work, &format!("cd app && {mvn} compile")));
    let d = s.json(&["downloads", "mp"]);
    assert_eq!(d["packages"][0]["name"], format!("{group}:greet"), "{d}");
    // Its metadata old: as it was while the upstream is gone.
    s.cli(&["repo", "set", "mp", "metadata_minutes=0"]).unwrap();
    drop(up);
    app("mp2");
    succeeded(mvn_sh(&work, &format!("cd app && {mvn} compile")));
    // A SHA-1 that is not the upstream's.
    let sha1 = b"0123456789012345678901234567890123456789".to_vec();
    let (port, log) = stub_upstream_log(
        0,
        vec![
            (
                "/m/org/x/bad/1.0/bad-1.0.jar".into(),
                b"not what it says".to_vec(),
            ),
            ("/m/org/x/bad/1.0/bad-1.0.jar.sha1".into(), sha1),
            ("/m/org/x/good/1.0/good-1.0.jar".into(), b"good".to_vec()),
        ],
    );
    let upstream = format!("upstream=http://127.0.0.1:{port}/m/");
    let spec = format!("bad -f maven -k proxy -s {upstream} -s visibility=public");
    repo(&s, &spec);
    // The proxy's one 502, naming no upstream (the mismatch is logged).
    let (st, said) = get(&s.url("/bad/org/x/bad/1.0/bad-1.0.jar"), None);
    assert_eq!(
        (st, said.as_str()),
        (502, "bad: its upstream could not be asked\n")
    );
    // Not kept; the .sha1 beside it is, as a request for it keeps it.
    let rows = s.json(&["cache", "bad"])["rows"].clone();
    let kept: Vec<&str> = rows
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["path"].as_str().unwrap())
        .collect();
    assert_eq!(kept, ["org/x/bad/1.0/bad-1.0.jar.sha1"], "{rows}");
    // Without a checksum upstream, as it came; cached: the upstream is
    // not asked again (not even for its .sha1).
    let good = s.url("/bad/org/x/good/1.0/good-1.0.jar");
    assert_eq!(get(&good, None), (200, "good".to_string()));
    let asked = log.lock().unwrap().len();
    assert_eq!(get(&good, None).1, "good");
    let after = log.lock().unwrap().clone();
    assert_eq!(after.len(), asked, "{after:?}");
}

#[test]
fn maven_deploy_and_depend() {
    if images_here(&[MAVEN_IMAGE]).is_empty() {
        return;
    }
    let s = Server::start();
    let tok = repo_token(&s, "mvn -f maven");
    let base = s.url("/mvn/");
    let group = group_id("t");
    let work = s.dir.path().join("mvnwork");
    settings(&work, &[("pk", &tok), ("first", &tok)]);
    let deploy_to = format!(
        "<distributionManagement><repository><id>pk</id><url>{base}</url></repository>\
         <snapshotRepository><id>pk</id><url>{base}</url></snapshotRepository></distributionManagement>"
    );
    let mvn = mvn("deploy");
    let deploy = |version: &str, method: &str| {
        let body = format!(
            "package demo; public class Greet {{ public static String {method}() {{ return \"{version}\"; }} }}\n"
        );
        project(
            &work.join("greet"),
            &format!("{group}:greet:{version}"),
            &body,
            &deploy_to,
        );
        // Not installed locally: what the projects below get comes from
        // the server.
        mvn_sh(
            &work,
            &format!("cd greet && {mvn} -Dmaven.install.skip=true deploy"),
        )
    };
    let (ok, out) = deploy("1.0.0", "hello");
    assert!(ok, "{out}");
    s.cli(&["label", "mvn", "first"]).unwrap();
    for _ in 0..2 {
        succeeded(deploy("1.1.0-SNAPSHOT", "hello2"));
    }
    // A release is deployed once.
    let (ok, out) = deploy("1.0.0", "changed");
    assert!(!ok && out.contains("409"), "{out}");
    let read = |p: &str| get(&format!("{base}{p}"), Some(("token", &tok))).1;
    let gpath = group.replace('.', "/");
    let meta = read(&format!("{gpath}/greet/maven-metadata.xml"));
    let both = meta.contains("<release>1.0.0</release>")
        && meta.contains("<version>1.1.0-SNAPSHOT</version>");
    assert!(both, "{meta}");
    let snap = read(&format!("{gpath}/greet/1.1.0-SNAPSHOT/maven-metadata.xml"));
    assert!(snap.contains("<buildNumber>2</buildNumber>"), "{snap}");
    let sha1 = read(&format!("{gpath}/greet/maven-metadata.xml.sha1"));
    assert_eq!(sha1.len(), 40, "{sha1}");
    // Projects that depend on it: the release, and the latest SNAPSHOT
    // build (hello2 is only there); a label's repository has the release
    // only (a repository id of its own: maven keeps what it fetched apart
    // by the repository it came from).
    let depend = |dir: &str, version: &str, call: &str, at: &str| {
        let id = if at.is_empty() { "pk" } else { "first" };
        let extra = depends(id, &format!("{base}{at}"), &group, &[("greet", version)]);
        let app = format!("package demo; public class App {{ String s = Greet.{call}(); }}\n");
        project(
            &work.join(dir),
            &format!("{group}:{dir}:1.0.0"),
            &app,
            &extra,
        );
        mvn_sh(&work, &format!("cd {dir} && {mvn} compile"))
    };
    for (dir, version, call, at) in [
        ("app1", "1.0.0", "hello", ""),
        ("app2", "1.1.0-SNAPSHOT", "hello2", ""),
        ("app3", "1.0.0", "hello", "@first/"),
    ] {
        let (ok, out) = depend(dir, version, call, at);
        assert!(ok, "{dir}: {out}");
    }
    let (ok, _) = depend("app4", "1.1.0-SNAPSHOT", "hello2", "@first/");
    assert!(!ok, "the label has no SNAPSHOT");
    // A Maven plugin: deployed, then run by its prefix (mvn pkhello:hello),
    // which mvn finds in the group's metadata.
    let plugin = work.join("hello-maven-plugin");
    let extra = format!(
        "<packaging>maven-plugin</packaging>\n\
         <dependencies>\
         <dependency><groupId>org.apache.maven</groupId><artifactId>maven-plugin-api</artifactId>\
         <version>3.9.9</version><scope>provided</scope></dependency>\
         <dependency><groupId>org.apache.maven.plugin-tools</groupId><artifactId>maven-plugin-annotations</artifactId>\
         <version>3.15.1</version><scope>provided</scope></dependency>\
         </dependencies>\n\
         <build><plugins><plugin><groupId>org.apache.maven.plugins</groupId><artifactId>maven-plugin-plugin</artifactId>\
         <version>3.15.1</version><configuration><goalPrefix>pkhello</goalPrefix></configuration></plugin></plugins></build>\n\
         {deploy_to}"
    );
    let mojo = "package demo;\nimport org.apache.maven.plugin.AbstractMojo;\nimport org.apache.maven.plugins.annotations.Mojo;\n\
                @Mojo(name = \"hello\", requiresProject = false)\n\
                public class HelloMojo extends AbstractMojo { public void execute() { getLog().info(\"pkgpod plugin says hello\"); } }\n";
    project(
        &plugin,
        &format!("{group}:hello-maven-plugin:1.0.0"),
        mojo,
        &extra,
    );
    let deploy = format!("cd hello-maven-plugin && {mvn} -Dmaven.install.skip=true deploy");
    succeeded(mvn_sh(&work, &deploy));
    let meta = read(&format!("{gpath}/maven-metadata.xml"));
    assert!(meta.contains("<prefix>pkhello</prefix>"), "{meta}");
    std::fs::write(
        work.join("plugins.xml"),
        format!(
            "<settings><servers><server><id>pk</id><username>token</username><password>{tok}</password></server></servers>\
             <pluginGroups><pluginGroup>{group}</pluginGroup></pluginGroups>\
             <profiles><profile><id>pk</id><activation><activeByDefault>true</activeByDefault></activation>\
             <pluginRepositories><pluginRepository><id>pk</id><url>{base}</url></pluginRepository></pluginRepositories>\
             </profile></profiles></settings>\n"
        ),
    )
    .unwrap();
    let (ok, out) = mvn_sh(
        &work,
        "mkdir -p empty && cd empty && mvn -B -s /work/plugins.xml -Dmaven.repo.local=/m2/deploy \
         -Daether.enhancedLocalRepository.split=true \
         -Daether.enhancedLocalRepository.splitRemoteRepository=true pkhello:hello",
    );
    assert!(ok && out.contains("pkgpod plugin says hello"), "{out}");
}
