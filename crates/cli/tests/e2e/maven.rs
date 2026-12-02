// SPDX-License-Identifier: AGPL-3.0-only

//! Maven repositories: hosted, proxies and groups, with mvn.

use std::path::Path;
use std::process::Command;

use crate::common::*;

/// A Maven group does not ask a proxy member's upstream for an
/// artifact the proxy excludes (`groupId:artifactId`).
#[test]
fn maven_group_keeps_its_proxy_member_s_exclude() {
    let s = Server::start();
    let (port, log) = stub_upstream_log(
        0,
        vec![(
            "/org/example/public-tool/maven-metadata.xml".into(),
            b"<metadata><groupId>org.example</groupId><artifactId>public-tool</artifactId></metadata>"
                .to_vec(),
        )],
    );
    s.cli(&[
        "repo",
        "create",
        "mp",
        "-f",
        "maven",
        "-k",
        "proxy",
        "-s",
        &format!("upstream=http://127.0.0.1:{port}/"),
        "-s",
        "exclude=org.example:secret-tool",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    s.cli(&[
        "repo",
        "create",
        "mg",
        "-f",
        "maven",
        "-k",
        "group",
        "-s",
        "members=mp",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let st = |p: &str| reqwest::blocking::get(s.url(p)).unwrap().status().as_u16();
    assert_eq!(st("/mg/org/example/public-tool/maven-metadata.xml"), 200);
    assert_eq!(st("/mg/org/example/secret-tool/maven-metadata.xml"), 404);
    assert_eq!(
        st("/mg/org/example/secret-tool/1.0/secret-tool-1.0.jar"),
        404
    );
    let asked = log.lock().unwrap().clone();
    assert!(asked.iter().any(|p| p.contains("public-tool")), "{asked:?}");
    assert!(
        !asked.iter().any(|p| p.contains("secret-tool")),
        "{asked:?}"
    );
}

/// A group of Maven repositories with mvn.
#[test]
fn group_of_maven_repositories() {
    if images_here(&[MAVEN_IMAGE]).is_empty() {
        return;
    }
    let s = Server::start();
    for r in ["m1", "m2"] {
        s.cli(&["repo", "create", r, "-f", "maven"]).unwrap();
    }
    s.cli(&[
        "repo",
        "create",
        "mg",
        "-f",
        "maven",
        "-k",
        "group",
        "-s",
        "members=m1,m2",
    ])
    .unwrap();
    let w = s
        .cli(&["token", "create", "w", "--repos", "m1,m2", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let gt = s
        .cli(&["token", "create", "r", "--repos", "mg"])
        .unwrap()
        .trim()
        .to_string();
    let group = format!(
        "org.example.g{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let work = s.dir.path().join("mvnwork");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::write(
        work.join("settings.xml"),
        format!(
            "<settings><servers><server><id>m1</id><username>token</username><password>{w}</password></server>\
             <server><id>m2</id><username>token</username><password>{w}</password></server>\
             <server><id>mg</id><username>token</username><password>{gt}</password></server></servers></settings>\n"
        ),
    )
    .unwrap();
    let mvn = "mvn -B -q -s /work/settings.xml -Dmaven.repo.local=/m2/group -Dmaven.test.skip=true \
               -Daether.enhancedLocalRepository.split=true \
               -Daether.enhancedLocalRepository.splitRemoteRepository=true";
    let project = |dir: &str, artifact: &str, version: &str, body: &str, extra: &str| {
        let d = work.join(dir);
        std::fs::create_dir_all(d.join("src/main/java/demo")).unwrap();
        std::fs::write(
            d.join("pom.xml"),
            format!(
                "<project xmlns=\"http://maven.apache.org/POM/4.0.0\">\n<modelVersion>4.0.0</modelVersion>\n\
                 <groupId>{group}</groupId><artifactId>{artifact}</artifactId><version>{version}</version>\n\
                 <properties><maven.compiler.release>17</maven.compiler.release>\
                 <project.build.sourceEncoding>UTF-8</project.build.sourceEncoding></properties>\n{extra}\n</project>\n"
            ),
        )
        .unwrap();
        let class = body
            .split_whitespace()
            .skip_while(|w| *w != "class")
            .nth(1)
            .unwrap();
        std::fs::write(d.join(format!("src/main/java/demo/{class}.java")), body).unwrap();
    };
    for (r, artifact, class, version) in [
        ("m1", "greet", "Greet", "1.0.0"),
        ("m2", "greet", "Greet", "2.0.0"),
        ("m2", "other", "Other", "1.0.0"),
    ] {
        let url = s.url(&format!("/{r}/"));
        let dir = format!("{r}-{artifact}");
        project(
            &dir,
            artifact,
            version,
            &format!(
                "package demo; public class {class} {{ public static String v{}() {{ return \"{version}\"; }} }}\n",
                version.replace('.', "_")
            ),
            &format!(
                "<distributionManagement><repository><id>{r}</id><url>{url}</url></repository></distributionManagement>"
            ),
        );
        let (ok, out) = mvn_sh(
            &work,
            &format!("cd {dir} && {mvn} -Dmaven.install.skip=true deploy"),
        );
        assert!(ok, "{out}");
    }
    let base = s.url("/mg/");
    let depend = |dir: &str, deps: &[(&str, &str)], uses: &str| {
        let deps: String = deps
            .iter()
            .map(|(a, v)| format!("<dependency><groupId>{group}</groupId><artifactId>{a}</artifactId><version>{v}</version></dependency>"))
            .collect();
        project(
            dir,
            dir,
            "1.0.0",
            &format!("package demo; public class App {{ String s = {uses}; }}\n"),
            &format!(
                "<repositories><repository><id>mg</id><url>{base}</url></repository></repositories><dependencies>{deps}</dependencies>"
            ),
        );
        mvn_sh(&work, &format!("cd {dir} && {mvn} compile"))
    };
    let (ok, out) = depend(
        "app1",
        &[("greet", "1.0.0"), ("other", "1.0.0")],
        "Greet.v1_0_0() + Other.v1_0_0()",
    );
    assert!(ok, "{out}");
    let (ok, _) = depend("app2", &[("greet", "2.0.0")], "Greet.v2_0_0()");
    assert!(!ok, "a later member's version");
    // The metadata is the first member's.
    let gpath = group.replace('.', "/");
    let meta = reqwest::blocking::Client::new()
        .get(format!("{base}{gpath}/greet/maven-metadata.xml"))
        .basic_auth("token", Some(&gt))
        .send()
        .unwrap()
        .text()
        .unwrap();
    assert!(
        meta.contains("<release>1.0.0</release>") && !meta.contains("2.0.0"),
        "{meta}"
    );
}

/// A Maven proxy of another pkgpod's repository, with mvn; a file whose
/// SHA-1 is not the upstream's is refused and not kept.
#[test]
fn maven_proxy_cache() {
    if images_here(&[MAVEN_IMAGE]).is_empty() {
        return;
    }
    let up = Server::start();
    up.cli(&[
        "repo",
        "create",
        "up",
        "-f",
        "maven",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let ut = up
        .cli(&["token", "create", "w", "--repos", "up", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "mp",
        "-f",
        "maven",
        "-k",
        "proxy",
        "-s",
        &format!("upstream=http://127.0.0.1:{}/up/", up.serve_port),
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let group = format!("org.example.p{nanos}");
    let work = s.dir.path().join("mvnwork");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::write(
        work.join("settings.xml"),
        format!("<settings><servers><server><id>up</id><username>token</username><password>{ut}</password></server></servers></settings>\n"),
    )
    .unwrap();
    // One local repository for both runs below, kept apart by the
    // repository an artifact came from: another id fetches again.
    let mvn = |_: &str| {
        "mvn -B -q -s /work/settings.xml -Dmaven.repo.local=/m2/proxy -Dmaven.test.skip=true \
         -Daether.enhancedLocalRepository.split=true \
         -Daether.enhancedLocalRepository.splitRemoteRepository=true"
            .to_string()
    };
    let project = |dir: &str, artifact: &str, body: &str, extra: &str| {
        let d = work.join(dir);
        std::fs::create_dir_all(d.join("src/main/java/demo")).unwrap();
        std::fs::write(
            d.join("pom.xml"),
            format!(
                "<project xmlns=\"http://maven.apache.org/POM/4.0.0\">\n<modelVersion>4.0.0</modelVersion>\n\
                 <groupId>{group}</groupId><artifactId>{artifact}</artifactId><version>1.0.0</version>\n\
                 <properties><maven.compiler.release>17</maven.compiler.release>\
                 <project.build.sourceEncoding>UTF-8</project.build.sourceEncoding></properties>\n{extra}\n</project>\n"
            ),
        )
        .unwrap();
        let class = body
            .split_whitespace()
            .skip_while(|w| *w != "class")
            .nth(1)
            .unwrap();
        std::fs::write(d.join(format!("src/main/java/demo/{class}.java")), body).unwrap();
    };
    project(
        "greet",
        "greet",
        "package demo; public class Greet { public static String hello() { return \"hi\"; } }\n",
        &format!(
            "<distributionManagement><repository><id>up</id><url>{}</url></repository></distributionManagement>",
            up.url("/up/")
        ),
    );
    let (ok, out) = mvn_sh(
        &work,
        &format!("cd greet && {} -Dmaven.install.skip=true deploy", mvn("")),
    );
    assert!(ok, "{out}");
    let app = |id: &str| {
        project(
            "app",
            "app",
            "package demo; public class App { String s = Greet.hello(); }\n",
            &format!(
                "<repositories><repository><id>{id}</id><url>{}</url></repository></repositories>\
                 <dependencies><dependency><groupId>{group}</groupId><artifactId>greet</artifactId><version>1.0.0</version></dependency></dependencies>",
                s.url("/mp/")
            ),
        )
    };
    app("mp");
    // Cold, then warm with the upstream gone (a local repository of its
    // own each time).
    let (ok, out) = mvn_sh(&work, &format!("cd app && {} compile", mvn("")));
    assert!(ok, "{out}");
    let d = s.json(&["downloads", "mp"]);
    assert_eq!(d["packages"][0]["name"], format!("{group}:greet"), "{d}");
    // Its metadata old: as it was while the upstream is gone.
    s.cli(&["repo", "set", "mp", "metadata_minutes=0"]).unwrap();
    drop(up);
    app("mp2");
    let (ok, out) = mvn_sh(&work, &format!("cd app && {} compile", mvn("")));
    assert!(ok, "{out}");
    // A SHA-1 that is not the upstream's.
    let (port, log) = stub_upstream_log(
        0,
        vec![
            (
                "/m/org/x/bad/1.0/bad-1.0.jar".into(),
                b"not what it says".to_vec(),
            ),
            (
                "/m/org/x/bad/1.0/bad-1.0.jar.sha1".into(),
                b"0123456789012345678901234567890123456789".to_vec(),
            ),
            ("/m/org/x/good/1.0/good-1.0.jar".into(), b"good".to_vec()),
        ],
    );
    s.cli(&[
        "repo",
        "create",
        "bad",
        "-f",
        "maven",
        "-k",
        "proxy",
        "-s",
        &format!("upstream=http://127.0.0.1:{port}/m/"),
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let c = reqwest::blocking::Client::new();
    let r = c
        .get(s.url("/bad/org/x/bad/1.0/bad-1.0.jar"))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 502);
    // The proxy's one 502, naming no upstream (the mismatch is logged).
    assert_eq!(r.text().unwrap(), "bad: its upstream could not be asked\n");
    assert_eq!(s.json(&["cache", "bad"])["rows"], serde_json::json!([]));
    // Without a checksum upstream, as it came.
    let r = c
        .get(s.url("/bad/org/x/good/1.0/good-1.0.jar"))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(r.text().unwrap(), "good");
    // Cached: the upstream is not asked again (not even for its .sha1).
    let asked = log.lock().unwrap().len();
    let r = c
        .get(s.url("/bad/org/x/good/1.0/good-1.0.jar"))
        .send()
        .unwrap();
    assert_eq!(r.text().unwrap(), "good");
    let after = log.lock().unwrap().clone();
    assert_eq!(after.len(), asked, "{after:?}");
}

/// Runs mvn's `script` in the Maven image with `work` at /work. Plugins
/// from Maven Central are kept between runs in the volume pkgpod-e2e-m2,
/// in a local repository for each test (/m2/<test>): Maven does not lock
/// one against other processes, and the tests run at once. What the
/// tests deploy has a group of its own each run, so nothing kept there
/// stands in for the server.
fn mvn_sh(work: &Path, script: &str) -> (bool, String) {
    let uid = rustix::process::getuid().as_raw();
    let gid = rustix::process::getgid().as_raw();
    let o = Command::new("docker")
        .args(["run", "--rm", "--network", "host", "--entrypoint", "sh"])
        .arg("-v")
        .arg(format!("{}:/work", work.display()))
        .args(["-v", "pkgpod-e2e-m2:/m2", "-w", "/work", MAVEN_IMAGE, "-c"])
        .arg(format!(
            "{script}; s=$?; chown -R {uid}:{gid} /work; exit $s"
        ))
        .output()
        .unwrap();
    (
        o.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        ),
    )
}

const MAVEN_IMAGE: &str = "maven:3.9-eclipse-temurin-21";

#[test]
fn maven_deploy_and_depend() {
    if images_here(&[MAVEN_IMAGE]).is_empty() {
        return;
    }
    let s = Server::start();
    s.cli(&["repo", "create", "mvn", "-f", "maven"]).unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "mvn", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let base = s.url("/mvn/");
    let group = format!(
        "org.example.t{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let work = s.dir.path().join("mvnwork");
    let project = |dir: &str, version: &str, body: &str, extra: &str| {
        let d = work.join(dir);
        std::fs::create_dir_all(d.join("src/main/java/demo")).unwrap();
        std::fs::write(
            d.join("pom.xml"),
            format!(
                "<project xmlns=\"http://maven.apache.org/POM/4.0.0\">\n<modelVersion>4.0.0</modelVersion>\n\
                 <groupId>{group}</groupId><artifactId>{dir}</artifactId><version>{version}</version>\n\
                 <properties><maven.compiler.release>17</maven.compiler.release>\
                 <project.build.sourceEncoding>UTF-8</project.build.sourceEncoding></properties>\n{extra}\n</project>\n"
            ),
        )
        .unwrap();
        let class = body
            .split_whitespace()
            .skip_while(|w| *w != "class")
            .nth(1)
            .unwrap();
        std::fs::write(d.join(format!("src/main/java/demo/{class}.java")), body).unwrap();
    };
    std::fs::create_dir_all(&work).unwrap();
    std::fs::write(
        work.join("settings.xml"),
        format!(
            "<settings><servers><server><id>pk</id><username>token</username>\
             <password>{tok}</password></server><server><id>first</id><username>token</username>\
             <password>{tok}</password></server></servers></settings>\n"
        ),
    )
    .unwrap();
    let deploy_to = format!(
        "<distributionManagement><repository><id>pk</id><url>{base}</url></repository>\
         <snapshotRepository><id>pk</id><url>{base}</url></snapshotRepository></distributionManagement>"
    );
    // What is fetched is kept apart by the repository it came from, so
    // one repository's artifacts do not stand in for another's.
    let mvn = "mvn -B -q -s /work/settings.xml -Dmaven.repo.local=/m2/deploy -Dmaven.test.skip=true \
               -Daether.enhancedLocalRepository.split=true \
               -Daether.enhancedLocalRepository.splitRemoteRepository=true";
    let deploy = |version: &str, method: &str| {
        project(
            "greet",
            version,
            &format!(
                "package demo; public class Greet {{ public static String {method}() {{ return \"{version}\"; }} }}\n"
            ),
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
        let (ok, out) = deploy("1.1.0-SNAPSHOT", "hello2");
        assert!(ok, "{out}");
    }
    // A release is deployed once.
    let (ok, out) = deploy("1.0.0", "changed");
    assert!(!ok && out.contains("409"), "{out}");
    let c = reqwest::blocking::Client::new();
    let get = |p: &str| {
        c.get(format!("{base}{p}"))
            .basic_auth("token", Some(&tok))
            .send()
            .unwrap()
            .text()
            .unwrap()
    };
    let gpath = group.replace('.', "/");
    let meta = get(&format!("{gpath}/greet/maven-metadata.xml"));
    assert!(
        meta.contains("<release>1.0.0</release>")
            && meta.contains("<version>1.1.0-SNAPSHOT</version>"),
        "{meta}"
    );
    let snap = get(&format!("{gpath}/greet/1.1.0-SNAPSHOT/maven-metadata.xml"));
    assert!(snap.contains("<buildNumber>2</buildNumber>"), "{snap}");
    let sha1 = get(&format!("{gpath}/greet/maven-metadata.xml.sha1"));
    assert_eq!(sha1.len(), 40, "{sha1}");
    // Projects that depend on it: the release, and the latest SNAPSHOT
    // build (hello2 is only there); a label's repository has the release
    // only (a repository id of its own: maven keeps what it fetched apart
    // by the repository it came from).
    let depend = |dir: &str, version: &str, call: &str, at: &str| {
        let id = if at.is_empty() { "pk" } else { "first" };
        let repos = format!(
            "<repositories><repository><id>{id}</id><url>{base}{at}</url>\
             <snapshots><enabled>true</enabled></snapshots></repository></repositories>\
             <dependencies><dependency><groupId>{group}</groupId><artifactId>greet</artifactId>\
             <version>{version}</version></dependency></dependencies>"
        );
        project(
            dir,
            "1.0.0",
            &format!("package demo; public class App {{ String s = Greet.{call}(); }}\n"),
            &repos,
        );
        mvn_sh(&work, &format!("cd {dir} && {mvn} compile"))
    };
    let (ok, out) = depend("app1", "1.0.0", "hello", "");
    assert!(ok, "{out}");
    let (ok, out) = depend("app2", "1.1.0-SNAPSHOT", "hello2", "");
    assert!(ok, "{out}");
    let (ok, out) = depend("app3", "1.0.0", "hello", "@first/");
    assert!(ok, "{out}");
    let (ok, _) = depend("app4", "1.1.0-SNAPSHOT", "hello2", "@first/");
    assert!(!ok, "the label has no SNAPSHOT");
    // A Maven plugin: deployed, then run by its prefix (mvn pkhello:hello),
    // which mvn finds in the group's metadata.
    let plugin = work.join("hello-maven-plugin");
    std::fs::create_dir_all(plugin.join("src/main/java/demo")).unwrap();
    std::fs::write(
        plugin.join("pom.xml"),
        format!(
            "<project xmlns=\"http://maven.apache.org/POM/4.0.0\">\n<modelVersion>4.0.0</modelVersion>\n\
             <groupId>{group}</groupId><artifactId>hello-maven-plugin</artifactId><version>1.0.0</version>\n\
             <packaging>maven-plugin</packaging>\n\
             <properties><maven.compiler.release>17</maven.compiler.release>\
             <project.build.sourceEncoding>UTF-8</project.build.sourceEncoding></properties>\n\
             <dependencies>\
             <dependency><groupId>org.apache.maven</groupId><artifactId>maven-plugin-api</artifactId>\
             <version>3.9.9</version><scope>provided</scope></dependency>\
             <dependency><groupId>org.apache.maven.plugin-tools</groupId><artifactId>maven-plugin-annotations</artifactId>\
             <version>3.15.1</version><scope>provided</scope></dependency>\
             </dependencies>\n\
             <build><plugins><plugin><groupId>org.apache.maven.plugins</groupId><artifactId>maven-plugin-plugin</artifactId>\
             <version>3.15.1</version><configuration><goalPrefix>pkhello</goalPrefix></configuration></plugin></plugins></build>\n\
             {deploy_to}\n</project>\n"
        ),
    )
    .unwrap();
    std::fs::write(
        plugin.join("src/main/java/demo/HelloMojo.java"),
        "package demo;\nimport org.apache.maven.plugin.AbstractMojo;\nimport org.apache.maven.plugins.annotations.Mojo;\n\
         @Mojo(name = \"hello\", requiresProject = false)\n\
         public class HelloMojo extends AbstractMojo { public void execute() { getLog().info(\"pkgpod plugin says hello\"); } }\n",
    )
    .unwrap();
    let (ok, out) = mvn_sh(
        &work,
        &format!("cd hello-maven-plugin && {mvn} -Dmaven.install.skip=true deploy"),
    );
    assert!(ok, "{out}");
    let meta = get(&format!("{gpath}/maven-metadata.xml"));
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
