// SPDX-License-Identifier: AGPL-3.0-only

//! The harness and helpers more than one area uses: the server under
//! test, ports, requests, console sessions, tools and images.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use pkgpod_deb::testutil::{have, require_tools};
use serde_json::{Value, json};

/// A port nothing listens on, this test's alone: no other test, of this
/// process or another one, is given it while this process runs.
///
/// A port the system picked (a bind to port 0) and was given back is no
/// such port: until the server under test binds it, the system may give
/// it to any socket that asks for one (a stand-in upstream of another
/// test, the near end of a connection, a test of another process), and
/// the server then cannot listen there, or another answers in its place.
/// So the ports come from outside the range the system picks from
/// ([`system_ports`]), a block of [`PORT_BLOCK`] at a time: a process
/// owns a block while it holds the abstract unix socket named for it,
/// which no other process can bind until this one exits. A port
/// something listens on (another program, a server a killed run left
/// behind) is passed over.
pub(crate) fn free_port() -> u16 {
    struct Ports {
        /// The sockets of the blocks this process owns.
        held: Vec<std::os::unix::net::UnixListener>,
        next: u32,
        end: u32,
    }
    static PORTS: std::sync::Mutex<Ports> = std::sync::Mutex::new(Ports {
        held: Vec::new(),
        next: 0,
        end: 0,
    });
    let mut p = PORTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    loop {
        if p.next == p.end {
            let (first, socket) = claim_port_block(p.end);
            p.held.push(socket);
            (p.next, p.end) = (first, first + PORT_BLOCK);
        }
        let port = p.next as u16;
        p.next += 1;
        if bindable(port) {
            return port;
        }
    }
}

/// How many ports a test process owns at a time (see [`free_port`]).
const PORT_BLOCK: u32 = 200;

/// The range the system picks a port from when asked for any
/// (`ip_local_port_range`), both ends included.
fn system_ports() -> (u32, u32) {
    let r = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range");
    let r: Vec<u32> = r
        .unwrap_or_default()
        .split_whitespace()
        .filter_map(|x| x.parse().ok())
        .collect();
    match r[..] {
        [lo, hi] => (lo, hi),
        _ => (32768, 60999),
    }
}

/// The abstract unix socket that holds the block of ports `first` starts.
fn port_block_name(first: u32) -> std::os::unix::net::SocketAddr {
    use std::os::linux::net::SocketAddrExt;
    let name = format!("pkgpod-e2e-ports-{first}");
    std::os::unix::net::SocketAddr::from_abstract_name(name).unwrap()
}

/// The first block of ports past `after` (0: the first there is) that no
/// other process owns, owned from now on: its first port and the socket
/// that holds it. The blocks lie below the range the system picks ports
/// from, at 10000 and up, or above it when there is no room below; each
/// starts at a multiple of [`PORT_BLOCK`].
fn claim_port_block(after: u32) -> (u32, std::os::unix::net::UnixListener) {
    let (lo, hi) = system_ports();
    let (start, end) = if lo >= 10000 + 4 * PORT_BLOCK {
        (10000, lo)
    } else {
        (hi + 1, 65536)
    };
    let mut first = after.max(start).div_ceil(PORT_BLOCK) * PORT_BLOCK;
    while first + PORT_BLOCK <= end {
        if let Ok(l) = std::os::unix::net::UnixListener::bind_addr(&port_block_name(first)) {
            return (first, l);
        }
        first += PORT_BLOCK;
    }
    panic!("other test processes own every block of ports from {start} to {end}");
}

/// Whether a listener on the loopback may take `port`: nothing listens
/// there (on 127.0.0.1, every IPv4 address, or ::1).
fn bindable(port: u16) -> bool {
    use std::net::TcpListener;
    let v4 = TcpListener::bind(("127.0.0.1", port)).is_ok();
    let v6 = TcpListener::bind(("::1", port));
    v4 && !v6.is_err_and(|e| e.kind() == std::io::ErrorKind::AddrInUse)
}

/// The ports tests listen on: none from the range the system picks
/// from, none twice, nothing listening on them, and each one's block
/// owned by this process, so that no other process gives it out.
#[test]
fn ports_for_test_listeners_are_this_process_own() {
    let (lo, hi) = system_ports();
    // More than a block holds.
    let ports: Vec<u16> = (0..=PORT_BLOCK).map(|_| free_port()).collect();
    let mut seen = std::collections::HashSet::new();
    for &p in &ports {
        assert!(!(lo..=hi).contains(&u32::from(p)), "{p} is in {lo}-{hi}");
        assert!(seen.insert(p), "{p} given out twice");
        assert!(bindable(p), "something listens on {p}");
        let first = u32::from(p) / PORT_BLOCK * PORT_BLOCK;
        let other = std::os::unix::net::UnixListener::bind_addr(&port_block_name(first));
        let held = other.is_err_and(|e| e.kind() == std::io::ErrorKind::AddrInUse);
        assert!(held, "the block of {p} is not held");
    }
    // A port something listens on is passed over.
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    assert!(!bindable(taken.local_addr().unwrap().port()));
}

/// Whether process `pid` itself listens on 127.0.0.1:`port`. That a
/// connection is accepted says less: another program may hold the port
/// (a server of a test run beside this one, say), and this server then
/// cannot bind it.
pub(crate) fn listens(pid: u32, port: u16) -> bool {
    // The sockets listening there, by inode (/proc/net/tcp has the
    // address in hex as the kernel stores it; state 0A is LISTEN), and
    // whether the process has one of them open.
    let local = format!("{:08X}:{port:04X}", u32::from_ne_bytes([127, 0, 0, 1]));
    let tcp = std::fs::read_to_string("/proc/net/tcp").unwrap_or_default();
    let sockets: Vec<PathBuf> = tcp
        .lines()
        .skip(1)
        .map(|l| l.split_whitespace().collect::<Vec<_>>())
        .filter(|f| f.len() > 9 && f[1] == local && f[3] == "0A")
        .map(|f| PathBuf::from(format!("socket:[{}]", f[9])))
        .collect();
    std::fs::read_dir(format!("/proc/{pid}/fd"))
        .into_iter()
        .flatten()
        .flatten()
        .any(|f| std::fs::read_link(f.path()).is_ok_and(|t| sockets.contains(&t)))
}

pub(crate) struct Server {
    pub(crate) dir: tempfile::TempDir,
    pub(crate) child: Child,
    pub(crate) api: String,
    pub(crate) serve_port: u16,
}

/// What a test server's `upstream_allow` holds: every upstream of a
/// test is on the loopback, which only a server admin's address reaches
/// otherwise.
pub(crate) const TEST_ALLOW: &str = "127.0.0.1, ::1";

impl Server {
    /// A server whose `upstream_allow` is [`TEST_ALLOW`].
    pub(crate) fn start() -> Server {
        Server::start_serving_on(free_port())
    }

    /// [`Server::start`] with the serving listener on `sport`.
    pub(crate) fn start_serving_on(sport: u16) -> Server {
        Server::start_new(sport, &[], true)
    }

    /// A server as a new one is: nothing in `upstream_allow`, so what a
    /// fetch reaches is decided by who set the address alone.
    pub(crate) fn start_without_allow() -> Server {
        Server::start_new(free_port(), &[], false)
    }

    /// [`Server::start`], the server run with `env` set in its
    /// environment besides the test's.
    pub(crate) fn start_with_env(env: &[(&str, &str)]) -> Server {
        Server::start_new(free_port(), env, true)
    }

    /// A new server, logged in to, its serving listener on `sport`, run
    /// with `env` set in its environment; `upstream_allow` is
    /// [`TEST_ALLOW`] if `allow`. Its disk thresholds are off (0): how
    /// full the machine's disks are is no test's.
    fn start_new(sport: u16, env: &[(&str, &str)], allow: bool) -> Server {
        let dir = tempfile::tempdir().unwrap();
        let mport = free_port();
        let cfg = dir.path().join("pkgpod.toml");
        // The client builds handed out at /cli/: none there unless a
        // test puts them (not the machine's own, if pkgpod is installed).
        std::fs::write(
            &cfg,
            format!(
                "data_dir = \"{}\"\nlisten = \"127.0.0.1:{mport}\"\nlog = \"warn\"\ncli_dir = \"{}\"\n",
                dir.path().join("data").display(),
                dir.path().join("cli").display()
            ),
        )
        .unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_pkgpod"))
            .args(["serve", "-c"])
            .arg(&cfg)
            .envs(env.iter().copied())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let mut s = Server {
            api: format!("http://127.0.0.1:{mport}"),
            dir,
            child,
            serve_port: sport,
        };
        s.wait_api();
        let pw = std::fs::read_to_string(s.dir.path().join("data/admin-password")).unwrap();
        // The admin's commands act as a server admin: a token of role
        // admin, which only --admin makes.
        s.cli_in(
            &["login", "-u", "admin", "--admin", "--password-stdin"],
            pw.trim(),
        )
        .unwrap();
        // Lane d (P10b): and may do what cannot be undone, as a login
        // with --destroy (lane c's) makes it; set so here until then.
        sql(&s, "UPDATE tokens SET destroy = 1 WHERE kind = 'login'");
        let mut set = vec![
            "settings",
            "set",
            "--disk-warn-percent",
            "0",
            "--disk-refuse-percent",
            "0",
        ];
        if allow {
            set.extend(["--upstream-allow", TEST_ALLOW]);
        }
        s.cli(&set).unwrap();
        s.cli(&["listener", "set", "default", &format!("127.0.0.1:{sport}")])
            .unwrap();
        s.wait_listening(sport, Some("default"));
        s
    }

    /// Stops the server and starts it again on the same data (a cold
    /// start: nothing cached), and waits for its API and serving
    /// listener.
    pub(crate) fn restart(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.child = Command::new(env!("CARGO_BIN_EXE_pkgpod"))
            .args(["serve", "-c"])
            .arg(self.dir.path().join("pkgpod.toml"))
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        self.wait_api();
        self.wait_listening(self.serve_port, Some("default"));
    }

    /// Waits for the management listener, this server's own, and the API
    /// behind it.
    pub(crate) fn wait_api(&mut self) {
        let port = self.api.rsplit(':').next().unwrap().parse().unwrap();
        self.wait_listening(port, None);
        let t = Instant::now();
        while reqwest::blocking::get(format!("{}/api/v1/status", self.api)).is_err() {
            assert!(
                t.elapsed() < Duration::from_secs(20),
                "the API does not answer"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Waits until this server listens on `port` itself (see [`listens`]).
    /// Fails when the server exits first and, for its listener `name`,
    /// when the server says why that one could not listen there.
    pub(crate) fn wait_listening(&mut self, port: u16, name: Option<&str>) {
        let t = Instant::now();
        while !listens(self.child.id(), port) {
            if let Some(st) = self.child.try_wait().unwrap() {
                panic!("the server exited ({st}) before it listened on port {port}");
            }
            if let Some(name) = name {
                let v = self.json(&["listener", "list"]);
                let failed = v
                    .as_array()
                    .into_iter()
                    .flatten()
                    .find(|l| l["name"] == name && l["running"] == false)
                    .and_then(|l| l["error"].as_str())
                    .filter(|e| e.contains(&format!(":{port}")));
                if let Some(e) = failed {
                    panic!("listener {name}: {e}");
                }
            }
            assert!(
                t.elapsed() < Duration::from_secs(20),
                "the server does not listen on port {port}"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    pub(crate) fn cmd(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_pkgpod"));
        c.env("XDG_CONFIG_HOME", self.dir.path().join("cfg"))
            .env("PKGPOD_URL", &self.api)
            .env_remove("PKGPOD_TOKEN");
        // Lane c (P11b): a CI identity the tests run with is exchanged
        // for a token where none is given: the tests give their own.
        for k in [
            "PKGPOD_OIDC_TOKEN",
            "ACTIONS_ID_TOKEN_REQUEST_URL",
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
        ] {
            c.env_remove(k);
        }
        c
    }

    pub(crate) fn cli_in(&self, args: &[&str], stdin: &str) -> Result<String, String> {
        use std::io::Write;
        let mut c = self.cmd();
        c.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut ch = c.spawn().unwrap();
        // A command that reads nothing may be gone before this is
        // written (a broken pipe, then): its output says how it went.
        let _ = ch
            .stdin
            .take()
            .unwrap()
            .write_all(format!("{stdin}\n").as_bytes());
        let out = ch.wait_with_output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        if out.status.success() {
            return Ok(text);
        }
        let err = String::from_utf8_lossy(&out.stderr);
        // A command line the CLI does not parse is the test's mistake,
        // not the refusal it may expect: a test of the parser itself
        // runs the command with cmd().
        let unparsed = [
            "error: unrecognized subcommand",
            "error: unexpected argument",
            "error: invalid value",
            "error: the following required arguments were not provided",
            "error: a value is required",
            "requires a subcommand",
        ];
        if unparsed.iter().any(|p| err.contains(p)) {
            panic!("pkgpod {}: not a command line: {err}", args.join(" "));
        }
        Err(format!("{} {err}", out.status))
    }

    pub(crate) fn cli(&self, args: &[&str]) -> Result<String, String> {
        self.cli_in(args, "")
    }

    /// Lane c (P11b): [`Server::cli`], what it said on stderr (its
    /// warnings) after its output; standard input not a terminal.
    pub(crate) fn cli_said(&self, args: &[&str]) -> Result<String, String> {
        let out = self.cmd().args(args).stdin(Stdio::null()).output().unwrap();
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        match out.status.success() {
            true => Ok(said),
            false => Err(format!("{} {said}", out.status)),
        }
    }

    /// A command line the CLI's parser refuses (`line` split at spaces):
    /// its exit code and what it said.
    pub(crate) fn unparsed(&self, line: &str) -> (i32, String) {
        let out = self
            .cmd()
            .args(line.split_whitespace())
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(!out.status.success(), "{line} was taken");
        let code = out.status.code().unwrap_or(-1);
        (code, String::from_utf8_lossy(&out.stderr).to_string())
    }

    pub(crate) fn json(&self, args: &[&str]) -> Value {
        let mut a = vec!["--json"];
        a.extend_from_slice(args);
        serde_json::from_str(&self.cli(&a).unwrap()).unwrap()
    }

    pub(crate) fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.serve_port)
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The setting that makes a repository public (`true`) or private
/// (`false`).
pub(crate) fn visibility_of(public: impl std::fmt::Display) -> String {
    match public.to_string().as_str() {
        "true" => "visibility=public".into(),
        "false" => "visibility=private".into(),
        v => panic!("public is true or false, not {v}"),
    }
}

pub(crate) fn get(url: &str, auth: Option<(&str, &str)>) -> (u16, String) {
    let c = reqwest::blocking::Client::new();
    let mut r = c.get(url);
    if let Some((u, p)) = auth {
        r = r.basic_auth(u, Some(p));
    }
    let r = r.send().unwrap();
    (r.status().as_u16(), r.text().unwrap_or_default())
}

/// apt-get with its state in `dir`.
pub(crate) fn apt(dir: &Path, args: &[&str]) -> std::process::Output {
    let o = |k: &str, v: PathBuf| format!("-o{k}={}", v.display());
    Command::new("apt-get")
        .arg(o("Dir::Etc", dir.join("etc")))
        .arg(o("Dir::State", dir.join("state")))
        .arg(o("Dir::State::status", dir.join("status")))
        .arg(o("Dir::Cache", dir.join("cache")))
        .arg("-oDebug::NoLocking=1")
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap()
}

/// Runs SQL on the server's database (what a test cannot wait for).
pub(crate) fn sql(s: &Server, q: &str) {
    let c = rusqlite::Connection::open(s.dir.path().join("data/pkgpod.db")).unwrap();
    c.busy_timeout(Duration::from_secs(10)).unwrap();
    c.execute_batch(q).unwrap();
}

/// A state row of the server's own (`runs.gc`, say): its value, if
/// there is one.
pub(crate) fn state_row(s: &Server, name: &str) -> Option<String> {
    use rusqlite::OptionalExtension;
    let c = rusqlite::Connection::open(s.dir.path().join("data/pkgpod.db")).unwrap();
    c.busy_timeout(Duration::from_secs(10)).unwrap();
    c.query_row("SELECT value FROM state WHERE name = ?1", [name], |r| {
        r.get(0)
    })
    .optional()
    .unwrap()
}

/// Makes every new version of the server's repositories fail to be
/// recorded: the database refuses it in words a client must not be told
/// ([`NO_VERSIONS`]), until [`versions_again`].
pub(crate) fn no_versions(s: &Server) {
    sql(
        s,
        &format!(
            "CREATE TRIGGER no_versions BEFORE INSERT ON versions
               BEGIN SELECT RAISE(ABORT, '{NO_VERSIONS}'); END;"
        ),
    );
}

/// What the database says to a new version after [`no_versions`].
pub(crate) const NO_VERSIONS: &str = "no versions on this server";

/// Undoes [`no_versions`].
pub(crate) fn versions_again(s: &Server) {
    sql(s, "DROP TRIGGER no_versions;");
}

/// Makes the default storage's store take no new blob: its tmp, where a
/// blob is written before it has its name, is made a file, so the I/O
/// error of every new blob names that path.
pub(crate) fn store_unwritable(s: &Server) {
    let tmp = s.dir.path().join("data/storages/main/store/tmp");
    if tmp.is_dir() {
        std::fs::remove_dir_all(&tmp).unwrap();
    }
    std::fs::write(&tmp, "not a directory").unwrap();
}

/// Who calls the API in a test: a user and password, or a token.
#[derive(Clone, Copy)]
pub(crate) enum As<'a> {
    User(&'a str, &'a str),
    Token(&'a str),
}

/// An API request: its status, JSON reply (null for none) and headers.
pub(crate) fn call(
    s: &Server,
    m: reqwest::Method,
    path: &str,
    who: As,
    body: Value,
) -> (u16, Value, reqwest::header::HeaderMap) {
    let r = reqwest::blocking::Client::new()
        .request(m, format!("{}{path}", s.api))
        .json(&body);
    let r = match who {
        As::User(u, p) => r.basic_auth(u, Some(p)),
        As::Token(t) => r.bearer_auth(t),
    };
    let r = r.send().unwrap();
    let (st, h) = (r.status().as_u16(), r.headers().clone());
    (st, r.json().unwrap_or(Value::Null), h)
}

/// A console session for `user` (made an admin with `password`): the
/// client, its session cookie and CSRF token.
pub(crate) fn console_session(
    s: &Server,
    user: &str,
    password: &str,
) -> (reqwest::blocking::Client, String, String) {
    s.cli_in(
        &["user", "create", user, "--admin", "--password-stdin"],
        password,
    )
    .unwrap();
    console_login(s, user, password)
}

/// A console session of a user there is.
pub(crate) fn console_login(
    s: &Server,
    user: &str,
    password: &str,
) -> (reqwest::blocking::Client, String, String) {
    let c = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let cookie_of = |r: &reqwest::blocking::Response, name: &str| {
        r.headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find_map(|v| {
                v.strip_prefix(&format!("{name}="))
                    .map(|x| x.split(';').next().unwrap().to_string())
            })
    };
    let r = c.get(format!("{}/login", s.api)).send().unwrap();
    let lc = cookie_of(&r, "pkgpod_login").unwrap();
    let r = c
        .post(format!("{}/login", s.api))
        .header("cookie", format!("pkgpod_login={lc}"))
        .form(&[
            ("user", user),
            ("password", password),
            ("csrf", lc.as_str()),
        ])
        .send()
        .unwrap();
    let sid = cookie_of(&r, "pkgpod_session").expect("session cookie");
    let home = c
        .get(format!("{}/", s.api))
        .header("cookie", format!("pkgpod_session={sid}"))
        .send()
        .unwrap()
        .text()
        .unwrap();
    let csrf = home
        .split("\"X-CSRF-Token\": \"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    (c, sid, csrf)
}

/// The admin's password, for requests of the API by hand.
pub(crate) fn admin_password(s: &Server) -> String {
    std::fs::read_to_string(s.dir.path().join("data/admin-password"))
        .unwrap()
        .trim()
        .to_string()
}

/// Every file under `root` with its size and time.
pub(crate) fn tree_files(root: &Path) -> Vec<(PathBuf, u64, std::time::SystemTime)> {
    let mut out = Vec::new();
    let mut todo = vec![root.to_path_buf()];
    while let Some(d) = todo.pop() {
        for e in std::fs::read_dir(&d).unwrap().flatten() {
            let m = e.metadata().unwrap();
            if m.is_dir() {
                todo.push(e.path());
            } else {
                out.push((e.path(), m.len(), m.modified().unwrap()));
            }
        }
    }
    out.sort();
    out
}

/// The files under `root` whose bytes hold `needle` (one gone before
/// it is read holds nothing).
pub(crate) fn files_holding(root: &Path, needle: &str) -> Vec<PathBuf> {
    let n = needle.as_bytes();
    tree_files(root)
        .into_iter()
        .map(|(p, _, _)| p)
        .filter(|p| std::fs::read(p).is_ok_and(|b| b.windows(n.len()).any(|w| w == n)))
        .collect()
}

/// A file's permission bits.
pub(crate) fn mode_of(p: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

/// Writes a source package of `hello` (a .dsc listing `parts`, written
/// next to it unless already there) into `dir`; returns the .dsc.
pub(crate) fn write_source(dir: &Path, version: &str, parts: &[(&str, &[u8])]) -> PathBuf {
    std::fs::create_dir_all(dir).unwrap();
    let (mut sha, mut md5) = (String::new(), String::new());
    for (name, data) in parts {
        let h = pkgpod_deb::hash::hash_bytes(data);
        sha.push_str(&format!("\n {} {} {name}", h.sha256, data.len()));
        md5.push_str(&format!("\n {} {} {name}", h.md5, data.len()));
        std::fs::write(dir.join(name), data).unwrap();
    }
    let dsc = format!(
        "Format: 3.0 (quilt)\nSource: hello\nBinary: hello\nArchitecture: any\nVersion: {version}\nMaintainer: e2e <e2e@example.invalid>\nStandards-Version: 4.6.0\nChecksums-Sha256:{sha}\nFiles:{md5}\n"
    );
    let p = dir.join(format!("hello_{version}.dsc"));
    std::fs::write(&p, dsc).unwrap();
    p
}

/// Checks `v` against `schema`: the part of JSON Schema the OpenAPI
/// document uses (type, properties, required, additionalProperties,
/// items, enum, $ref, allOf, anyOf, oneOf).
pub(crate) fn validate(doc: &Value, schema: &Value, v: &Value, at: &str) -> Result<(), String> {
    let Some(s) = schema.as_object() else {
        return Err(format!("{at}: schema {schema} is not an object"));
    };
    if let Some(r) = s.get("$ref").and_then(Value::as_str) {
        let target = r
            .strip_prefix('#')
            .and_then(|p| doc.pointer(p))
            .ok_or_else(|| format!("{at}: {r} does not resolve"))?;
        validate(doc, target, v, at)?;
    }
    if let Some(all) = s.get("allOf").and_then(Value::as_array) {
        for x in all {
            validate(doc, x, v, at)?;
        }
    }
    if let Some(any) = s.get("anyOf").and_then(Value::as_array) {
        let errs: Vec<String> = any
            .iter()
            .filter_map(|x| validate(doc, x, v, at).err())
            .collect();
        if errs.len() == any.len() {
            return Err(format!("{at}: matches none of anyOf: {}", errs.join("; ")));
        }
    }
    if let Some(one) = s.get("oneOf").and_then(Value::as_array) {
        let n = one
            .iter()
            .filter(|x| validate(doc, x, v, at).is_ok())
            .count();
        if n != 1 {
            return Err(format!("{at}: {v} matches {n} of oneOf, not one"));
        }
    }
    if let Some(e) = s.get("enum").and_then(Value::as_array)
        && !e.contains(v)
    {
        return Err(format!("{at}: {v} is not one of {e:?}"));
    }
    if let Some(t) = s.get("type") {
        let types: Vec<&str> = match t {
            Value::String(t) => vec![t.as_str()],
            Value::Array(a) => a.iter().filter_map(Value::as_str).collect(),
            _ => return Err(format!("{at}: bad type {t}")),
        };
        let is = |t: &str| match t {
            "null" => v.is_null(),
            "boolean" => v.is_boolean(),
            "integer" => v.is_i64() || v.is_u64(),
            "number" => v.is_number(),
            "string" => v.is_string(),
            "array" => v.is_array(),
            "object" => v.is_object(),
            _ => false,
        };
        if !types.iter().any(|t| is(t)) {
            return Err(format!("{at}: {v} is not {types:?}"));
        }
    }
    if let Some(o) = v.as_object() {
        if let Some(req) = s.get("required").and_then(Value::as_array) {
            for r in req.iter().filter_map(Value::as_str) {
                if !o.contains_key(r) {
                    return Err(format!("{at}: required {r} is missing in {v}"));
                }
            }
        }
        let props = s.get("properties").and_then(Value::as_object);
        for (k, x) in o {
            match props.and_then(|p| p.get(k)) {
                Some(ps) => validate(doc, ps, x, &format!("{at}.{k}"))?,
                None => {
                    if let Some(ap) = s.get("additionalProperties").filter(|a| a.is_object()) {
                        validate(doc, ap, x, &format!("{at}.{k}"))?;
                    }
                }
            }
        }
    }
    if let (Some(a), Some(items)) = (v.as_array(), s.get("items")) {
        for (i, x) in a.iter().enumerate() {
            validate(doc, items, x, &format!("{at}[{i}]"))?;
        }
    }
    Ok(())
}

/// A port nothing listens on, nor will while the test runs: one of
/// [`free_port`]'s, which no other test is given. (A port the system
/// picked and was given back may be the next stand-in upstream's.)
pub(crate) fn dead_port() -> u16 {
    free_port()
}

/// A project page in PEP 691 JSON, as a PyPI upstream serves it.
pub(crate) fn pypi_doc(name: &str, file: &str) -> Vec<u8> {
    json!({
        "meta": {"api-version": "1.0"}, "name": name,
        "files": [{"filename": file, "url": format!("../../files/{file}"),
                   "hashes": {"sha256": "0".repeat(64)}}],
    })
    .to_string()
    .into_bytes()
}

/// A stand-in upstream: answers each path with its body, and 404. Its
/// port: the one it listens on.
pub(crate) fn stub_upstream_on(files: Vec<(String, Vec<u8>)>) -> u16 {
    stub_upstream_log(files).0
}

/// [`stub_upstream_on`], with the paths it was asked for.
pub(crate) fn stub_upstream_log(
    files: Vec<(String, Vec<u8>)>,
) -> (u16, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    stub_upstream_at(|_| files)
}

/// [`stub_upstream_log`] of the files `files` makes of its port, for an
/// upstream that names its own address. It listens before it is told
/// its port, on one the system picks, and keeps it: none other takes
/// that port meanwhile, as one picked and given back before (a fixed
/// port, [`free_port`]'s too) may be taken.
pub(crate) fn stub_upstream_at(
    files: impl FnOnce(u16) -> Vec<(String, Vec<u8>)>,
) -> (u16, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    use std::io::{BufRead, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let files = files(port);
    let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let log2 = log.clone();
    std::thread::spawn(move || {
        for mut c in l.incoming().flatten() {
            let mut r = std::io::BufReader::new(c.try_clone().unwrap());
            let mut line = String::new();
            if r.read_line(&mut line).is_err() {
                continue;
            }
            loop {
                let mut h = String::new();
                if r.read_line(&mut h).is_err() || h.trim().is_empty() {
                    break;
                }
            }
            let path = line.split_whitespace().nth(1).unwrap_or("").to_string();
            log2.lock().unwrap().push(path.clone());
            let (st, body) = match files.iter().find(|(p, _)| *p == path) {
                Some((_, b)) => ("200 OK", b.clone()),
                None => ("404 Not Found", Vec::new()),
            };
            let _ = c.write_all(
                format!(
                    "HTTP/1.1 {st}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .as_bytes(),
            );
            let _ = c.write_all(&body);
        }
    });
    (port, log)
}

/// A response's status and the headers these tests look at.
pub(crate) struct Seen {
    pub(crate) status: u16,
    pub(crate) cache: String,
    pub(crate) vary: String,
    pub(crate) etag: String,
    pub(crate) location: String,
    pub(crate) body: String,
}

pub(crate) fn seen(r: reqwest::blocking::Response) -> Seen {
    let h = |k: &str| {
        r.headers()
            .get_all(k)
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let (cache, vary, etag, location) = (h("cache-control"), h("vary"), h("etag"), h("location"));
    Seen {
        status: r.status().as_u16(),
        cache,
        vary,
        etag,
        location,
        body: r.text().unwrap_or_default(),
    }
}

/// A file server that answers every request after `delay`: a listing of
/// one file at a directory, the file's content otherwise.
pub(crate) fn slow_files(delay: Duration) -> String {
    slow_files_counted(delay).0
}

/// As slow_files, with the paths asked for.
pub(crate) fn slow_files_counted(
    delay: Duration,
) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    use std::io::{BufRead, BufReader, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
    let asked: std::sync::Arc<std::sync::Mutex<Vec<String>>> = Default::default();
    let asked2 = asked.clone();
    std::thread::spawn(move || {
        for conn in l.incoming() {
            let Ok(mut conn) = conn else { continue };
            let asked = asked2.clone();
            std::thread::spawn(move || {
                let mut r = BufReader::new(conn.try_clone().unwrap());
                let mut line = String::new();
                let _ = r.read_line(&mut line);
                loop {
                    let mut h = String::new();
                    if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                        break;
                    }
                }
                let path = line.split_whitespace().nth(1).unwrap_or("/").to_string();
                asked.lock().unwrap().push(path.clone());
                std::thread::sleep(delay);
                if path.ends_with("big.bin") {
                    // 4 MiB in 64 pieces, 20 ms apart.
                    let _ = write!(
                        conn,
                        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        4 << 20
                    );
                    for i in 0..64u32 {
                        let piece: Vec<u8> = (0..(64u32 << 10))
                            .map(|j| ((i * 7 + j) % 251) as u8)
                            .collect();
                        if conn.write_all(&piece).is_err() {
                            return;
                        }
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    return;
                }
                let body = if path.ends_with('/') {
                    "<html><body><a href=\"x.txt\">x.txt</a></body></html>".to_string()
                } else {
                    "x".to_string()
                };
                let _ = write!(
                    conn,
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
            });
        }
    });
    (url, asked)
}

/// What a webhook receiver got: (path, headers in lower case, body).
pub(crate) type Got =
    std::sync::Arc<std::sync::Mutex<Vec<(String, Vec<(String, String)>, String)>>>;

/// A receiver of webhooks on the loopback, answering `status`.
pub(crate) fn receiver(status: std::sync::Arc<std::sync::atomic::AtomicU16>) -> (String, Got) {
    use std::io::{BufRead, BufReader, Read, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
    let got: Got = Default::default();
    let g2 = got.clone();
    std::thread::spawn(move || {
        for conn in l.incoming() {
            let Ok(mut conn) = conn else { continue };
            let mut r = BufReader::new(conn.try_clone().unwrap());
            let mut line = String::new();
            let _ = r.read_line(&mut line);
            let mut headers = Vec::new();
            let mut len = 0;
            loop {
                let mut h = String::new();
                if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                    break;
                }
                if let Some((k, v)) = h.trim_end().split_once(':') {
                    let (k, v) = (k.trim().to_ascii_lowercase(), v.trim().to_string());
                    if k == "content-length" {
                        len = v.parse().unwrap_or(0);
                    }
                    headers.push((k, v));
                }
            }
            let mut body = vec![0; len];
            let _ = r.read_exact(&mut body);
            let path = line.split_whitespace().nth(1).unwrap_or("").to_string();
            g2.lock()
                .unwrap()
                .push((path, headers, String::from_utf8_lossy(&body).into_owned()));
            let code = status.load(std::sync::atomic::Ordering::Relaxed);
            let _ = write!(
                conn,
                "HTTP/1.1 {code} X\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok"
            );
        }
    });
    (url, got)
}

/// A token of `user` that writes (by password, as a script would make
/// one).
pub(crate) fn token_of(s: &Server, user: &str, password: &str) -> String {
    token_of_role(s, user, password, "write")
}

/// A token of `user` of role admin: an admin of the repositories the
/// user administers (by password, as `pkgpod login --admin` makes one).
pub(crate) fn admin_token_of(s: &Server, user: &str, password: &str) -> String {
    token_of_role(s, user, password, "admin")
}

fn token_of_role(s: &Server, user: &str, password: &str, role: &str) -> String {
    let v: Value = reqwest::blocking::Client::new()
        .post(format!("{}/api/v1/tokens", s.api))
        .basic_auth(user, Some(password))
        .json(&json!({"name": "t", "role": role}))
        .send()
        .unwrap()
        .json()
        .unwrap();
    v["token"].as_str().unwrap().to_string()
}

/// A fake OIDC issuer on the loopback: its discovery document, its keys,
/// and GitHub Actions' token endpoint (`/gha`, which wants bearer
/// `ci-secret` and makes a token with `claims` for the audience asked).
pub(crate) fn fake_issuer(
    claims: Value,
) -> (
    String,
    std::sync::Arc<pkgpod_server::auth::oidc::testutil::Issuer>,
) {
    use std::io::{BufRead, BufReader, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
    let iss = std::sync::Arc::new(pkgpod_server::auth::oidc::testutil::Issuer::new(&url));
    let i2 = iss.clone();
    std::thread::spawn(move || {
        for conn in l.incoming() {
            let Ok(mut conn) = conn else { continue };
            let mut r = BufReader::new(conn.try_clone().unwrap());
            let mut line = String::new();
            let _ = r.read_line(&mut line);
            let mut auth = String::new();
            loop {
                let mut h = String::new();
                if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                    break;
                }
                if h.to_ascii_lowercase().starts_with("authorization:") {
                    auth = h[14..].trim().to_string();
                }
            }
            let path = line.split_whitespace().nth(1).unwrap_or("").to_string();
            let (code, body) = if path == "/.well-known/openid-configuration" {
                (200, i2.discovery())
            } else if path == "/keys" {
                (200, i2.jwks())
            } else if let Some(q) = path.strip_prefix("/gha?") {
                if auth != "Bearer ci-secret" {
                    (401, json!({}))
                } else {
                    let aud = q
                        .split('&')
                        .find_map(|kv| kv.strip_prefix("audience="))
                        .unwrap_or("");
                    let aud = pkgpod_server::serving::percent_decode(aud);
                    let aud = String::from_utf8(aud).unwrap();
                    let mut c = claims.clone();
                    c["aud"] = json!(aud);
                    c["jti"] = json!(format!(
                        "gha-{}",
                        std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap()
                            .as_nanos()
                    ));
                    (200, json!({"value": i2.token(c)}))
                }
            } else {
                (404, json!({}))
            };
            let b = body.to_string();
            let _ = write!(
                conn,
                "HTTP/1.1 {code} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{b}",
                b.len()
            );
        }
    });
    (url, iss)
}

pub(crate) fn pkgpod_base_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// A registry client for the tests: Basic auth with a token.
pub(crate) struct Reg<'a> {
    pub(crate) c: reqwest::blocking::Client,
    pub(crate) base: String,
    pub(crate) tok: Option<&'a str>,
    /// The Host asked for, when not the listener's address.
    pub(crate) host: Option<&'a str>,
}

impl Reg<'_> {
    pub(crate) fn req(&self, m: reqwest::Method, path: &str) -> reqwest::blocking::RequestBuilder {
        let mut r = self.c.request(m, format!("{}{path}", self.base));
        if let Some(h) = self.host {
            r = r.header("host", h);
        }
        match self.tok {
            Some(t) => r.basic_auth("token", Some(t)),
            None => r,
        }
    }

    /// Uploads a blob in two chunks; its digest.
    pub(crate) fn blob(&self, name: &str, data: &[u8]) -> String {
        let d = format!("sha256:{}", pkgpod_deb::hash::hash_bytes(data).sha256);
        let r = self
            .req(reqwest::Method::POST, &format!("/v2/{name}/blobs/uploads/"))
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 202, "{}", r.text().unwrap());
        let loc = r.headers()["location"].to_str().unwrap().to_string();
        let half = data.len() / 2;
        let r = self
            .req(reqwest::Method::PATCH, &loc)
            .header("content-range", format!("0-{}", half.max(1) - 1))
            .body(data[..half].to_vec())
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 202);
        let loc = r.headers()["location"].to_str().unwrap().to_string();
        let r = self
            .req(reqwest::Method::PATCH, &loc)
            .body(data[half..].to_vec())
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 202);
        let r = self
            .req(reqwest::Method::PUT, &format!("{loc}?digest={d}"))
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 201, "{}", r.text().unwrap());
        assert_eq!(r.headers()["docker-content-digest"], d.as_str());
        d
    }

    pub(crate) fn manifest(&self, name: &str, re: &str, mt: &str, body: &str) -> (u16, String) {
        let r = self
            .req(reqwest::Method::PUT, &format!("/v2/{name}/manifests/{re}"))
            .header("content-type", mt)
            .body(body.to_string())
            .send()
            .unwrap();
        let st = r.status().as_u16();
        let digest = r
            .headers()
            .get("docker-content-digest")
            .map(|v| v.to_str().unwrap().to_string());
        (st, digest.unwrap_or_else(|| r.text().unwrap()))
    }
}

pub(crate) fn image_manifest(
    config: &str,
    layers: &[(&str, usize)],
    subject: Option<&str>,
) -> String {
    let layers: Vec<String> = layers
        .iter()
        .map(|(d, n)| {
            format!(r#"{{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"{d}","size":{n}}}"#)
        })
        .collect();
    let subject = subject
        .map(|s| format!(r#","subject":{{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"{s}","size":1}}"#))
        .unwrap_or_default();
    format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"{config}","size":2}},"layers":[{}]{subject}}}"#,
        layers.join(",")
    )
}

pub(crate) const OCI_M: &str = "application/vnd.oci.image.manifest.v1+json";

pub(crate) fn make_dist(
    dir: &Path,
    name: &str,
    version: &str,
    kind: &str,
    requires: &str,
    pad: usize,
) -> PathBuf {
    let o = Command::new("python3")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/data/make_dist.py"
        ))
        .arg(dir)
        .args([name, version, kind, requires, &pad.to_string()])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    PathBuf::from(String::from_utf8_lossy(&o.stdout).trim())
}

/// An upload as twine sends it.
pub(crate) fn twine_upload(url: &str, auth: Option<(&str, &str)>, file: &Path) -> (u16, String) {
    let data = std::fs::read(file).unwrap();
    let sha = pkgpod_deb::hash::hash_bytes(&data).sha256;
    let fname = file.file_name().unwrap().to_string_lossy().to_string();
    let form = reqwest::blocking::multipart::Form::new()
        .text(":action", "file_upload")
        .text("protocol_version", "1")
        .text("name", "ignored")
        .text("version", "ignored")
        .text("sha256_digest", sha)
        .part(
            "content",
            reqwest::blocking::multipart::Part::bytes(data).file_name(fname),
        );
    let mut r = reqwest::blocking::Client::new().post(url).multipart(form);
    if let Some((u, p)) = auth {
        r = r.basic_auth(u, Some(p));
    }
    let r = r.send().unwrap();
    (r.status().as_u16(), r.text().unwrap())
}

pub(crate) fn b64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

impl Server {
    /// `pkgpod admin <args>` on this server's data: (ok, output).
    pub(crate) fn admin(&self, args: &[&str]) -> (bool, String) {
        let o = Command::new(env!("CARGO_BIN_EXE_pkgpod"))
            .arg("admin")
            .arg("-c")
            .arg(self.dir.path().join("pkgpod.toml"))
            .args(args)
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
}

/// Runs cargo with its own home (config, credentials, caches) in `home`;
/// nothing of the user's cargo is read or written.
pub(crate) fn cargo(home: &Path, cwd: &Path, args: &[&str], token: &str) -> (bool, String) {
    cargo_with(home, cwd, args, Some(token), None)
}

/// [`cargo`], with the token of registry `crates` in its environment or
/// not (cargo then reads the one its credentials keep), and `stdin`
/// written to it.
pub(crate) fn cargo_with(
    home: &Path,
    cwd: &Path,
    args: &[&str],
    token: Option<&str>,
    stdin: Option<&str>,
) -> (bool, String) {
    use std::io::Write;
    let mut c = Command::new("cargo");
    c.env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", home)
        .env("CARGO_HOME", home.join("cargo"))
        .env("CARGO_TARGET_DIR", home.join("target"))
        .env("CARGO_TERM_COLOR", "never");
    if let Some(t) = token {
        c.env("CARGO_REGISTRIES_CRATES_TOKEN", t);
    }
    let rustup = std::env::var_os("RUSTUP_HOME").or_else(|| {
        std::env::var_os("HOME").map(|h| Path::new(&h).join(".rustup").into_os_string())
    });
    if let Some(r) = rustup {
        c.env("RUSTUP_HOME", r);
    }
    if let Some(t) = std::env::var_os("RUSTUP_TOOLCHAIN") {
        c.env("RUSTUP_TOOLCHAIN", t);
    }
    c.args(args).current_dir(cwd);
    let o = match stdin {
        Some(input) => {
            c.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let mut ch = c.spawn().unwrap();
            // One that reads nothing may be gone before this is written
            // (a broken pipe, then): its output says how it went.
            let _ = ch.stdin.take().unwrap().write_all(input.as_bytes());
            ch.wait_with_output().unwrap()
        }
        None => c.output().unwrap(),
    };
    (
        o.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        ),
    )
}

pub(crate) fn cargo_crate(
    dir: &Path,
    name: &str,
    version: &str,
    deps: &str,
    src: (&str, &str),
) -> PathBuf {
    let d = dir.join(format!("{name}-{version}"));
    std::fs::create_dir_all(d.join("src")).unwrap();
    std::fs::write(
        d.join("Cargo.toml"),
        format!(
            "[package]\nname = \"{name}\"\nversion = \"{version}\"\nedition = \"2021\"\n\
             description = \"test\"\nlicense = \"MIT\"\npublish = [\"crates\"]\n\n\
             [dependencies]\n{deps}"
        ),
    )
    .unwrap();
    std::fs::write(d.join("src").join(src.0), src.1).unwrap();
    d
}

/// What is wrong in the answers at `url`, read by `c`, of a document
/// made for each request (an index): by GET and HEAD, a 200 of type
/// `ct` with a strong ETag of its bytes and `Cache-Control: no-cache`
/// (exactly: `url` is a public repository's, read anonymously); an
/// If-None-Match that names the ETag (weakly too, or in a list), or `*`,
/// a 304 with that ETag and Cache-Control and neither a body nor a
/// Content-Type; another ETag, the document again.
pub(crate) fn index_etag_wrongs(c: &reqwest::blocking::Client, url: &str, ct: &str) -> Vec<String> {
    type Said = (u16, Option<String>, Option<String>, Option<String>);
    let ask = |method: reqwest::Method, inm: Option<&str>| -> (Said, Vec<u8>) {
        let mut b = c.request(method, url);
        if let Some(v) = inm {
            b = b.header("if-none-match", v);
        }
        let r = b.send().unwrap();
        let said = |k: &str| r.headers().get(k).map(|v| v.to_str().unwrap().to_string());
        let got = (
            r.status().as_u16(),
            said("etag"),
            said("cache-control"),
            said("content-type"),
        );
        (got, r.bytes().unwrap().to_vec())
    };
    let mut wrong = Vec::new();
    let (got, doc) = ask(reqwest::Method::GET, None);
    let tag = format!("\"{}\"", pkgpod_deb::hash::hash_bytes(&doc).sha256);
    let cc = Some("no-cache".to_string());
    let ok: Said = (200, Some(tag.clone()), cc.clone(), Some(ct.to_string()));
    if got != ok || doc.is_empty() {
        wrong.push(format!("GET {url}: {got:?}, {ok:?} expected"));
        return wrong;
    }
    let fresh: Said = (304, Some(tag.clone()), cc, None);
    let weak = format!("W/{tag}");
    let listed = format!("\"other\", {tag}");
    for method in [reqwest::Method::GET, reqwest::Method::HEAD] {
        let get = method == reqwest::Method::GET;
        let mut asks: Vec<(Option<&str>, &Said, &[u8])> = vec![
            (None, &ok, if get { &doc } else { &[] }),
            (Some("\"other\""), &ok, if get { &doc } else { &[] }),
        ];
        for inm in [tag.as_str(), &weak, "*", &listed] {
            asks.push((Some(inm), &fresh, &[]));
        }
        for (inm, want, body) in asks {
            let (got, b) = ask(method.clone(), inm);
            if got != *want || b != body {
                wrong.push(format!(
                    "{method} {url} If-None-Match {inm:?}: {got:?} ({} bytes), {want:?} ({} bytes) expected",
                    b.len(),
                    body.len()
                ));
            }
        }
    }
    wrong
}

/// Whether docker has `image` (asked of images built here when missing:
/// never fails for it).
pub(crate) fn image_here(image: &str) -> bool {
    Command::new("docker")
        .args(["image", "inspect", image])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// The images of `wanted` that are here (none is pulled). With
/// PKGPOD_REQUIRE_TOOLS=1 (CI), any of them missing fails instead of
/// skipping: a test must not pass on the clients it found alone.
pub(crate) fn images_here(wanted: &[&'static str]) -> Vec<&'static str> {
    if !have("docker") {
        return Vec::new();
    }
    let (here, missing): (Vec<&'static str>, Vec<&'static str>) =
        wanted.iter().copied().partition(|i| image_here(i));
    if !missing.is_empty() && require_tools() {
        panic!("{missing:?} not here (docker pull it)");
    }
    here
}

/// Runs `script` with sh in `image` on the host's network.
pub(crate) fn docker_sh(image: &str, script: &str) -> (bool, String) {
    docker_sh_in(image, None, script)
}

/// [`docker_sh`] with a directory of the host at /work, as the user
/// running the tests.
pub(crate) fn docker_sh_in(image: &str, work: Option<&Path>, script: &str) -> (bool, String) {
    let mut c = Command::new("docker");
    c.args(["run", "--rm", "--network", "host", "--entrypoint", "sh"]);
    if let Some(w) = work {
        let uid = rustix::process::getuid().as_raw();
        let gid = rustix::process::getgid().as_raw();
        c.arg("-v").arg(format!("{}:/work", w.display())).args([
            "-w",
            "/work",
            "-u",
            &format!("{uid}:{gid}"),
            "-e",
            "HOME=/tmp",
        ]);
    }
    let o = c.arg(image).arg("-c").arg(script).output().unwrap();
    (
        o.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        ),
    )
}

/// A container that stays up while a test runs, so that a client's
/// caches carry over from one command to the next; removed when dropped.
pub(crate) struct Ctr(pub(crate) String);

impl Ctr {
    pub(crate) fn start(image: &str, args: &[&str]) -> Ctr {
        let o = Command::new("docker")
            .args([
                "run",
                "-d",
                "--rm",
                "--network",
                "host",
                "--entrypoint",
                "sleep",
            ])
            .args(args)
            .args([image, "900"])
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        Ctr(String::from_utf8_lossy(&o.stdout).trim().to_string())
    }

    pub(crate) fn sh(&self, script: &str) -> (bool, String) {
        let o = Command::new("docker")
            .args(["exec", &self.0, "sh", "-c", script])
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
}

impl Drop for Ctr {
    fn drop(&mut self) {
        let _ = Command::new("docker").args(["rm", "-f", &self.0]).output();
    }
}

/// One answer read off connection `c`: its head (the status line and
/// the fields, as sent) and its body, by its Content-Length; none if
/// the connection ends, or stays quiet for its read timeout, first.
pub(crate) fn answer_on(c: &mut std::net::TcpStream) -> Option<(String, Vec<u8>)> {
    use std::io::Read;
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match c.read(&mut b) {
            Ok(1) => head.push(b[0]),
            _ => return None,
        }
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    let len = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().unwrap())
        })
        .unwrap_or(0);
    let mut body = vec![0u8; len];
    c.read_exact(&mut body).ok()?;
    Some((head, body))
}

/// Whether the server closed connection `c` (or reset it), rather than
/// leaving it quiet for its read timeout; and what it sent before.
pub(crate) fn closed_after(c: &mut std::net::TcpStream) -> (bool, Vec<u8>) {
    use std::io::{ErrorKind, Read};
    let mut out = Vec::new();
    let mut b = [0u8; 64 << 10];
    loop {
        match c.read(&mut b) {
            Ok(0) => return (true, out),
            Ok(n) => out.extend_from_slice(&b[..n]),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return (false, out);
            }
            Err(_) => return (true, out),
        }
    }
}

/// Sends `method path` with `fields` and `body` on a new connection to
/// `port`, whole before its answer is read, as a client that uploads
/// does (a write cut short by a reset shows in what is read), then
/// `next` (a request with no body) on the same connection: the first
/// answer's head, and the second answer, if the connection gave one.
pub(crate) fn refused_then(
    port: u16,
    method: &str,
    path: &str,
    fields: &str,
    body: &[u8],
    next: &str,
) -> (Option<String>, Option<(String, Vec<u8>)>) {
    use std::io::Write;
    let mut c = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let _ = c.write_all(
        format!(
            "{method} {path} HTTP/1.1\r\nHost: t\r\n{fields}Content-Length: {}\r\n\r\n",
            body.len()
        )
        .as_bytes(),
    );
    let _ = c.write_all(body);
    let Some((head, _)) = answer_on(&mut c) else {
        return (None, None);
    };
    let _ = c.write_all(next.as_bytes());
    (Some(head), answer_on(&mut c))
}

/// The audit rows of `action` on `target`: their details.
pub(crate) fn audited_rows(s: &Server, target: &str, action: &str) -> Vec<String> {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let name = format!(
        "audit-reader-{}",
        N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    );
    let admin = s
        .cli(&["token", "create", &name, "--admin"])
        .unwrap()
        .trim()
        .to_string();
    let rows: Value = reqwest::blocking::Client::new()
        .get(format!("{}/api/v1/audit?limit=500", s.api))
        .bearer_auth(&admin)
        .send()
        .unwrap()
        .json()
        .unwrap();
    rows["rows"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["target"] == target && r["action"] == action)
        .map(|r| r["detail"].as_str().unwrap_or("").to_string())
        .collect()
}

/// Makes the disk of `s`'s storage main refuse new bytes:
/// `disk_refuse_percent` 1, the test's temporary directory being on a
/// disk at least that full.
#[track_caller]
pub(crate) fn disk_refusing(s: &Server) {
    s.cli(&["settings", "set", "--disk-refuse-percent", "1"])
        .unwrap();
    let all = s.json(&["storage", "list"]);
    let main = &all.as_array().unwrap()[0];
    let st = &main["state"];
    assert_eq!(
        st, "refuse",
        "the disk of the test's files is past 1%: {main}"
    );
}

/// Whether `said` refuses new bytes as [`disk_refusing`]'s disk does,
/// however full it was read then.
pub(crate) fn disk_full(said: &str) -> bool {
    let said = said.trim();
    said.starts_with("the disk of storage main is ")
        && said.ends_with("% full: the server takes no new bytes from 1%")
}

/// A multipart form of one file field, as clients post an archive:
/// (Content-Type, body).
pub(crate) fn form_of(field: &str, data: &[u8]) -> (String, Vec<u8>) {
    let b = "pkgpodformboundary";
    let mut body = format!(
        "--{b}\r\nContent-Disposition: form-data; name=\"{field}\"; filename=\"a.tar.gz\"\r\n\
         Content-Type: application/octet-stream\r\n\r\n"
    )
    .into_bytes();
    body.extend_from_slice(data);
    body.extend_from_slice(format!("\r\n--{b}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={b}"), body)
}

// ---- fixtures (lane a)

/// `pkgpod <line>`, the line split at spaces (no argument holds one):
/// its output. It must succeed.
pub(crate) fn cli_ok(s: &Server, line: &str) -> String {
    let args: Vec<&str> = line.split_whitespace().collect();
    s.cli(&args).unwrap_or_else(|e| panic!("{line}: {e}"))
}

/// [`cli_ok`] of a line that must fail: its error.
pub(crate) fn cli_fails(s: &Server, line: &str) -> String {
    let args: Vec<&str> = line.split_whitespace().collect();
    s.cli(&args).expect_err(line)
}

/// Lane c (P11b): [`cli_ok`], with what it said on stderr (its
/// warnings) after its output.
pub(crate) fn said_ok(s: &Server, line: &str) -> String {
    let args: Vec<&str> = line.split_whitespace().collect();
    s.cli_said(&args).unwrap_or_else(|e| panic!("{line}: {e}"))
}

/// Adds users with no role, each with the password `<name>-password`.
pub(crate) fn add_users(s: &Server, names: &[&str]) {
    for u in names {
        s.cli_in(
            &["user", "create", u, "--password-stdin"],
            &format!("{u}-password"),
        )
        .unwrap();
    }
}

/// The token `pkgpod token create <args>` makes.
pub(crate) fn cli_token(s: &Server, args: &str) -> String {
    cli_ok(s, &format!("token create {args}"))
        .trim()
        .to_string()
}

/// Who sends a request: no one; a user with the password
/// `<name>-password`, or with the one given; a token, as Bearer or as
/// Basic's password (as docker, cargo's sparse index and twine send it).
#[derive(Clone, Copy, Debug)]
pub(crate) enum Who<'a> {
    Anon,
    User(&'a str),
    Pw(&'a str, &'a str),
    Bearer(&'a str),
    Basic(&'a str),
}

/// A request's answer: its status, headers and body.
#[derive(Debug)]
pub(crate) struct Reply {
    pub(crate) status: u16,
    pub(crate) headers: reqwest::header::HeaderMap,
    pub(crate) body: String,
}

impl Reply {
    /// Header `k`'s first value, if it has one.
    pub(crate) fn h(&self, k: &str) -> Option<String> {
        self.headers.get(k).map(|v| v.to_str().unwrap().to_string())
    }
}

/// `m url` sent by `who` with `body` (none when empty), redirects not
/// followed: its answer.
pub(crate) fn send_as(m: reqwest::Method, url: &str, who: Who, body: impl AsRef<[u8]>) -> Reply {
    let c = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let mut r = c.request(m, url);
    if !body.as_ref().is_empty() {
        r = r.body(body.as_ref().to_vec());
    }
    let r = match who {
        Who::Anon => r,
        Who::User(u) => r.basic_auth(u, Some(format!("{u}-password"))),
        Who::Pw(u, p) => r.basic_auth(u, Some(p)),
        Who::Bearer(t) => r.bearer_auth(t),
        Who::Basic(t) => r.basic_auth("token", Some(t)),
    };
    let r = r.send().unwrap();
    let (status, headers) = (r.status().as_u16(), r.headers().clone());
    let body = r.text().unwrap_or_default();
    Reply {
        status,
        headers,
        body,
    }
}

/// A console session of a user there is: its pages, and its forms as
/// the console's script posts them.
pub(crate) struct ConsoleUser {
    c: reqwest::blocking::Client,
    api: String,
    sid: String,
    csrf: String,
}

impl ConsoleUser {
    pub(crate) fn login(s: &Server, user: &str, password: &str) -> ConsoleUser {
        let (c, sid, csrf) = console_login(s, user, password);
        let api = s.api.clone();
        ConsoleUser { c, api, sid, csrf }
    }

    /// GET `path`: its status and body.
    pub(crate) fn get(&self, path: &str) -> (u16, String) {
        let r = self
            .c
            .get(format!("{}{path}", self.api))
            .header("cookie", format!("pkgpod_session={}", self.sid))
            .send()
            .unwrap();
        (r.status().as_u16(), r.text().unwrap())
    }

    /// The page at `path`, which answers 200.
    pub(crate) fn page(&self, path: &str) -> String {
        let (st, body) = self.get(path);
        assert_eq!(st, 200, "{path}: {body}");
        body
    }

    /// `form` posted to `path`: the answer.
    pub(crate) fn post(&self, path: &str, form: &[(&str, &str)]) -> Reply {
        let r = self
            .c
            .post(format!("{}{path}", self.api))
            .header("cookie", format!("pkgpod_session={}", self.sid))
            .header("x-csrf-token", &self.csrf)
            .form(form)
            .send()
            .unwrap();
        let (status, headers) = (r.status().as_u16(), r.headers().clone());
        let body = r.text().unwrap();
        Reply {
            status,
            headers,
            body,
        }
    }
}

/// Writes `content` to a file named as `path`'s last part and uploads
/// it to files repository `repo` at `path` with the CLI.
pub(crate) fn upload_text(s: &Server, repo: &str, path: &str, content: &str) {
    let f = s.dir.path().join(path.rsplit('/').next().unwrap());
    std::fs::write(&f, content).unwrap();
    let to = format!("path={path}");
    s.cli(&["upload", repo, f.to_str().unwrap(), "-s", &to])
        .unwrap();
}

/// [`cli_ok`] of each line of `lines` that is not blank.
pub(crate) fn cli_each(s: &Server, lines: &str) {
    for l in lines.lines().filter(|l| !l.trim().is_empty()) {
        cli_ok(s, l);
    }
}

/// The body cargo sends to publish crate `name` `version`: its metadata
/// and a .crate of its Cargo.toml alone, made with tar in `dir`.
pub(crate) fn crate_publish_body(dir: &Path, name: &str, version: &str) -> Vec<u8> {
    let top = format!("{name}-{version}");
    std::fs::create_dir_all(dir.join(&top)).unwrap();
    std::fs::write(
        dir.join(&top).join("Cargo.toml"),
        format!("[package]\nname = \"{name}\"\nversion = \"{version}\"\n"),
    )
    .unwrap();
    let file = dir.join(format!("{top}.crate"));
    let ok = Command::new("tar")
        .arg("-czf")
        .arg(&file)
        .arg("-C")
        .arg(dir)
        .arg(&top)
        .status()
        .unwrap();
    assert!(ok.success(), "tar {top}");
    let krate = std::fs::read(&file).unwrap();
    let meta = json!({"name": name, "vers": version, "deps": []}).to_string();
    let mut body = (meta.len() as u32).to_le_bytes().to_vec();
    body.extend_from_slice(meta.as_bytes());
    body.extend_from_slice(&(krate.len() as u32).to_le_bytes());
    body.extend_from_slice(&krate);
    body
}

// ---- fixtures (lane b)

impl Server {
    /// Runs the CLI with `args`, split at spaces (no argument holds
    /// one), and fails the test if it fails: its output.
    #[track_caller]
    pub(crate) fn pkgpod(&self, args: &str) -> String {
        match self.try_pkgpod(args) {
            Ok(out) => out,
            Err(e) => panic!("pkgpod {args}: {e}"),
        }
    }

    /// [`Server::pkgpod`] that may fail: its output, or why it failed.
    pub(crate) fn try_pkgpod(&self, args: &str) -> Result<String, String> {
        self.cli(&args.split_whitespace().collect::<Vec<_>>())
    }

    /// Makes a repository of `spec`: its name, its format, its kind
    /// unless hosted, then its settings as KEY=VALUE, split at spaces.
    #[track_caller]
    pub(crate) fn add_repo(&self, spec: &str) {
        self.add_repo_with(spec, &[]);
    }

    /// [`Server::add_repo`] with more settings, which may hold spaces.
    #[track_caller]
    pub(crate) fn add_repo_with(&self, spec: &str, settings: &[&str]) {
        let mut words = spec.split_whitespace();
        let (name, format) = (words.next().unwrap(), words.next().unwrap());
        let mut a = vec!["repo", "create", name, "--format", format];
        for w in words.chain(settings.iter().copied()) {
            a.extend([if w.contains('=') { "-s" } else { "-k" }, w]);
        }
        if let Err(e) = self.cli(&a) {
            panic!("repo create {spec}: {e}");
        }
    }

    /// Adds user `name`, whose password is `{name}-password`, with each
    /// (repository, role) of `grants`.
    #[track_caller]
    pub(crate) fn add_user(&self, name: &str, grants: &[(&str, &str)]) {
        let pw = format!("{name}-password");
        if let Err(e) = self.cli_in(&["user", "create", name, "--password-stdin"], &pw) {
            panic!("user create {name}: {e}");
        }
        for (repo, role) in grants {
            self.pkgpod(&format!("grant set {repo} user:{name} {role}"));
        }
    }

    /// Writes `content` to `file` in the test's directory and uploads it
    /// with `pkgpod upload <repo> <file> <flags>`, `to` being the
    /// repository and its flags: the output.
    #[track_caller]
    pub(crate) fn cli_upload_text(&self, file: &str, content: &str, to: &str) -> String {
        let path = self.dir.path().join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, content).unwrap();
        let (repo, flags) = to.split_once(' ').unwrap_or((to, ""));
        self.pkgpod(&format!("upload {repo} {} {flags}", path.display()))
    }

    /// `pkgpod token create <spec>`: the token made.
    #[track_caller]
    pub(crate) fn add_token(&self, spec: &str) -> String {
        self.pkgpod(&format!("token create {spec}"))
            .trim()
            .to_string()
    }
}

/// A console session (see [`console_login`]): its requests carry the
/// session's cookie, and its changes the CSRF token too.
pub(crate) struct Console<'a> {
    pub(crate) s: &'a Server,
    pub(crate) c: reqwest::blocking::Client,
    pub(crate) sid: String,
    pub(crate) csrf: String,
}

impl<'a> Console<'a> {
    /// A session of `user`, added as a server admin with the password
    /// `{user}-password`.
    pub(crate) fn admin(s: &'a Server, user: &str) -> Console<'a> {
        let (c, sid, csrf) = console_session(s, user, &format!("{user}-password"));
        Console { s, c, sid, csrf }
    }

    /// A session of `user`, there already, logged in with `password`.
    pub(crate) fn login(s: &'a Server, user: &str, password: &str) -> Console<'a> {
        let (c, sid, csrf) = console_login(s, user, password);
        Console { s, c, sid, csrf }
    }

    /// A GET of the console's `path`.
    pub(crate) fn get(&self, path: &str) -> reqwest::blocking::RequestBuilder {
        let r = self.c.get(format!("{}{path}", self.s.api));
        r.header("cookie", format!("pkgpod_session={}", self.sid))
    }

    /// A POST to the console's `path`, with the CSRF token.
    pub(crate) fn post(&self, path: &str) -> reqwest::blocking::RequestBuilder {
        let r = self.c.post(format!("{}{path}", self.s.api));
        let r = r.header("cookie", format!("pkgpod_session={}", self.sid));
        r.header("x-csrf-token", &self.csrf)
    }

    /// The page at `path`.
    pub(crate) fn text(&self, path: &str) -> String {
        self.get(path).send().unwrap().text().unwrap()
    }

    /// The answer to `form` posted to `path`.
    pub(crate) fn send(&self, path: &str, form: &[(&str, &str)]) -> String {
        self.post(path).form(form).send().unwrap().text().unwrap()
    }
}

/// A PUT of `body` to `url`, as `auth` (user, password) if given: its
/// status and answer.
pub(crate) fn put_as(
    url: &str,
    auth: Option<(&str, &str)>,
    body: impl Into<reqwest::blocking::Body>,
) -> (u16, String) {
    let mut r = reqwest::blocking::Client::new().put(url).body(body);
    if let Some((u, p)) = auth {
        r = r.basic_auth(u, Some(p));
    }
    let r = r.send().unwrap();
    (r.status().as_u16(), r.text().unwrap_or_default())
}

// ---- fixtures (lane c)

impl Server {
    /// `repo create` with the rest of its arguments as typed, split at
    /// spaces: `s.mkrepo("f --format files -s visibility=public")`.
    pub(crate) fn mkrepo(&self, args: &str) {
        let mut a = vec!["repo", "create"];
        a.extend(args.split_whitespace());
        if let Err(e) = self.cli(&a) {
            panic!("repo create {args}: {e}");
        }
    }

    /// `token create` with the rest of its arguments, split at spaces:
    /// the token.
    pub(crate) fn mktoken(&self, args: &str) -> String {
        let mut a = vec!["token", "create"];
        a.extend(args.split_whitespace());
        let out = self.cli(&a);
        out.unwrap_or_else(|e| panic!("token create {args}: {e}"))
            .trim()
            .to_string()
    }

    /// `body` uploaded with the CLI as the file `path` of `repo`.
    /// [`Server::upload_text`] of a file that replaces the one at
    /// `path` (`replace=true`).
    pub(crate) fn upload_text_replacing(&self, repo: &str, path: &str, body: &str) {
        let f = self
            .dir
            .path()
            .join(format!("replacing-{}", path.replace('/', "_")));
        std::fs::write(&f, body).unwrap();
        let (to, f) = (format!("path={path}"), f.to_str().unwrap().to_string());
        if let Err(e) = self.cli(&["upload", repo, &f, "-s", &to, "-s", "replace=true"]) {
            panic!("upload {repo} {path} replacing: {e}");
        }
    }

    pub(crate) fn upload_text(&self, repo: &str, path: &str, body: &str) {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = self.dir.path().join(format!("upload-{n}"));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join(path.rsplit('/').next().unwrap());
        std::fs::write(&f, body).unwrap();
        let f = f.to_str().unwrap();
        let path = format!("path={path}");
        if let Err(e) = self.cli(&["upload", repo, f, "-s", &path]) {
            panic!("upload {repo} {path}: {e}");
        }
    }
}

/// A PUT of `body` at `url` with Basic credentials: (status, body).
pub(crate) fn put_with(url: &str, auth: (&str, &str), body: impl Into<Vec<u8>>) -> (u16, String) {
    let r = reqwest::blocking::Client::new()
        .put(url)
        .basic_auth(auth.0, Some(auth.1))
        .body(body.into())
        .send()
        .unwrap();
    (r.status().as_u16(), r.text().unwrap_or_default())
}

/// Every header of `r` but its Date, sorted.
pub(crate) fn headers_but_date(r: &reqwest::blocking::Response) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = r
        .headers()
        .iter()
        .filter(|(k, _)| *k != "date")
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap().to_string()))
        .collect();
    v.sort();
    v
}

/// The console as a browser has it: a session of an admin made for it.
pub(crate) struct Browser<'a> {
    pub(crate) s: &'a Server,
    pub(crate) c: reqwest::blocking::Client,
    pub(crate) sid: String,
    pub(crate) csrf: String,
}

impl<'a> Browser<'a> {
    /// A session of `user`, made an admin with `password`.
    pub(crate) fn admin(s: &'a Server, user: &str, password: &str) -> Browser<'a> {
        let (c, sid, csrf) = console_session(s, user, password);
        Browser { s, c, sid, csrf }
    }

    /// A GET of the console's `path`, with the session's cookie.
    pub(crate) fn get(&self, path: &str) -> reqwest::blocking::RequestBuilder {
        self.c
            .get(format!("{}{path}", self.s.api))
            .header("cookie", format!("pkgpod_session={}", self.sid))
    }

    /// The console's page at `path`.
    pub(crate) fn page(&self, path: &str) -> String {
        self.get(path).send().unwrap().text().unwrap()
    }

    /// A form posted to `path`: whether the page is refreshed, and the
    /// answer.
    pub(crate) fn post(&self, path: &str, form: &[(&str, &str)]) -> (bool, String) {
        let r = self
            .c
            .post(format!("{}{path}", self.s.api))
            .header("cookie", format!("pkgpod_session={}", self.sid))
            .header("x-csrf-token", &self.csrf)
            .form(form)
            .send()
            .unwrap();
        (r.headers().contains_key("hx-refresh"), r.text().unwrap())
    }
}

impl<'a> Reg<'a> {
    /// A registry client of `s`, with token `tok` or none.
    pub(crate) fn of(s: &Server, tok: Option<&'a str>) -> Reg<'a> {
        Reg {
            c: reqwest::blocking::Client::new(),
            base: s.url(""),
            tok,
            host: None,
        }
    }

    /// The status of a request `m` of `path`.
    pub(crate) fn status(&self, m: reqwest::Method, path: &str) -> u16 {
        self.req(m, path).send().unwrap().status().as_u16()
    }

    /// An image pushed as `name:tag`, of a `{}` config and `layer`: its
    /// manifest, the manifest's digest and the layer's.
    pub(crate) fn push_image(
        &self,
        name: &str,
        tag: &str,
        layer: &[u8],
    ) -> (String, String, String) {
        let cfg = self.blob(name, b"{}");
        let l = self.blob(name, layer);
        let m = image_manifest(&cfg, &[(&l, layer.len())], None);
        let (st, digest) = self.manifest(name, tag, OCI_M, &m);
        assert_eq!(st, 201, "{name}:{tag}: {digest}");
        (m, digest, l)
    }
}

/// An answer's body without its error's id, each answer's own: what
/// two answers say, to compare. A body that is no JSON object is as it
/// is.
pub(crate) fn without_id(body: &str) -> String {
    match serde_json::from_str::<Value>(body) {
        Ok(Value::Object(mut o)) => {
            o.remove("id");
            Value::Object(o).to_string()
        }
        _ => body.to_string(),
    }
}

// == lane d (P10b): calls that cannot be undone ==

/// The confirm id a 428 (code confirm_required) answer `v` gives, if it
/// is one.
pub(crate) fn confirm_id(st: u16, v: &Value) -> Option<String> {
    (st == 428 && v["code"] == "confirm_required")
        .then(|| v["confirm"].as_str().expect("a confirm id").to_string())
}

/// `path` with `?confirm=<id>` (or `&confirm=`).
pub(crate) fn with_confirm(path: &str, id: &str) -> String {
    let sep = if path.contains('?') { '&' } else { '?' };
    format!("{path}{sep}confirm={id}")
}

/// [`call`] of a route that destroys: asked first (428), then the same
/// call with its confirm id; the second answer.
pub(crate) fn call_confirmed(
    s: &Server,
    m: reqwest::Method,
    path: &str,
    who: As,
    body: Value,
) -> (u16, Value, reqwest::header::HeaderMap) {
    let (st, v, h) = call(s, m.clone(), path, who, body.clone());
    match confirm_id(st, &v) {
        Some(id) => call(s, m, &with_confirm(path, &id), who, body),
        None => (st, v, h),
    }
}

/// The confirm id a console form's answer `body` offers (the panel of
/// what a change that cannot be undone loses), if it does.
pub(crate) fn console_confirm_id(body: &str) -> Option<String> {
    let id = body.split("data-confirm=\"").nth(1)?.split('"').next()?;
    Some(id.to_string())
}

impl Console<'_> {
    /// [`Console::send`] of a change that cannot be undone: where the
    /// answer asks first, the form again with its confirm id.
    pub(crate) fn send_confirmed(&self, path: &str, form: &[(&str, &str)]) -> String {
        let said = self.send(path, form);
        let Some(id) = console_confirm_id(&said) else {
            return said;
        };
        let mut again = form.to_vec();
        again.push(("confirm_id", &id));
        self.send(path, &again)
    }
}

/// The login tokens of the server whose data is `data` made to destroy,
/// as a login with --destroy (lane c's) makes one: for a test that logs
/// in again (a server made from a dump).
pub(crate) fn logins_may_destroy(data: &Path) {
    let c = rusqlite::Connection::open(data.join("pkgpod.db")).unwrap();
    c.busy_timeout(Duration::from_secs(10)).unwrap();
    c.execute_batch("UPDATE tokens SET destroy = 1 WHERE kind = 'login'")
        .unwrap();
}

// == lane e (P10c) ==

/// A query of the server's database: its rows, each its columns joined
/// by spaces (null as "null").
pub(crate) fn db_rows(s: &Server, q: &str) -> Vec<String> {
    let c = rusqlite::Connection::open(s.dir.path().join("data/pkgpod.db")).unwrap();
    c.busy_timeout(Duration::from_secs(10)).unwrap();
    let mut st = c.prepare(q).unwrap();
    let n = st.column_count();
    st.query_map([], |r| {
        Ok((0..n)
            .map(|i| match r.get_ref(i).unwrap() {
                rusqlite::types::ValueRef::Null => "null".to_string(),
                rusqlite::types::ValueRef::Integer(x) => x.to_string(),
                rusqlite::types::ValueRef::Text(t) => String::from_utf8_lossy(t).into_owned(),
                _ => "?".to_string(),
            })
            .collect::<Vec<_>>()
            .join(" "))
    })
    .unwrap()
    .map(Result::unwrap)
    .collect()
}

/// The fake provider of OpenID Connect sign-in integrations.
type Idp = pkgpod_server::auth::oidc::testutil::Idp;

/// A fake OpenID provider and the sign-in integration `name` of the
/// server for it (console_url set to the server's own address first),
/// making users when `auto_signup`, its groups in the claim `groups`.
pub(crate) fn oidc_signin(s: &Server, name: &str, auto_signup: bool) -> Idp {
    s.pkgpod(&format!("settings set --console-url {}", s.api));
    let idp = Idp::new("pkgpod", "hello-secret", &[]);
    let add = [
        "signin",
        "create",
        name,
        "--kind",
        "oidc",
        "--client-id",
        "pkgpod",
        "--issuer",
        &idp.url,
        "--groups-claim",
        "groups",
        "--auto-signup",
        if auto_signup { "true" } else { "false" },
        "--secret-stdin",
    ];
    s.cli_in(&add, "hello-secret")
        .unwrap_or_else(|e| panic!("signin create {name}: {e}"));
    idp
}

/// A browser of its own: no redirects followed, cookies only as given.
pub(crate) fn plain_browser() -> reqwest::blocking::Client {
    reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

/// The value cookie `name` is set to by an answer's headers `h`.
pub(crate) fn cookie_set(h: &reqwest::header::HeaderMap, name: &str) -> Option<String> {
    h.get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|v| v.strip_prefix(&format!("{name}=")))
        .map(|v| v.split(';').next().unwrap().to_string())
        .filter(|v| !v.is_empty())
}

/// A sign-in through a sign-in integration begun at `path`
/// (`/login/sso/NAME`, its query too) with `cookie` sent: the
/// provider's address the browser is sent to, and the flow cookie.
pub(crate) fn sso_begin(s: &Server, path: &str, cookie: &str) -> (String, String) {
    let r = plain_browser()
        .get(format!("{}{path}", s.api))
        .header("cookie", cookie)
        .send()
        .unwrap();
    let h = r.headers().clone();
    assert_eq!(r.status().as_u16(), 303, "{path}: {}", r.text().unwrap());
    let to = h["location"].to_str().unwrap().to_string();
    (to, cookie_set(&h, "pkgpod_sso").expect("a flow cookie"))
}

/// The provider's user agreeing at `to` (a sign-in begun through
/// integration `name`, its flow cookie `flow`) as `claims` say (`sub`,
/// `preferred_username`, `groups`), and the browser sent back: the
/// callback's status, page and headers.
pub(crate) fn sso_back(
    s: &Server,
    idp: &Idp,
    name: &str,
    to: &str,
    flow: &str,
    claims: Value,
) -> (u16, String, reqwest::header::HeaderMap) {
    let code = idp.consent(to, claims.clone(), json!({"sub": claims["sub"]}));
    let state = to
        .split("state=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap();
    let r = plain_browser()
        .get(format!(
            "{}/login/sso/{name}/callback?code={code}&state={state}",
            s.api
        ))
        .header("cookie", format!("pkgpod_sso={flow}"))
        .send()
        .unwrap();
    let (st, h) = (r.status().as_u16(), r.headers().clone());
    (st, r.text().unwrap(), h)
}

/// A sign-in at the console through integration `name` as `claims`
/// say: its answer (see [`sso_back`]).
pub(crate) fn sso_sign_in(
    s: &Server,
    idp: &Idp,
    name: &str,
    claims: Value,
) -> (u16, String, reqwest::header::HeaderMap) {
    let (to, flow) = sso_begin(s, &format!("/login/sso/{name}"), "");
    sso_back(s, idp, name, &to, &flow, claims)
}

/// The console session the cookie `sid` is of, as [`Console`] drives
/// one: its CSRF token read from its home page.
pub(crate) fn console_of<'a>(s: &'a Server, sid: &str) -> Console<'a> {
    let c = plain_browser();
    let home = c
        .get(format!("{}/", s.api))
        .header("cookie", format!("pkgpod_session={sid}"))
        .send()
        .unwrap()
        .text()
        .unwrap();
    let csrf = home
        .split("\"X-CSRF-Token\": \"")
        .nth(1)
        .unwrap_or_else(|| panic!("not signed in: {home}"))
        .split('"')
        .next()
        .unwrap()
        .to_string();
    Console {
        s,
        c,
        sid: sid.to_string(),
        csrf,
    }
}

/// Runs `c`, its standard input closed, for at most `limit`: whether it
/// succeeded and what it said (its output, then its errors). One still
/// running then is killed with its process group (a child of its, left
/// holding the output, cannot keep this waiting): why, and what it had
/// said, as the error.
pub(crate) fn run_within(mut c: Command, limit: Duration) -> Result<(bool, String), String> {
    use std::io::Read;
    use std::os::unix::process::CommandExt;
    use std::sync::{Arc, Mutex};
    let mut ch = c
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let drain = |mut p: Box<dyn Read + Send>| {
        let got = Arc::new(Mutex::new(Vec::new()));
        let g2 = got.clone();
        let t = std::thread::spawn(move || {
            let mut buf = [0u8; 8192];
            while let Ok(n @ 1..) = p.read(&mut buf) {
                g2.lock().unwrap().extend_from_slice(&buf[..n]);
            }
        });
        (got, t)
    };
    let out = drain(Box::new(ch.stdout.take().unwrap()));
    let err = drain(Box::new(ch.stderr.take().unwrap()));
    let said = || {
        let o = out.0.lock().unwrap();
        let e = err.0.lock().unwrap();
        format!(
            "{}{}",
            String::from_utf8_lossy(&o),
            String::from_utf8_lossy(&e)
        )
    };
    let t = Instant::now();
    let status = loop {
        if let Some(st) = ch.try_wait().unwrap() {
            break st;
        }
        if t.elapsed() > limit {
            let pid = rustix::process::Pid::from_raw(ch.id() as i32).unwrap();
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
            let _ = ch.wait();
            return Err(format!(
                "still running after {}s, killed: {}",
                limit.as_secs(),
                said()
            ));
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    // What is left in the pipes, unless a child keeps them open.
    let t = Instant::now();
    while !(out.1.is_finished() && err.1.is_finished()) && t.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_millis(20));
    }
    Ok((status.success(), said()))
}
