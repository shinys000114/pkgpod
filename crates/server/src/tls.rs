// SPDX-License-Identifier: AGPL-3.0-only
//! Both listeners take the same validated certificate set at TCP accept.
//! Existing handshakes and HTTP connections retain their original configuration.
use super::startup::Flags;
use axum::serve::Listener;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashSet},
    fs, io,
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::watch,
    task::JoinSet,
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        ServerConfig,
        client::verify_server_name,
        pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject},
        server::{ClientHello, ParsedCertificate, ResolvesServerCert},
        sign::CertifiedKey,
    },
    server::TlsStream,
};
use x509_cert::{Certificate, der::Decode};

pub(super) type Certificates = watch::Receiver<TlsAcceptor>;

#[derive(Debug)]
struct Names {
    default: Arc<CertifiedKey>,
    extra: BTreeMap<String, Arc<CertifiedKey>>,
}

impl ResolvesServerCert for Names {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let selected = hello
            .server_name()
            .and_then(|s| self.extra.get(&s.to_ascii_lowercase()));
        Some(selected.unwrap_or(&self.default).clone())
    }
}

pub(super) fn valid_name(name: &str) -> bool {
    !name.ends_with('.') && ServerName::try_from(name).is_ok()
}

fn sni(value: &str) -> Option<(&str, &str, &str)> {
    let (name, files) = value.split_once('=')?;
    let (cert, key) = files.split_once(',')?;
    if !matches!(ServerName::try_from(name), Ok(ServerName::DnsName(_)))
        || name.ends_with('.')
        || cert.trim().is_empty()
        || key.trim().is_empty()
        || key.contains(',')
    {
        return None;
    }
    Some((name, cert, key))
}

pub(super) fn sni_name(value: &str) -> Option<&str> {
    sni(value).map(|(name, _, _)| name)
}

pub(super) fn warning_days(value: &str) -> Result<Vec<u32>, String> {
    let mut days = value
        .split(',')
        .map(|v| {
            v.trim()
                .parse::<u32>()
                .ok()
                .filter(|&d| d > 0)
                .ok_or_else(|| "Expected positive TLS warning days".to_owned())
        })
        .collect::<Result<Vec<_>, _>>()?;
    days.sort_unstable();
    days.dedup();
    Ok(days)
}

struct Pair {
    name: Option<String>,
    cert: PathBuf,
    key: PathBuf,
}

struct Files {
    pairs: Vec<Pair>,
    interval: Option<Duration>,
    days: Vec<u32>,
}

pub(super) fn validate(flags: &Flags) -> Result<(), String> {
    Files::settings(flags).map(|_| ())
}

impl Files {
    fn settings(flags: &Flags) -> Result<Option<Self>, String> {
        let extra = flags.tls_sni.as_deref().unwrap_or_default();
        let (Some(cert), Some(key)) = (&flags.tls_cert, &flags.tls_key) else {
            if !extra.is_empty()
                || flags.tls_name.is_some()
                || flags.tls_reload_seconds.is_some()
                || flags.tls_warn_days.is_some()
            {
                return Err("TLS options require --tls-cert and --tls-key".into());
            }
            return Ok(None);
        };
        let mut seen = HashSet::new();
        let default = flags.tls_name.as_ref().map(|s| s.to_ascii_lowercase());
        if let Some(name) = &default {
            seen.insert(name.clone());
        }
        let mut pairs = vec![Pair {
            name: default,
            cert: cert.clone(),
            key: key.clone(),
        }];
        for item in extra {
            let (name, cert, key) = sni(item).ok_or("Expected --tls-sni NAME=CERT,KEY")?;
            let name = name.to_ascii_lowercase();
            if !seen.insert(name.clone()) {
                return Err(format!("Duplicate TLS name {name}"));
            }
            pairs.push(Pair {
                name: Some(name),
                cert: cert.into(),
                key: key.into(),
            });
        }
        Ok(Some(Self {
            pairs,
            interval: flags.tls_reload_seconds.map(Duration::from_secs),
            days: warning_days(flags.tls_warn_days.as_deref().unwrap_or("30,14,7,1"))?,
        }))
    }

    // Read every pair once. A failed or partial update cannot replace a
    // different name's certificate or the common fallback.
    fn load(&self, active: Option<[u8; 32]>) -> Result<Option<Generation>, String> {
        let mut digest = Sha256::new();
        let mut material = Vec::new();
        for pair in &self.pairs {
            let label = pair.name.as_deref().unwrap_or("default");
            let cert = fs::read(&pair.cert)
                .map_err(|e| format!("TLS {label}: cannot read certificate ({})", e.kind()))?;
            let key = fs::read(&pair.key)
                .map_err(|e| format!("TLS {label}: cannot read key ({})", e.kind()))?;
            for value in [&cert, &key] {
                digest.update(value.len().to_be_bytes());
                digest.update(value);
            }
            material.push((pair.name.as_deref(), cert, key));
        }
        let hash: [u8; 32] = digest.finalize().into();
        if active == Some(hash) {
            return Ok(None);
        }
        let builder = ServerConfig::builder();
        let mut fallback = None;
        let mut extra = BTreeMap::new();
        let mut expiry = Vec::new();
        let now = UnixTime::now().as_secs();
        for (name, pem, key) in material {
            let label = name.unwrap_or("default");
            let chain = CertificateDer::pem_slice_iter(&pem)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| format!("TLS {label}: invalid PEM certificate chain"))?;
            let key = PrivateKeyDer::from_pem_slice(&key)
                .map_err(|_| format!("TLS {label}: invalid PEM key"))?;
            let certified =
                CertifiedKey::from_der(chain, key, builder.crypto_provider()).map_err(|_| {
                    format!("TLS {label}: check the certificate and matching private key")
                })?;
            certified
                .keys_match()
                .map_err(|_| format!("TLS {label}: cannot verify matching private key"))?;
            if let Some(name) = name {
                let leaf = ParsedCertificate::try_from(&certified.cert[0])
                    .map_err(|_| format!("TLS {name}: invalid certificate"))?;
                let target = ServerName::try_from(name).map_err(|_| "Invalid TLS target name")?;
                verify_server_name(&leaf, &target)
                    .map_err(|_| format!("TLS {name}: certificate does not cover this name"))?;
            }
            let mut expires = u64::MAX;
            for der in &certified.cert {
                let cert = Certificate::from_der(der.as_ref())
                    .map_err(|_| format!("TLS {label}: invalid X.509 certificate"))?;
                let validity = cert.tbs_certificate().validity();
                let start = validity.not_before.to_unix_duration().as_secs();
                let end = validity.not_after.to_unix_duration().as_secs();
                if start > now {
                    return Err(format!(
                        "TLS {label}: certificate not valid until {}",
                        validity.not_before
                    ));
                }
                if now >= end {
                    return Err(format!(
                        "TLS {label}: certificate expired at {}",
                        validity.not_after
                    ));
                }
                expires = expires.min(end);
            }
            expiry.push(Expiry {
                name: label.into(),
                expires,
                warning: None,
            });
            if fallback.is_none() {
                fallback = Some(Arc::new(certified));
            } else {
                extra.insert(label.into(), Arc::new(certified));
            }
        }
        let resolver = Names {
            default: fallback.ok_or("Missing default certificate")?,
            extra,
        };
        let mut server = builder
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(resolver));
        server.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Some(Generation {
            acceptor: Arc::new(server).into(),
            hash,
            expiry,
        }))
    }
}

struct Expiry {
    name: String,
    expires: u64,
    warning: Option<u32>,
}

struct Generation {
    acceptor: TlsAcceptor,
    hash: [u8; 32],
    expiry: Vec<Expiry>,
}

impl Generation {
    fn warn(&mut self, days: &[u32]) {
        let now = UnixTime::now().as_secs();
        for entry in &mut self.expiry {
            let left = entry.expires.saturating_sub(now);
            let level = if left == 0 {
                Some(0)
            } else {
                days.iter().copied().find(|&d| left <= u64::from(d) * 86400)
            };
            if level != entry.warning {
                match level {
                    Some(0) => eprintln!("TLS {}: active certificate expired", entry.name),
                    Some(n) => eprintln!(
                        "TLS {}: active certificate expires within {n} day(s)",
                        entry.name
                    ),
                    None => (),
                }
                entry.warning = level;
            }
        }
    }
}

pub(super) fn check(flags: &Flags) -> Result<Option<String>, String> {
    let Some(files) = Files::settings(flags)? else {
        return Ok(None);
    };
    let current = files
        .load(None)?
        .expect("initial load always builds a generation");
    let summary = current
        .expiry
        .iter()
        .map(|entry| {
            let end =
                httpdate::fmt_http_date(std::time::UNIX_EPOCH + Duration::from_secs(entry.expires));
            format!("{} valid until {end}", entry.name)
        })
        .collect::<Vec<_>>()
        .join(", ");
    let change = match files.interval {
        Some(period) => format!(
            "check every {}s for new connections only, existing connections stay open",
            period.as_secs()
        ),
        None => "restart to replace files".into(),
    };
    Ok(Some(format!("{summary}. {change}")))
}

pub(super) fn start(flags: &Flags) -> Result<Option<Certificates>, String> {
    let Some(files) = Files::settings(flags)? else {
        return Ok(None);
    };
    let mut current = files
        .load(None)?
        .expect("initial load always builds a generation");
    current.warn(&files.days);
    let (tx, rx) = watch::channel(current.acceptor.clone());
    tokio::spawn(refresh(Arc::new(files), current, tx));
    Ok(Some(rx))
}

async fn refresh(files: Arc<Files>, mut current: Generation, tx: watch::Sender<TlsAcceptor>) {
    let mut failed = None;
    loop {
        tokio::select! {
            _=tx.closed()=>return,
            _=tokio::time::sleep(files.interval.unwrap_or(Duration::from_secs(60)))=>{}
        }
        if files.interval.is_some() {
            let input = files.clone();
            let hash = current.hash;
            let result = tokio::task::spawn_blocking(move || input.load(Some(hash)))
                .await
                .unwrap_or_else(|_| Err("TLS reload worker stopped".into()));
            match result {
                Ok(next) => {
                    if let Some(next) = next {
                        if tx.send(next.acceptor.clone()).is_err() {
                            return;
                        }
                        current = next;
                        eprintln!("TLS certificates replaced for new connections");
                    } else if failed.is_some() {
                        eprintln!("TLS certificate files restored");
                    }
                    failed = None;
                }
                Err(reason) => {
                    if failed.as_ref() != Some(&reason) {
                        eprintln!("TLS reload failed, keeping the active certificates: {reason}");
                        failed = Some(reason);
                    }
                }
            }
        }
        current.warn(&files.days);
    }
}

pub(crate) struct Tls {
    tcp: TcpListener,
    acceptor: Certificates,
    pending: JoinSet<Option<(TlsStream<TcpStream>, SocketAddr)>>,
}

impl Tls {
    pub fn new(tcp: TcpListener, acceptor: Certificates) -> Self {
        Self {
            tcp,
            acceptor,
            pending: JoinSet::new(),
        }
    }
}
impl Listener for Tls {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;
    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.tcp.local_addr()
    }
    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            tokio::select! {
                next=self.pending.join_next(),if !self.pending.is_empty()=>{
                    if let Some(Ok(Some(connection)))=next {return connection;}
                },
                (stream,addr)=Listener::accept(&mut self.tcp), if self.pending.len()<64=>{
                    let acceptor=self.acceptor.borrow().clone();
                    self.pending.spawn(async move{
                        let tls=tokio::time::timeout(Duration::from_secs(10),acceptor.accept(stream)).await.ok()?.ok()?;
                        Some((tls,addr))
                    });
                }
            }
        }
    }
}
