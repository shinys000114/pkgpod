// SPDX-License-Identifier: AGPL-3.0-only
//! Accept several handshakes concurrently while bounding sockets awaiting
//! their first complete request. A stalled handshake never blocks HTTP.
use axum::serve::Listener;
use std::{io, net::SocketAddr, path::Path, sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    task::JoinSet,
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    },
    server::TlsStream,
};

pub(crate) struct Tls {
    tcp: TcpListener,
    acceptor: TlsAcceptor,
    pending: JoinSet<Option<(TlsStream<TcpStream>, SocketAddr)>>,
}

impl Tls {
    pub fn load(
        tcp: TcpListener,
        cert: &Path,
        key: &Path,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let chain = CertificateDer::pem_file_iter(cert)?.collect::<Result<Vec<_>, _>>()?;
        let key = PrivateKeyDer::from_pem_file(key)?;
        let mut server = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(chain, key)?;
        server.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            tcp,
            acceptor: Arc::new(server).into(),
            pending: JoinSet::new(),
        })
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
                    let acceptor=self.acceptor.clone();
                    self.pending.spawn(async move{
                        let tls=tokio::time::timeout(Duration::from_secs(10),acceptor.accept(stream)).await.ok()?.ok()?;
                        Some((tls,addr))
                    });
                }
            }
        }
    }
}
