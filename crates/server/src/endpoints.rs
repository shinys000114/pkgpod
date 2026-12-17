// SPDX-License-Identifier: AGPL-3.0-only
//! Bind a role on one or both loopback families before opening the catalog.
use super::{App, auth, tls, traffic};
use axum::Router;
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};
use tokio::{net::TcpListener, sync::watch};

pub(super) fn peer(addr: SocketAddr) -> io::Result<SocketAddr> {
    let ip = match addr.ip() {
        IpAddr::V4(ip) if ip == Ipv4Addr::LOCALHOST => IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V6(ip) if ip == Ipv6Addr::LOCALHOST => IpAddr::V4(Ipv4Addr::LOCALHOST),
        _ => return Err(io::Error::other("Dual stack requires 127.0.0.1 or ::1")),
    };
    Ok(SocketAddr::new(ip, addr.port()))
}

pub(super) struct Bound {
    primary: TcpListener,
    secondary: Option<TcpListener>,
}

impl Bound {
    pub async fn bind(addr: SocketAddr, dual: bool) -> io::Result<Self> {
        let primary = TcpListener::bind(addr).await?;
        let secondary = if dual {
            let other = peer(primary.local_addr()?)?;
            Some(TcpListener::bind(other).await.map_err(|e| {
                io::Error::new(e.kind(), format!("Cannot bind companion {other}: {e}"))
            })?)
        } else {
            None
        };
        Ok(Self { primary, secondary })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.primary.local_addr()
    }

    pub async fn run(
        self,
        tls: Option<tls::Certificates>,
        router: Router<App>,
        service: App,
        shutdown: watch::Receiver<()>,
    ) -> io::Result<()> {
        let router = router
            .layer(axum::middleware::from_fn_with_state(
                service.clone(),
                traffic::govern,
            ))
            .layer(axum::middleware::map_response(auth::no_store))
            .with_state(service);
        if let Some(other) = self.secondary {
            tokio::try_join!(
                endpoint(self.primary, tls.clone(), router.clone(), shutdown.clone()),
                endpoint(other, tls, router, shutdown)
            )?;
            Ok(())
        } else {
            endpoint(self.primary, tls, router, shutdown).await
        }
    }
}

async fn endpoint(
    listener: TcpListener,
    tls: Option<tls::Certificates>,
    router: Router,
    mut shutdown: watch::Receiver<()>,
) -> io::Result<()> {
    let signal = async move {
        let _ = shutdown.changed().await;
    };
    if let Some(acceptor) = tls {
        axum::serve(
            tls::Tls::new(listener, acceptor),
            router.into_make_service_with_connect_info::<super::delegation::Peer>(),
        )
        .with_graceful_shutdown(signal)
        .await
    } else {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<super::delegation::Peer>(),
        )
        .with_graceful_shutdown(signal)
        .await
    }
}

async fn signal() -> io::Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminate = signal(SignalKind::terminate())?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result,
            _ = terminate.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await
}

/// A single deadline covers all listeners, including the distribution port.
pub(super) async fn serve(
    sockets: impl Future<Output = io::Result<()>>,
    stop: watch::Sender<()>,
    stop_background: impl FnOnce(),
    seconds: u64,
) -> io::Result<()> {
    tokio::pin!(sockets);
    let signal = tokio::select! {
        // Poll the signal handlers before the listener future can announce
        // readiness or accept work. The default branch order is randomized.
        biased;
        signal = signal() => signal,
        result = &mut sockets => {
            stop_background();
            return result;
        }
    };
    stop_background();
    signal?;
    stop.send_replace(());
    tokio::time::timeout(Duration::from_secs(seconds), sockets)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP shutdown deadline expired"))?
}

// Never take the canonical origin from forwarding headers. Distribution hosts
// remain repository-specific, but cannot share the console's cookie domain.
pub(super) fn guard_origin(router: Router<App>, app: &App, management: bool) -> Router<App> {
    use axum::{
        extract::Request,
        http::{StatusCode, header},
        middleware::{Next, from_fn},
    };
    let settings = &app.startup.effective;
    if settings.production != Some(true) {
        return router;
    }
    let admin = settings
        .management_origin
        .clone()
        .expect("validated HTTPS origin");
    let host = reqwest::Url::parse(&admin)
        .unwrap()
        .host_str()
        .unwrap()
        .to_owned();
    router.layer(from_fn(move |request: Request, next: Next| {
        let raw = request
            .headers()
            .get(header::HOST)
            .and_then(|h| h.to_str().ok())
            .or_else(|| request.uri().authority().map(|a| a.as_str()))
            .unwrap_or_default();
        let allowed = raw
            .parse::<axum::http::uri::Authority>()
            .is_ok_and(|authority| {
                if raw.contains('@') {
                    return false;
                }
                if management {
                    raw.eq_ignore_ascii_case(&admin[8..])
                        || (authority.port_u16() == Some(443)
                            && authority.host().eq_ignore_ascii_case(&admin[8..]))
                } else {
                    !authority
                        .host()
                        .trim_end_matches('.')
                        .eq_ignore_ascii_case(&host)
                }
            });
        async move {
            if !allowed {
                return Err(StatusCode::MISDIRECTED_REQUEST);
            }
            let mut response = next.run(request).await;
            response.headers_mut().insert(
                header::STRICT_TRANSPORT_SECURITY,
                "max-age=31536000".parse().unwrap(),
            );
            Ok(response)
        }
    }))
}
