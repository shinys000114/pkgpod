// SPDX-License-Identifier: AGPL-3.0-only
#![forbid(unsafe_code)]
//! Both the CLI and the server can be run in a minimal container with no
//! system trust store. Only load system roots when HTTPS is configured.
pub fn builder(https: bool) -> reqwest::ClientBuilder {
    let builder = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none());
    if https {
        return builder;
    }
    // No trust anchors for HTTP-only clients. An accidental HTTPS request
    // must fail verification, even if a server presents a valid certificate.
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    builder.tls_backend_preconfigured(config)
}
