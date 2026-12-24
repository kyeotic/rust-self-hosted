//! TLS for the internal listener: its bearer key acts as the owner, so it must never
//! cross the LAN in the clear. `INTERNAL_TLS_KEY` (32 bytes hex, `myapp secrets init`) is an
//! Ed25519 seed; at startup it becomes a self-signed certificate, and clients pin its public key
//! (`curl --pinnedpubkey`, see `scripts/api`) instead of trusting a CA.

use anyhow::{Context, Result};
use base64::Engine;
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio_rustls::server::TlsStream;

/// A handshake that hasn't finished by then is dropped.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// PKCS #8 v1 for an Ed25519 seed (RFC 8410): this prefix, then the 32 seed bytes.
const PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];
/// SubjectPublicKeyInfo for an Ed25519 key (RFC 8410): this prefix, then the 32 key bytes.
const SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// The server's TLS config and its pin, `sha256//<base64 of the SPKI's SHA-256>` (the form
/// `curl --pinnedpubkey` takes; not a secret).
pub fn server_config(seed_hex: &str) -> Result<(Arc<ServerConfig>, String)> {
    let seed = unhex32(seed_hex.trim())
        .context("INTERNAL_TLS_KEY must be 32 bytes as 64 hex characters (myapp secrets init)")?;
    let mut pkcs8 = PKCS8_PREFIX.to_vec();
    pkcs8.extend_from_slice(&seed);
    let key = PrivatePkcs8KeyDer::from(pkcs8);
    let pair = rcgen::KeyPair::try_from(&key).context("INTERNAL_TLS_KEY")?;
    let cert = rcgen::CertificateParams::new(vec!["myapp-internal".to_string()])?
        .self_signed(&pair)
        .context("the internal API's certificate")?;
    let mut spki = SPKI_PREFIX.to_vec();
    spki.extend_from_slice(pair.public_key_raw());
    let pin = format!(
        "sha256//{}",
        base64::engine::general_purpose::STANDARD.encode(Sha256::digest(&spki))
    );
    let cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert.der().to_vec())],
            PrivateKeyDer::Pkcs8(key),
        )
        .context("the internal API's TLS config")?;
    Ok((Arc::new(cfg), pin))
}

fn unhex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// A TLS listener for `axum::serve`. Handshakes run in their own tasks, so a client that
/// connects and stalls doesn't hold up the others; failed ones are dropped.
pub struct TlsListener {
    rx: mpsc::Receiver<(TlsStream<TcpStream>, SocketAddr)>,
    local: SocketAddr,
}

impl TlsListener {
    pub fn new(tcp: TcpListener, cfg: Arc<ServerConfig>) -> std::io::Result<Self> {
        let local = tcp.local_addr()?;
        let acceptor = TlsAcceptor::from(cfg);
        let (tx, rx) = mpsc::channel(16);
        tokio::spawn(async move {
            loop {
                let (stream, addr) = match tcp.accept().await {
                    Ok(c) => c,
                    Err(e) => {
                        tracing::warn!(error = %e, "internal API: accept");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                if tx.is_closed() {
                    return;
                }
                let (acceptor, tx) = (acceptor.clone(), tx.clone());
                tokio::spawn(async move {
                    match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
                        Ok(Ok(tls)) => {
                            let _ = tx.send((tls, addr)).await;
                        }
                        Ok(Err(e)) => {
                            tracing::debug!(%addr, error = %e, "internal API: TLS handshake")
                        }
                        Err(_) => tracing::debug!(%addr, "internal API: TLS handshake timed out"),
                    }
                });
            }
        });
        Ok(Self { rx, local })
    }
}

impl axum::serve::Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.rx.recv().await {
            Some(c) => c,
            // The accept task only ends once this listener is gone.
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        Ok(self.local)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: &str = "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a";

    #[tokio::test]
    async fn serves_https_with_the_pinned_key_and_refuses_plain_http() {
        let (cfg, pin) = server_config(SEED).unwrap();
        // The pin from an independent derivation of the public key.
        let pk = ed25519_dalek::SigningKey::from_bytes(&[0x2a; 32]).verifying_key();
        let mut spki = SPKI_PREFIX.to_vec();
        spki.extend_from_slice(pk.as_bytes());
        let want = base64::engine::general_purpose::STANDARD.encode(Sha256::digest(&spki));
        assert_eq!(pin, format!("sha256//{want}"));

        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = tcp.local_addr().unwrap().port();
        let app = axum::Router::new().route("/healthz", axum::routing::get(|| async { "ok" }));
        tokio::spawn(axum::serve(TlsListener::new(tcp, cfg).unwrap(), app).into_future());

        // A client that stalls mid-handshake doesn't block the next one.
        let _stalled = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .tls_info(true)
            .build()
            .unwrap();
        let resp = client
            .get(format!("https://127.0.0.1:{port}/healthz"))
            .send()
            .await
            .unwrap();
        let cert = resp
            .extensions()
            .get::<reqwest::tls::TlsInfo>()
            .and_then(|i| i.peer_certificate())
            .unwrap()
            .to_vec();
        assert!(
            cert.windows(spki.len()).any(|w| w == spki),
            "the certificate carries the pinned key"
        );
        assert_eq!(resp.text().await.unwrap(), "ok");

        let plain = reqwest::get(format!("http://127.0.0.1:{port}/healthz")).await;
        assert!(plain.is_err(), "no plain HTTP on the TLS port");
    }

    #[test]
    fn a_bad_key_is_refused() {
        for bad in ["", "abc", &"g".repeat(64), &"00".repeat(31)] {
            assert!(server_config(bad).is_err(), "{bad:?}");
        }
    }
}
