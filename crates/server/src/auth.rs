//! UI login: the server is a confidential OIDC client (authorization code
//! with PKCE). The session is a cookie sealed with `SESSION_KEY` (XChaCha20-Poly1305 via
//! myapp-crypto: encrypted and authenticated), and names a row in `sessions`,
//! which every request checks, so a session can be ended before its cookie expires.
//!
//! - `GET /auth/login`: state, nonce and the PKCE verifier go into a short-lived sealed cookie,
//!   then a redirect to the provider.
//! - `GET /auth/callback`: check state, exchange the code, verify the ID token (JWKS signature,
//!   issuer, audience, expiry, nonce), require a verified email in
//!   `AUTH_ALLOWED_EMAILS`, upsert the user, set the
//!   session cookie.
//! - `POST /auth/logout`: clear it.
//!
//! `AUTH_MODE=none` (dev/e2e) acts as the one local user and only binds to loopback.
//! The internal listener (`INTERNAL_BIND`) uses `Auth::Key`: a bearer key that acts as
//! the owner; the public listener never accepts it.
//! CSRF: every mutating `/api` call and the logout need `X-Requested-With: myapp-ui` (a header a
//! cross-site form can't set), in both modes.

use crate::store::Database;
use anyhow::{Context, Result, anyhow, bail};
use axum::extract::Request;
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use myapp_crypto::Key;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const CSRF_HEADER: &str = "x-requested-with";
pub const CSRF_VALUE: &str = "myapp-ui";
const SESSION_COOKIE: &str = "myapp_session";
const LOGIN_COOKIE: &str = "myapp_login";
/// 30 days, like the Access session in front (infra/access.tf).
pub const SESSION_TTL: Duration = Duration::from_secs(30 * 24 * 3600);
const LOGIN_TTL: Duration = Duration::from_secs(10 * 60);
/// Don't refetch the JWKS more often than this, whatever kids tokens claim.
const JWKS_MIN_REFRESH: Duration = Duration::from_secs(60);
/// Signature algorithms an ID token may use. Never HS* (the client secret isn't a signing key
/// here) and never `none`.
const ALGORITHMS: &[Algorithm] = &[
    Algorithm::RS256,
    Algorithm::RS384,
    Algorithm::RS512,
    Algorithm::PS256,
    Algorithm::PS384,
    Algorithm::PS512,
    Algorithm::ES256,
    Algorithm::ES384,
    Algorithm::EdDSA,
];

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

// ---- sealed cookies ------------------------------------------------------------------------

/// The logged-in user, carried in the session cookie. `sid` names the session's row,
/// which every request checks.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Session {
    pub sid: String,
    pub uid: String,
    pub email: Option<String>,
    pub name: Option<String>,
    pub exp: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct LoginState {
    state: String,
    nonce: String,
    verifier: String,
    exp: u64,
    /// The page to return to after the login ([`local_path`]).
    #[serde(default)]
    to: String,
}

/// Where a login returns to: a path on this site (`/items/…`), else `/`. Never another
/// origin (`//host`, `/\host`, `https:…`: an open redirect) nor `/auth/…` (a login loop).
pub fn local_path(to: &str) -> String {
    let ok = to.starts_with('/')
        && !to.starts_with("//")
        && !to.starts_with("/auth")
        && !to.contains('\\')
        && !to.chars().any(char::is_control);
    if ok { to.to_string() } else { "/".to_string() }
}

fn random_token() -> String {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).expect("OS RNG");
    B64.encode(b)
}

fn nonce24() -> [u8; myapp_crypto::NONCE_LEN] {
    let mut n = [0u8; myapp_crypto::NONCE_LEN];
    getrandom::fill(&mut n).expect("OS RNG");
    n
}

/// `purpose` is the AAD, so a login cookie can never be replayed as a session (or vice versa).
fn seal<T: Serialize>(key: &Key, purpose: &str, value: &T) -> String {
    let json = serde_json::to_vec(value).expect("serializable");
    key.seal(&json, purpose.as_bytes(), nonce24())
}

fn open<T: DeserializeOwned>(key: &Key, purpose: &str, sealed: &str) -> Option<T> {
    let bytes = key.open(sealed, purpose.as_bytes()).ok()?;
    serde_json::from_slice(&bytes).ok()
}

pub fn seal_session(key: &Key, s: &Session) -> String {
    seal(key, "myapp/session/v1", s)
}

/// An unexpired session from the cookie value (its row still has to be checked).
pub fn open_session(key: &Key, sealed: &str, now: u64) -> Option<Session> {
    open::<Session>(key, "myapp/session/v1", sealed).filter(|s| s.exp > now)
}

fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.to_string())
}

fn set_cookie(name: &str, value: &str, path: &str, max_age: Duration) -> String {
    format!(
        "{name}={value}; Path={path}; Max-Age={}; HttpOnly; Secure; SameSite=Lax",
        max_age.as_secs()
    )
}

// ---- configuration ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct OidcConfig {
    pub issuer: String,
    pub client_id: String,
    /// `None`: a public client (PKCE only; `client_id` goes in the token request body).
    /// Otherwise `client_secret_basic`.
    pub client_secret: Option<String>,
    /// e.g. `https://myapp.example.com`; the callback is `{public_url}/auth/callback`.
    pub public_url: String,
    /// Who may log in. The provider may serve other apps too, so a valid login isn't enough.
    pub allowed_emails: Vec<String>,
    pub session_key: Key,
    /// Cloudflare Access in front of the public listener: its team domain
    /// (`team.cloudflareaccess.com`, the token issuer) and the app's AUD tag.
    pub access_team_domain: String,
    pub access_aud: String,
}

impl OidcConfig {
    fn redirect_uri(&self) -> String {
        format!("{}/auth/callback", self.public_url.trim_end_matches('/'))
    }
}

#[derive(Clone)]
pub enum Auth {
    /// Dev/e2e: every request is this user.
    None {
        local_user: String,
    },
    Oidc(Arc<Oidc>),
    /// The internal port: `Authorization: Bearer <key>` acts as `user` (the owner).
    /// Never used on the public listener, which ignores `Authorization`.
    Key {
        key: Arc<str>,
        user: String,
    },
}

pub struct Oidc {
    cfg: OidcConfig,
    http: reqwest::Client,
    provider: tokio::sync::Mutex<Option<Provider>>,
    /// Cloudflare Access's signing keys and when they were fetched.
    access_keys: tokio::sync::Mutex<Option<(JwkSet, Instant)>>,
}

#[derive(Clone)]
struct Provider {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    jwks: JwkSet,
    jwks_at: Instant,
}

#[derive(Deserialize)]
struct Discovery {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
}

#[derive(Deserialize)]
struct TokenResponse {
    id_token: String,
}

/// The ID token claims we use (iss/aud/exp are checked by `jsonwebtoken`).
#[derive(Debug, Deserialize)]
pub struct IdClaims {
    pub sub: String,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub email_verified: bool,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub nonce: Option<String>,
}

impl IdClaims {
    /// Whether the verified email is in `allowed` (case-insensitive). An unverified one never
    /// counts: anyone could have signed up with it.
    fn allowed(&self, allowed: &[String]) -> bool {
        self.email_verified
            && self
                .email
                .as_deref()
                .is_some_and(|e| allowed.iter().any(|a| a.eq_ignore_ascii_case(e)))
    }
}

fn same_issuer(a: &str, b: &str) -> bool {
    a.trim_end_matches('/') == b.trim_end_matches('/')
}

/// Verify a JWT's signature (by `kid` from `jwks`, an accepted algorithm), issuer, audience and
/// expiry, and return its claims.
fn verify_jwt<T: DeserializeOwned>(
    token: &str,
    jwks: &JwkSet,
    issuer: &str,
    audience: &str,
) -> Result<T> {
    let head = jsonwebtoken::decode_header(token).context("token header")?;
    if !ALGORITHMS.contains(&head.alg) {
        bail!("token algorithm {:?} not accepted", head.alg);
    }
    let jwk = match &head.kid {
        Some(kid) => jwks.find(kid),
        None if jwks.keys.len() == 1 => jwks.keys.first(),
        None => None,
    }
    .ok_or_else(|| anyhow!("no signing key {:?} in the JWKS", head.kid))?;
    let key = DecodingKey::from_jwk(jwk).context("JWKS key")?;
    let mut v = Validation::new(head.alg);
    v.algorithms = vec![head.alg];
    v.set_issuer(&[issuer]);
    v.set_audience(&[audience]);
    v.leeway = 60;
    v.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    Ok(jsonwebtoken::decode::<T>(token, &key, &v)
        .context("token rejected")?
        .claims)
}

/// Verify an ID token against a key set: signature, issuer, audience, expiry and nonce.
pub fn verify_id_token(
    token: &str,
    jwks: &JwkSet,
    issuer: &str,
    client_id: &str,
    nonce: &str,
) -> Result<IdClaims> {
    let claims: IdClaims = verify_jwt(token, jwks, issuer, client_id)?;
    if claims.nonce.as_deref() != Some(nonce) {
        bail!("ID token nonce doesn't match this login");
    }
    Ok(claims)
}

/// The header Cloudflare Access adds to every request it lets through to the origin.
pub const ACCESS_HEADER: &str = "cf-access-jwt-assertion";

/// Verify a Cloudflare Access token: signed by the team's keys, issued by the team
/// domain, for this app's AUD tag, not expired.
pub fn verify_access_token(token: &str, jwks: &JwkSet, team_domain: &str, aud: &str) -> Result<()> {
    verify_jwt::<serde_json::Value>(token, jwks, &format!("https://{team_domain}"), aud).map(|_| ())
}

impl Oidc {
    pub fn new(cfg: OidcConfig) -> Result<Self> {
        Ok(Self {
            cfg,
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(15))
                .build()?,
            provider: tokio::sync::Mutex::new(None),
            access_keys: tokio::sync::Mutex::new(None),
        })
    }

    /// Cloudflare Access's keys, fetched on first use; refetched (at most once a minute) when
    /// `refresh`, for a token signed by a key we don't have yet (Access rotates them).
    async fn access_keys(&self, refresh: bool) -> Result<JwkSet> {
        let mut k = self.access_keys.lock().await;
        let stale = match &*k {
            None => true,
            Some((_, at)) => refresh && at.elapsed() >= JWKS_MIN_REFRESH,
        };
        if stale {
            let url = format!(
                "https://{}/cdn-cgi/access/certs",
                self.cfg.access_team_domain
            );
            let jwks = self.get_json(&url).await.context("Access certs")?;
            *k = Some((jwks, Instant::now()));
        }
        Ok(k.as_ref().expect("set above").0.clone())
    }

    /// Whether the request came through Cloudflare Access: a valid token in `ACCESS_HEADER`.
    /// An error means Access's keys couldn't be fetched.
    pub async fn came_through_access(&self, headers: &HeaderMap) -> Result<bool> {
        let Some(token) = headers.get(ACCESS_HEADER).and_then(|v| v.to_str().ok()) else {
            return Ok(false);
        };
        let (team, aud) = (&self.cfg.access_team_domain, &self.cfg.access_aud);
        if verify_access_token(token, &self.access_keys(false).await?, team, aud).is_ok() {
            return Ok(true);
        }
        Ok(verify_access_token(token, &self.access_keys(true).await?, team, aud).is_ok())
    }

    pub fn session_key(&self) -> &Key {
        &self.cfg.session_key
    }

    async fn get_json<T: DeserializeOwned>(&self, url: &str) -> Result<T> {
        let resp = self.http.get(url).send().await?;
        anyhow::ensure!(resp.status().is_success(), "{url}: HTTP {}", resp.status());
        Ok(resp.json().await?)
    }

    /// Discovery and JWKS, fetched on first use (the provider may be down when we start).
    async fn provider(&self, refresh_jwks: bool) -> Result<Provider> {
        let mut p = self.provider.lock().await;
        if p.is_none() {
            let url = format!(
                "{}/.well-known/openid-configuration",
                self.cfg.issuer.trim_end_matches('/')
            );
            let d: Discovery = self.get_json(&url).await.context("OIDC discovery")?;
            anyhow::ensure!(
                same_issuer(&d.issuer, &self.cfg.issuer),
                "discovery issuer {} doesn't match OIDC_ISSUER {}",
                d.issuer,
                self.cfg.issuer
            );
            let jwks = self.get_json(&d.jwks_uri).await.context("OIDC JWKS")?;
            *p = Some(Provider {
                issuer: d.issuer,
                authorization_endpoint: d.authorization_endpoint,
                token_endpoint: d.token_endpoint,
                jwks_uri: d.jwks_uri,
                jwks,
                jwks_at: Instant::now(),
            });
        } else if refresh_jwks {
            let cur = p.as_mut().expect("checked");
            if cur.jwks_at.elapsed() >= JWKS_MIN_REFRESH {
                cur.jwks = self.get_json(&cur.jwks_uri).await.context("OIDC JWKS")?;
                cur.jwks_at = Instant::now();
            }
        }
        Ok(p.clone().expect("set above"))
    }

    /// `/auth/login?to=<path>`: the redirect to the provider plus the login-state cookie, which
    /// keeps `to` for the callback.
    pub async fn login(&self, to: &str) -> Result<Response> {
        let p = self.provider(false).await?;
        let st = LoginState {
            state: random_token(),
            nonce: random_token(),
            verifier: random_token(),
            exp: now() + LOGIN_TTL.as_secs(),
            to: local_path(to),
        };
        let challenge = B64.encode(Sha256::digest(st.verifier.as_bytes()));
        let url = reqwest::Url::parse_with_params(
            &p.authorization_endpoint,
            &[
                ("response_type", "code"),
                ("client_id", self.cfg.client_id.as_str()),
                ("redirect_uri", self.cfg.redirect_uri().as_str()),
                ("scope", "openid email profile"),
                ("state", st.state.as_str()),
                ("nonce", st.nonce.as_str()),
                ("code_challenge", challenge.as_str()),
                ("code_challenge_method", "S256"),
            ],
        )?;
        let c = set_cookie(
            LOGIN_COOKIE,
            &seal(&self.cfg.session_key, "myapp/login/v1", &st),
            "/auth",
            LOGIN_TTL,
        );
        Ok(([(header::SET_COOKIE, c)], Redirect::to(url.as_str())).into_response())
    }

    /// `/auth/callback`: returns the session to set and the path to return to, or why the login
    /// is refused.
    pub async fn callback(
        &self,
        db: &Database,
        headers: &HeaderMap,
        code: &str,
        state: &str,
    ) -> Result<(Session, String)> {
        let st: LoginState = cookie(headers, LOGIN_COOKIE)
            .and_then(|c| open(&self.cfg.session_key, "myapp/login/v1", &c))
            .filter(|s: &LoginState| s.exp > now())
            .ok_or_else(|| anyhow!("login expired or started in another browser; try again"))?;
        anyhow::ensure!(
            ct_eq(st.state.as_bytes(), state.as_bytes()),
            "login state doesn't match"
        );
        let p = self.provider(false).await?;
        let mut req = self.http.post(&p.token_endpoint);
        if let Some(secret) = &self.cfg.client_secret {
            req = req.basic_auth(&self.cfg.client_id, Some(secret));
        }
        let resp = req
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", self.cfg.redirect_uri().as_str()),
                ("code_verifier", st.verifier.as_str()),
                ("client_id", self.cfg.client_id.as_str()),
            ])
            .send()
            .await
            .context("token request")?;
        anyhow::ensure!(
            resp.status().is_success(),
            "token endpoint: HTTP {}",
            resp.status()
        );
        let tokens: TokenResponse = resp.json().await.context("token response")?;
        let verify = |jwks: &JwkSet| {
            verify_id_token(
                &tokens.id_token,
                jwks,
                &p.issuer,
                &self.cfg.client_id,
                &st.nonce,
            )
        };
        let claims = match verify(&p.jwks) {
            Ok(c) => c,
            // The provider may have rotated its signing key: refetch the JWKS once.
            Err(_) => verify(&self.provider(true).await?.jwks)?,
        };
        anyhow::ensure!(
            claims.allowed(&self.cfg.allowed_emails),
            "this account may not use this app"
        );
        let uid = db
            .upsert_oidc_user(&claims.sub, claims.email.as_deref(), claims.name.as_deref())
            .await?;
        tracing::info!(user = %uid, "login");
        let exp = now() + SESSION_TTL.as_secs();
        // This browser's previous session (if it was this user's) ends: a login rotates it.
        let previous = cookie(headers, SESSION_COOKIE)
            .and_then(|c| open::<Session>(&self.cfg.session_key, "myapp/session/v1", &c))
            .filter(|s| s.uid == uid)
            .map(|s| s.sid);
        let sid = db
            .start_session(&uid, exp as i64, previous.as_deref(), now() as i64)
            .await?;
        let session = Session {
            sid,
            uid,
            email: claims.email,
            name: claims.name,
            exp,
        };
        Ok((session, local_path(&st.to)))
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub fn session_cookie(key: &Key, s: &Session) -> String {
    set_cookie(SESSION_COOKIE, &seal_session(key, s), "/", SESSION_TTL)
}

pub fn clear_cookies() -> [(header::HeaderName, String); 2] {
    [
        (
            header::SET_COOKIE,
            set_cookie(SESSION_COOKIE, "", "/", Duration::ZERO),
        ),
        (
            header::SET_COOKIE,
            set_cookie(LOGIN_COOKIE, "", "/auth", Duration::ZERO),
        ),
    ]
}

impl Auth {
    /// The current session, if any. With OIDC, the cookie's session must still be live in the
    /// database: not ended, not expired.
    pub async fn session(&self, db: &Database, headers: &HeaderMap) -> Option<Session> {
        match self {
            Auth::None { local_user } => Some(Session {
                sid: "local".into(),
                uid: local_user.clone(),
                email: None,
                name: None,
                exp: u64::MAX,
            }),
            Auth::Oidc(o) => {
                let s = open_session(&o.cfg.session_key, &cookie(headers, SESSION_COOKIE)?, now())?;
                match db.live_session(&s.uid, &s.sid, now() as i64).await {
                    Ok(live) => live.then_some(s),
                    Err(e) => {
                        tracing::error!(error = %e, "session lookup");
                        None
                    }
                }
            }
            Auth::Key { key, user } => bearer(headers)
                .filter(|k| ct_eq(k.as_bytes(), key.as_bytes()))
                .map(|_| Session {
                    sid: "key".into(),
                    uid: user.clone(),
                    email: None,
                    name: None,
                    exp: u64::MAX,
                }),
        }
    }

    pub fn mode(&self) -> &'static str {
        match self {
            Auth::None { .. } => "none",
            Auth::Oidc(_) => "oidc",
            Auth::Key { .. } => "key",
        }
    }
}

/// The token of an `Authorization: Bearer <token>` header (scheme case-insensitive).
fn bearer(headers: &HeaderMap) -> Option<&str> {
    let v = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = v.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("bearer")
        .then(|| token.trim())
        .filter(|t| !t.is_empty())
}

/// `INTERNAL_API_KEY` must be long enough to be a password nobody guesses.
pub const MIN_KEY_LEN: usize = 32;

/// Middleware: mutating requests need the CSRF header.
pub async fn require_csrf_header(req: Request, next: Next) -> Response {
    let safe = matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    let ok = req
        .headers()
        .get(CSRF_HEADER)
        .is_some_and(|v| v.as_bytes() == CSRF_VALUE.as_bytes());
    if safe || ok {
        next.run(req).await
    } else {
        (
            StatusCode::FORBIDDEN,
            axum::Json(myapp_api::ApiError {
                error: format!("missing {CSRF_HEADER}: {CSRF_VALUE} header"),
            }),
        )
            .into_response()
    }
}

/// `AUTH_MODE=none` has no login, so it must not be reachable from the network.
pub fn check_bind_for_none(bind: &str) -> Result<()> {
    let addr: std::net::SocketAddr = bind
        .parse()
        .with_context(|| format!("BIND {bind:?} must be ip:port"))?;
    anyhow::ensure!(
        addr.ip().is_loopback(),
        "AUTH_MODE=none has no login, so it only binds to loopback (BIND={bind}). Use AUTH_MODE=oidc, or BIND=127.0.0.1:<port> for development"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{EncodingKey, Header, encode};

    const ISS: &str = "https://id.example.test";
    /// A deterministic Ed25519 test key (the "provider's" signing key), built in code so no
    /// private key file is committed. Verification is algorithm-agnostic (key from the JWK).
    const SEED: [u8; 32] = [42; 32];

    fn signing_key() -> EncodingKey {
        // PKCS#8 v1 wrapping of an Ed25519 seed (RFC 8410).
        let mut der = vec![
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        der.extend_from_slice(&SEED);
        EncodingKey::from_ed_der(&der)
    }

    fn token(claims: serde_json::Value, kid: Option<&str>, alg: Algorithm) -> String {
        let mut h = Header::new(alg);
        h.kid = kid.map(str::to_string);
        encode(&h, &claims, &signing_key()).unwrap()
    }

    fn claims() -> serde_json::Value {
        serde_json::json!({
            "iss": ISS, "aud": "client", "sub": "user-1", "exp": now() + 300,
            "nonce": "N", "email": "a@x.test", "email_verified": true,
        })
    }

    fn jwks() -> JwkSet {
        let public = ed25519_dalek::SigningKey::from_bytes(&SEED).verifying_key();
        serde_json::from_value(serde_json::json!({"keys": [{
            "kty": "OKP", "crv": "Ed25519", "kid": "test", "use": "sig", "alg": "EdDSA",
            "x": B64.encode(public.to_bytes()),
        }]}))
        .unwrap()
    }

    #[test]
    fn valid_token() {
        let t = token(claims(), Some("test"), Algorithm::EdDSA);
        let c = verify_id_token(&t, &jwks(), ISS, "client", "N").unwrap();
        assert_eq!(c.sub, "user-1");
        let allowed =
            |list: &[&str]| c.allowed(&list.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert!(allowed(&["b@x.test", "A@x.test"]));
        assert!(!allowed(&["b@x.test"]));
        assert!(!allowed(&[]));
    }

    #[test]
    fn rejects_bad_tokens() {
        let jwks = jwks();
        let ok = |c: serde_json::Value| token(c, Some("test"), Algorithm::EdDSA);
        let mut c = claims();
        c["aud"] = "other".into();
        assert!(
            verify_id_token(&ok(c), &jwks, ISS, "client", "N").is_err(),
            "audience"
        );
        let mut c = claims();
        c["iss"] = "https://evil.test".into();
        assert!(
            verify_id_token(&ok(c), &jwks, ISS, "client", "N").is_err(),
            "issuer"
        );
        let mut c = claims();
        c["exp"] = (now() - 3600).into();
        assert!(
            verify_id_token(&ok(c), &jwks, ISS, "client", "N").is_err(),
            "expired"
        );
        assert!(
            verify_id_token(&ok(claims()), &jwks, ISS, "client", "other").is_err(),
            "nonce"
        );
        let unknown_kid = token(claims(), Some("nope"), Algorithm::EdDSA);
        assert!(
            verify_id_token(&unknown_kid, &jwks, ISS, "client", "N").is_err(),
            "kid"
        );
        // Signed with the client secret as an HMAC key: never accepted.
        let hs = encode(
            &Header::new(Algorithm::HS256),
            &claims(),
            &EncodingKey::from_secret(b"client-secret"),
        )
        .unwrap();
        assert!(
            verify_id_token(&hs, &jwks, ISS, "client", "N").is_err(),
            "HS256"
        );
        // Tampered payload.
        let t = ok(claims());
        let mut parts: Vec<String> = t.split('.').map(str::to_string).collect();
        let mut c = claims();
        c["sub"] = "admin".into();
        parts[1] = B64.encode(serde_json::to_vec(&c).unwrap());
        assert!(
            verify_id_token(&parts.join("."), &jwks, ISS, "client", "N").is_err(),
            "tampered"
        );
    }

    #[tokio::test]
    async fn only_valid_access_tokens_pass() {
        let team = "team.example.test";
        let oidc = Oidc::new(OidcConfig {
            issuer: ISS.into(),
            client_id: "client".into(),
            client_secret: None,
            public_url: "https://myapp.example.test".into(),
            allowed_emails: vec!["me@x.test".into()],
            session_key: Key::from_bytes(&[9; 32]),
            access_team_domain: team.into(),
            access_aud: "app-aud".into(),
        })
        .unwrap();
        // Keys "just fetched", so nothing here goes to the network.
        *oidc.access_keys.lock().await = Some((jwks(), Instant::now()));
        let access = |c: serde_json::Value| {
            let mut h = HeaderMap::new();
            let t = token(c, Some("test"), Algorithm::EdDSA);
            h.insert(ACCESS_HEADER, t.parse().unwrap());
            h
        };
        // What Access sends: aud is a list, iss is the team domain.
        let good = || {
            serde_json::json!({
                "iss": format!("https://{team}"), "aud": ["app-aud"], "sub": "u",
                "exp": now() + 300, "email": "a@x.test", "type": "app",
            })
        };
        assert!(oidc.came_through_access(&access(good())).await.unwrap());
        assert!(
            !oidc.came_through_access(&HeaderMap::new()).await.unwrap(),
            "no header"
        );
        let mut c = good();
        c["aud"] = serde_json::json!(["another-app"]);
        assert!(
            !oidc.came_through_access(&access(c)).await.unwrap(),
            "another Access app's token"
        );
        let mut c = good();
        c["iss"] = "https://other-team.cloudflareaccess.com".into();
        assert!(
            !oidc.came_through_access(&access(c)).await.unwrap(),
            "another team"
        );
        let mut c = good();
        c["exp"] = (now() - 3600).into();
        assert!(
            !oidc.came_through_access(&access(c)).await.unwrap(),
            "expired"
        );
        // myapp's own ID token (right signer, wrong issuer and audience) isn't an Access token.
        assert!(!oidc.came_through_access(&access(claims())).await.unwrap());
    }

    #[test]
    fn sessions_round_trip_and_expire() {
        let key = Key::from_bytes(&[7; 32]);
        let s = Session {
            sid: "S".into(),
            uid: "U".into(),
            email: Some("a@x.test".into()),
            name: None,
            exp: 1000,
        };
        let sealed = seal_session(&key, &s);
        assert_eq!(open_session(&key, &sealed, 999), Some(s.clone()));
        assert_eq!(open_session(&key, &sealed, 1000), None, "expired");
        assert_eq!(
            open_session(&Key::from_bytes(&[8; 32]), &sealed, 0),
            None,
            "other key"
        );
        // A login-state cookie can't pass as a session.
        let login = seal(
            &key,
            "myapp/login/v1",
            &LoginState {
                state: "s".into(),
                nonce: "n".into(),
                verifier: "v".into(),
                exp: u64::MAX,
                to: "/".into(),
            },
        );
        assert_eq!(open_session(&key, &login, 0), None);
    }

    #[test]
    fn login_returns_only_to_local_paths() {
        assert_eq!(local_path("/items/42"), "/items/42");
        for bad in [
            "",
            "items",
            "//evil.test/x",
            "/\\evil.test",
            "https://evil.test/",
            "/auth/login",
            "/items\n",
        ] {
            assert_eq!(local_path(bad), "/", "{bad:?}");
        }
    }

    #[test]
    fn cookie_parsing() {
        let mut h = HeaderMap::new();
        h.append(header::COOKIE, "a=1; myapp_session=abc".parse().unwrap());
        h.append(header::COOKIE, "b=2".parse().unwrap());
        assert_eq!(cookie(&h, SESSION_COOKIE).as_deref(), Some("abc"));
        assert_eq!(cookie(&h, "b").as_deref(), Some("2"));
        assert_eq!(cookie(&h, "c"), None);
    }

    /// The whole login against a fake provider: discovery, PKCE, code exchange, ID token,
    /// allowlist, user upsert, session.
    #[tokio::test]
    async fn login_flow_against_a_fake_provider() {
        use axum::routing::{get, post};
        use std::sync::Mutex;

        #[derive(Default)]
        struct Fake {
            issuer: String,
            nonce: String,
            challenge: String,
            email: String,
            verified: bool,
            secret: Option<String>,
        }
        let fake = Arc::new(Mutex::new(Fake::default()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        {
            let mut f = fake.lock().unwrap();
            f.issuer = base.clone();
            f.secret = Some("Basic Y2xpZW50OnNlY3JldA==".into()); // base64("client:secret")
        }
        let (f1, f2, b) = (fake.clone(), fake.clone(), base.clone());
        let app = axum::Router::new()
            .route(
                "/.well-known/openid-configuration",
                get(move || async move {
                    axum::Json(serde_json::json!({
                        "issuer": b, "authorization_endpoint": format!("{b}/authorize"),
                        "token_endpoint": format!("{b}/token"), "jwks_uri": format!("{b}/jwks"),
                    }))
                }),
            )
            .route("/jwks", get(|| async { axum::Json(jwks()) }))
            .route(
                "/token",
                post(move |headers: HeaderMap, body: String| async move {
                    let form: std::collections::HashMap<String, String> =
                        reqwest::Url::parse(&format!("http://x/?{body}"))
                            .unwrap()
                            .query_pairs()
                            .into_owned()
                            .collect();
                    let f = f2.lock().unwrap();
                    // PKCE: the verifier must hash to the challenge sent to /authorize.
                    let verifier = &form["code_verifier"];
                    assert_eq!(B64.encode(Sha256::digest(verifier.as_bytes())), f.challenge);
                    assert_eq!(form["code"], "the-code");
                    assert_eq!(form["grant_type"], "authorization_code");
                    assert_eq!(form["client_id"], "client");
                    // client_secret_basic, or nothing for a public client.
                    assert_eq!(
                        headers.get(header::AUTHORIZATION).map(|v| v.to_str().unwrap().to_string()),
                        f.secret
                    );
                    let claims = serde_json::json!({
                        "iss": f.issuer, "aud": "client", "sub": "sub-1", "exp": now() + 300,
                        "nonce": f.nonce, "email": f.email, "email_verified": f.verified, "name": "Me",
                    });
                    let id_token = token(
                        claims,
                        Some("test"),
                        Algorithm::EdDSA,
                    );
                    axum::Json(serde_json::json!({"id_token": id_token, "access_token": "a", "token_type": "Bearer"}))
                }),
            );
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let config = |client_secret: Option<&str>| OidcConfig {
            issuer: base.clone(),
            client_id: "client".into(),
            client_secret: client_secret.map(String::from),
            public_url: "https://myapp.example.test/".into(),
            allowed_emails: vec!["me@x.test".into()],
            session_key: Key::from_bytes(&[9; 32]),
            access_team_domain: "team.example.test".into(),
            access_aud: "aud".into(),
        };
        let oidc: &'static Oidc = Box::leak(Box::new(Oidc::new(config(Some("secret"))).unwrap()));
        let db = Database::in_memory().await;

        let start = |oidc: &'static Oidc, email: &'static str, verified: bool| {
            let fake = f1.clone();
            async move {
                let resp = oidc.login("/items/42?x=1").await.unwrap();
                let loc = resp.headers()[header::LOCATION]
                    .to_str()
                    .unwrap()
                    .to_string();
                let url = reqwest::Url::parse(&loc).unwrap();
                assert!(loc.starts_with(&format!("{}/authorize?", fake.lock().unwrap().issuer)));
                let q: std::collections::HashMap<String, String> =
                    url.query_pairs().into_owned().collect();
                assert_eq!(
                    q["redirect_uri"],
                    "https://myapp.example.test/auth/callback"
                );
                assert_eq!(q["code_challenge_method"], "S256");
                assert_eq!(q["scope"], "openid email profile");
                {
                    let mut f = fake.lock().unwrap();
                    f.nonce = q["nonce"].clone();
                    f.challenge = q["code_challenge"].clone();
                    f.email = email.into();
                    f.verified = verified;
                }
                let set = resp.headers()[header::SET_COOKIE].to_str().unwrap();
                assert!(
                    set.contains("HttpOnly")
                        && set.contains("Secure")
                        && set.contains("SameSite=Lax")
                );
                let mut h = HeaderMap::new();
                h.insert(
                    header::COOKIE,
                    set.split(';').next().unwrap().parse().unwrap(),
                );
                (h, q["state"].clone())
            }
        };

        let (h, state) = start(oidc, "me@x.test", true).await;
        assert!(
            oidc.callback(&db, &h, "the-code", "forged").await.is_err(),
            "state mismatch"
        );
        let (session, to) = oidc.callback(&db, &h, "the-code", &state).await.unwrap();
        assert_eq!(session.email.as_deref(), Some("me@x.test"));
        assert_eq!(to, "/items/42?x=1", "back to the page the login started on");
        let month = 30 * 24 * 3600;
        assert!(session.exp > now() + month - 3600 && session.exp <= now() + month);
        let live = |sid: String| {
            let (db, uid) = (db.clone(), session.uid.clone());
            async move { db.live_session(&uid, &sid, now() as i64).await.unwrap() }
        };
        assert!(live(session.sid.clone()).await, "the login's row");
        assert!(
            oidc.callback(&db, &HeaderMap::new(), "the-code", &state)
                .await
                .is_err(),
            "no login cookie"
        );

        let (h, state) = start(oidc, "other@x.test", true).await;
        let e = oidc
            .callback(&db, &h, "the-code", &state)
            .await
            .unwrap_err();
        assert!(format!("{e:#}").contains("may not use"), "{e:#}");
        let (h, state) = start(oidc, "me@x.test", false).await;
        assert!(
            oidc.callback(&db, &h, "the-code", &state).await.is_err(),
            "unverified email"
        );

        // Same sub on the next login: same user, and the browser's old session ends.
        let (mut h, state) = start(oidc, "me@x.test", true).await;
        let old = format!(
            "myapp_session={}",
            seal_session(oidc.session_key(), &session)
        );
        h.append(header::COOKIE, old.parse().unwrap());
        let next = oidc.callback(&db, &h, "the-code", &state).await.unwrap().0;
        assert_eq!(next.uid, session.uid);
        assert!(!live(session.sid.clone()).await, "rotated");
        assert!(live(next.sid.clone()).await);

        // A public client: PKCE only, no secret, so no Basic auth.
        let public: &'static Oidc = Box::leak(Box::new(Oidc::new(config(None)).unwrap()));
        fake.lock().unwrap().secret = None;
        let (h, state) = start(public, "me@x.test", true).await;
        let (again, _) = public.callback(&db, &h, "the-code", &state).await.unwrap();
        assert_eq!(again.uid, session.uid);
    }

    fn with_auth(value: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::AUTHORIZATION, value.parse().unwrap());
        h
    }

    #[tokio::test]
    async fn key_mode_needs_the_exact_bearer_key() {
        let db = Database::in_memory().await;
        let key = "k".repeat(64);
        let auth = Auth::Key {
            key: key.as_str().into(),
            user: "OWNER".into(),
        };
        assert_eq!(auth.mode(), "key");
        let s = auth
            .session(&db, &with_auth(&format!("Bearer {key}")))
            .await
            .expect("right key");
        assert_eq!(s.uid, "OWNER");
        assert_eq!(s.exp, u64::MAX);
        assert!(
            auth.session(&db, &with_auth(&format!("bearer {key}")))
                .await
                .is_some()
        );
        assert!(
            auth.session(&db, &HeaderMap::new()).await.is_none(),
            "missing header"
        );
        assert!(
            auth.session(&db, &with_auth(&format!("Bearer {}", "x".repeat(64))))
                .await
                .is_none(),
            "wrong key"
        );
        assert!(
            auth.session(&db, &with_auth(&format!("Basic {key}")))
                .await
                .is_none(),
            "other scheme"
        );
        assert!(
            auth.session(&db, &with_auth(&key)).await.is_none(),
            "no scheme"
        );
        assert!(
            auth.session(&db, &with_auth(&format!("Bearer {}", &key[..40])))
                .await
                .is_none(),
            "prefix only"
        );
        assert!(
            auth.session(&db, &with_auth(&format!("Bearer {key}x")))
                .await
                .is_none(),
            "key plus more"
        );
        assert!(
            auth.session(&db, &with_auth("Bearer ")).await.is_none(),
            "empty"
        );
        // A session cookie means nothing on the internal port.
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, "myapp_session=abc".parse().unwrap());
        assert!(auth.session(&db, &h).await.is_none());
    }

    #[tokio::test]
    async fn oidc_mode_ignores_bearer_keys() {
        let db = Database::in_memory().await;
        let auth = Auth::Oidc(Arc::new(
            Oidc::new(OidcConfig {
                issuer: ISS.into(),
                client_id: "client".into(),
                client_secret: None,
                public_url: "https://myapp.example.test".into(),
                allowed_emails: vec!["me@x.test".into()],
                session_key: Key::from_bytes(&[9; 32]),
                access_team_domain: "team.example.test".into(),
                access_aud: "aud".into(),
            })
            .unwrap(),
        ));
        let key = "k".repeat(64);
        assert!(
            auth.session(&db, &with_auth(&format!("Bearer {key}")))
                .await
                .is_none()
        );

        // The cookie works until its session is ended, whatever its own expiry says.
        let uid = db.upsert_oidc_user("sub-1", None, None).await.unwrap();
        let exp = now() + 3600;
        let sid = db
            .start_session(&uid, exp as i64, None, now() as i64)
            .await
            .unwrap();
        let s = Session {
            sid: sid.clone(),
            uid: uid.clone(),
            email: None,
            name: None,
            exp,
        };
        let Auth::Oidc(o) = &auth else { unreachable!() };
        let cookie = format!("myapp_session={}", seal_session(o.session_key(), &s));
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, cookie.parse().unwrap());
        assert_eq!(auth.session(&db, &h).await, Some(s));
        db.end_session(&uid, &sid).await.unwrap();
        assert_eq!(auth.session(&db, &h).await, None, "ended");
    }

    #[test]
    fn none_mode_binds_to_loopback_only() {
        assert!(check_bind_for_none("127.0.0.1:8080").is_ok());
        assert!(check_bind_for_none("[::1]:8080").is_ok());
        assert!(check_bind_for_none("0.0.0.0:8080").is_err());
        assert!(check_bind_for_none("192.168.0.20:8080").is_err());
    }
}
