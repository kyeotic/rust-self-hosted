//! The HTTP side: `/api`, login, health checks and the built UI. The current user comes from the
//! session cookie (`auth`), or is the one local user with `AUTH_MODE=none`. The internal listener
//! ([`internal_router`]) serves the same `/api` to a bearer key.

use crate::auth::{self, Auth};
use crate::store::Database;
use axum::Router;
use axum::extract::{FromRequestParts, Query, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Json, Redirect, Response};
use axum::routing::{get, post};
use myapp_api as api;
use serde::Deserialize;
use std::path::PathBuf;
use tower_http::services::{ServeDir, ServeFile};

#[derive(Clone)]
pub struct AppState {
    pub auth: Auth,
    pub db: Database,
}

/// The `/api` routes, shared by both listeners (the auth in `AppState` decides who's calling).
/// Add your app's routes here. A handler that takes [`Sess`] needs a login.
fn api_routes() -> Router<AppState> {
    Router::new()
        .route("/me", get(me))
        .fallback(|| async { err(StatusCode::NOT_FOUND, "no such API route") })
        .layer(axum::middleware::from_fn(auth::require_csrf_header))
}

/// The public listener (behind the tunnel): health, `/api`, login and the UI.
pub fn router(state: AppState, ui_dir: Option<PathBuf>) -> Router {
    let login = Router::new()
        .route("/login", get(login))
        .route("/callback", get(callback))
        .route(
            "/logout",
            post(logout).layer(axum::middleware::from_fn(auth::require_csrf_header)),
        );

    let mut app = Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/readyz", get(readyz))
        .nest(
            "/api",
            api_routes()
                .layer(axum::middleware::from_fn(log_timing))
                // API data never sits in a browser or proxy cache.
                .layer(axum::middleware::map_response(
                    |mut res: Response| async move {
                        res.headers_mut()
                            .entry(axum::http::header::CACHE_CONTROL)
                            .or_insert(axum::http::HeaderValue::from_static("no-store"));
                        res
                    },
                )),
        )
        .nest("/auth", login)
        .with_state(state.clone());

    let mut scripts = vec![];
    if let Some(dir) = ui_dir {
        // SPA: unknown paths fall back to index.html so client-side routes work on reload.
        let index = dir.join("index.html");
        scripts = std::fs::read_to_string(&index)
            .map(|html| inline_script_hashes(&html))
            .unwrap_or_default();
        app = app.fallback_service(ServeDir::new(&dir).fallback(ServeFile::new(index)));
    }
    let csp = content_security_policy(&scripts);
    app.layer(axum::middleware::from_fn_with_state(state, require_access))
        .layer(axum::middleware::map_response(move |res: Response| {
            security_headers(res, csp.clone())
        }))
        .layer(tower_http::compression::CompressionLayer::new())
        .layer(tower_http::trace::TraceLayer::new_for_http())
}

/// `'sha256-…'` sources for the inline `<script>`s of the built `index.html` (trunk's module
/// loader, whose text changes with every build), so the CSP needs no `'unsafe-inline'`.
fn inline_script_hashes(html: &str) -> Vec<String> {
    use base64::Engine;
    use sha2::{Digest, Sha256};
    let mut out = vec![];
    let mut rest = html;
    while let Some(start) = rest.find("<script") {
        let after = &rest[start..];
        let (Some(open_end), Some(close)) = (after.find('>'), after.find("</script>")) else {
            break;
        };
        let tag = &after[..open_end];
        let body = &after[open_end + 1..close];
        if !tag.contains("src=") {
            let digest = Sha256::digest(body.as_bytes());
            out.push(format!(
                "'sha256-{}'",
                base64::engine::general_purpose::STANDARD.encode(digest)
            ));
        }
        rest = &after[close + "</script>".len()..];
    }
    out
}

/// The UI's CSP: only the app's own origin; wasm, but no `eval`; inline scripts only by
/// hash; inline styles (Leptos sets `style` attributes); never framed.
fn content_security_policy(script_hashes: &[String]) -> axum::http::HeaderValue {
    let scripts = std::iter::once("'self' 'wasm-unsafe-eval'".to_string())
        .chain(script_hashes.iter().cloned())
        .collect::<Vec<_>>()
        .join(" ");
    format!(
        "default-src 'self'; script-src {scripts}; style-src 'self' 'unsafe-inline'; \
         img-src 'self' data:; connect-src 'self'; manifest-src 'self'; worker-src 'self'; \
         object-src 'none'; \
         frame-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    )
    .parse()
    .expect("the CSP is a valid header value")
}

/// With OIDC, every request but the health checks must have come through Cloudflare Access
///: a request that reached the port some other way (the LAN, another tunnel route) is
/// refused before it gets to the login or the API.
async fn require_access(
    State(s): State<AppState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let Auth::Oidc(o) = &s.auth else {
        return next.run(req).await;
    };
    if matches!(req.uri().path(), "/healthz" | "/readyz") {
        return next.run(req).await;
    }
    match o.came_through_access(req.headers()).await {
        Ok(true) => next.run(req).await,
        Ok(false) => (StatusCode::FORBIDDEN, "not through Cloudflare Access").into_response(),
        Err(e) => {
            tracing::warn!(error = %format!("{e:#}"), "can't check the Access token");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "can't check the Access token",
            )
                .into_response()
        }
    }
}

/// Response headers for the public listener. A response that sets its own CSP
/// keeps it, and its framing is up to that CSP.
async fn security_headers(mut res: Response, csp: axum::http::HeaderValue) -> Response {
    use axum::http::header::{self, HeaderValue};
    let h = res.headers_mut();
    let own = h.contains_key(header::CONTENT_SECURITY_POLICY);
    // The UI's files: a cache (Cloudflare's, the browser's) must ask again each time. Trunk keeps
    // some names across builds (`index.html`, `snippets/…`), and a stale copy of one
    // next to a new wasm stops the UI from loading. Unchanged files come back 304. `/api` sets
    // its own (`no-store`), which stays.
    h.entry(header::CACHE_CONTROL)
        .or_insert(HeaderValue::from_static("no-cache"));
    if !own {
        h.insert(header::CONTENT_SECURITY_POLICY, csp);
        h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    }
    h.insert(
        header::STRICT_TRANSPORT_SECURITY,
        HeaderValue::from_static("max-age=31536000"),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        "cross-origin-opener-policy",
        HeaderValue::from_static("same-origin"),
    );
    h.insert(
        "cross-origin-resource-policy",
        HeaderValue::from_static("same-origin"),
    );
    h.insert(
        "permissions-policy",
        HeaderValue::from_static(
            "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()",
        ),
    );
    res
}

/// The internal listener (LAN only, `state.auth` is `Auth::Key`): `/healthz` and `/api`,
/// no UI and no `/auth`. Every change made through it is logged.
pub fn internal_router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .nest("/api", api_routes())
        .with_state(state)
        .layer(axum::middleware::from_fn(log_changes))
        .layer(tower_http::trace::TraceLayer::new_for_http())
}

/// Middleware: log every non-GET request on the internal port (method, path, status; never a
/// header), so key-made changes show in the logs next to the UI's.
async fn log_changes(req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let method = req.method().clone();
    if matches!(method, Method::GET | Method::HEAD | Method::OPTIONS) {
        return next.run(req).await;
    }
    let path = req.uri().path().to_string();
    let start = std::time::Instant::now();
    let resp = next.run(req).await;
    let ms = start.elapsed().as_millis() as u64;
    tracing::info!(%method, %path, status = resp.status().as_u16(), ms, "internal API");
    resp
}

/// Middleware: log the UI's `/api` changes, and any request taking 500 ms or more, with how long
/// the server took (method, path, status, ms; never a header or the query).
async fn log_timing(req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let start = std::time::Instant::now();
    let resp = next.run(req).await;
    let ms = start.elapsed().as_millis() as u64;
    let change = !matches!(method, Method::GET | Method::HEAD | Method::OPTIONS);
    if change || ms >= 500 {
        tracing::info!(%method, %path, status = resp.status().as_u16(), ms, "api request");
    }
    resp
}

/// The current session.
pub struct Sess(pub auth::Session);

impl FromRequestParts<AppState> for Sess {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, s: &AppState) -> Result<Self, Response> {
        s.auth
            .session(&s.db, &parts.headers)
            .await
            .map(Sess)
            .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "login required"))
    }
}

fn err(code: StatusCode, msg: impl Into<String>) -> Response {
    (code, Json(api::ApiError { error: msg.into() })).into_response()
}

/// Ready once the database answers.
async fn readyz(State(s): State<AppState>) -> Response {
    match s.db.ping().await {
        Ok(()) => "ready".into_response(),
        Err(e) => {
            tracing::error!(error = %e, "not ready");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "the database doesn't answer",
            )
                .into_response()
        }
    }
}

async fn me(State(s): State<AppState>, Sess(session): Sess) -> Json<api::Me> {
    Json(api::Me {
        user_id: session.uid,
        email: session.email,
        name: session.name,
        auth_mode: s.auth.mode().into(),
    })
}

// ---- login ----------------------------------------------------------------------------------

fn login_page(code: StatusCode, msg: &str) -> Response {
    let msg = msg
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    let body = format!(
        "<!doctype html><meta charset=utf-8><meta name=viewport content=\"width=device-width\"><title>Login</title>\
         <body style=\"font:16px system-ui;max-width:32rem;margin:3rem auto;padding:0 16px\">\
         <h1>Can't log in</h1><p>{msg}</p><p><a href=\"/auth/login\">Try again</a></p>"
    );
    (code, axum::response::Html(body)).into_response()
}

#[derive(Deserialize)]
struct LoginQuery {
    /// The page to return to (the UI sends its path).
    to: Option<String>,
}

async fn login(State(s): State<AppState>, Query(q): Query<LoginQuery>) -> Response {
    let to = q.to.unwrap_or_default();
    match &s.auth {
        // `Key` only for exhaustiveness: `/auth` isn't mounted on the internal port.
        Auth::None { .. } | Auth::Key { .. } => {
            Redirect::to(&auth::local_path(&to)).into_response()
        }
        Auth::Oidc(o) => match o.login(&to).await {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(error = %format!("{e:#}"), "login: provider unavailable");
                login_page(
                    StatusCode::BAD_GATEWAY,
                    "The login provider isn't reachable right now.",
                )
            }
        },
    }
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

async fn callback(
    State(s): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<CallbackQuery>,
) -> Response {
    let Auth::Oidc(o) = &s.auth else {
        return Redirect::to("/").into_response();
    };
    if let Some(e) = q.error {
        let desc = q.error_description.unwrap_or_default();
        tracing::warn!(error = %e, description = %desc, "login: provider error");
        let why = if desc.is_empty() { e } else { desc };
        return login_page(
            StatusCode::FORBIDDEN,
            &format!("The provider refused: {why}"),
        );
    }
    let (Some(code), Some(state)) = (q.code, q.state) else {
        return login_page(
            StatusCode::BAD_REQUEST,
            "The login response was incomplete.",
        );
    };
    match o.callback(&s.db, &headers, &code, &state).await {
        Ok((session, to)) => {
            let mut resp = Redirect::to(&to).into_response();
            let h = resp.headers_mut();
            for (k, v) in auth::clear_cookies() {
                h.append(k, v.parse().expect("cookie header"));
            }
            h.append(
                axum::http::header::SET_COOKIE,
                auth::session_cookie(o.session_key(), &session)
                    .parse()
                    .expect("cookie header"),
            );
            resp
        }
        Err(e) => {
            let msg = format!("{e:#}");
            tracing::warn!(error = %msg, "login refused");
            login_page(StatusCode::FORBIDDEN, &msg)
        }
    }
}

/// Ends this browser's session, then clears its cookies.
async fn logout(State(s): State<AppState>, headers: HeaderMap) -> Response {
    if let (Auth::Oidc(_), Some(session)) = (&s.auth, s.auth.session(&s.db, &headers).await)
        && let Err(e) = s.db.end_session(&session.uid, &session.sid).await
    {
        tracing::warn!(error = %e, "logout: ending the session");
    }
    let mut resp = StatusCode::NO_CONTENT.into_response();
    for (k, v) in auth::clear_cookies() {
        resp.headers_mut()
            .append(k, v.parse().expect("cookie header"));
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    #[test]
    fn csp_allows_only_the_inline_loader_by_hash() {
        // Expected hash from `openssl dgst -sha256 -binary | base64` of the script body.
        let html = "<head><script src=\"/x.js\"></script><script type=\"module\">\nimport x from \"/a.js\";\n</script></head>";
        assert_eq!(
            inline_script_hashes(html),
            ["'sha256-B182S/WZxWkMeA/QHaIjY03NRnkKk9ClQ1nqaGOmkpU='"],
            "the src script isn't hashed, the inline one is, byte for byte"
        );
        let csp = content_security_policy(&inline_script_hashes(html));
        let csp = csp.to_str().unwrap();
        assert!(csp.contains("script-src 'self' 'wasm-unsafe-eval' 'sha256-B182S/"));
        assert!(!csp.contains("script-src 'self' 'unsafe-inline'"));
    }

    async fn send(app: Router, method: &str, path: &str) -> Response {
        let req = Request::builder().method(method).uri(path);
        app.oneshot(req.body(Body::empty()).unwrap()).await.unwrap()
    }

    #[tokio::test]
    async fn local_mode_serves_the_api_with_security_headers() {
        let db = Database::in_memory().await;
        let local_user = db.local_user().await.unwrap();
        let auth = Auth::None { local_user };
        let app = router(AppState { auth, db }, None);
        for path in ["/healthz", "/readyz", "/api/me"] {
            let res = send(app.clone(), "GET", path).await;
            assert_eq!(res.status(), StatusCode::OK, "{path}");
            assert!(res.headers().contains_key("content-security-policy"));
        }
        let res = send(app.clone(), "GET", "/api/me").await;
        assert_eq!(res.headers()["cache-control"], "no-store");
        let res = send(app.clone(), "GET", "/api/nope").await;
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
        let res = send(app, "POST", "/api/me").await;
        assert_eq!(res.status(), StatusCode::FORBIDDEN, "no CSRF header");
    }

    /// Requests that didn't come through Cloudflare Access get the health checks and nothing else.
    #[tokio::test]
    async fn oidc_mode_refuses_requests_around_access() {
        let oidc = auth::Oidc::new(auth::OidcConfig {
            issuer: "https://id.example.test".into(),
            client_id: "client".into(),
            client_secret: None,
            public_url: "https://myapp.example.test".into(),
            allowed_emails: vec!["me@x.test".into()],
            session_key: myapp_crypto::Key::from_bytes(&[9; 32]),
            access_team_domain: "team.example.test".into(),
            access_aud: "aud".into(),
        })
        .unwrap();
        let db = Database::in_memory().await;
        let auth = Auth::Oidc(std::sync::Arc::new(oidc));
        let app = router(AppState { auth, db }, None);
        for path in ["/", "/api/me", "/auth/login"] {
            let res = send(app.clone(), "GET", path).await;
            assert_eq!(res.status(), StatusCode::FORBIDDEN, "{path}");
        }
        for path in ["/healthz", "/readyz"] {
            let res = send(app.clone(), "GET", path).await;
            assert_eq!(res.status(), StatusCode::OK, "{path}");
        }
    }

    #[tokio::test]
    async fn the_internal_api_needs_its_key() {
        let db = Database::in_memory().await;
        let user = db.local_user().await.unwrap();
        let key: std::sync::Arc<str> = "k".repeat(64).into();
        let auth = Auth::Key {
            key: key.clone(),
            user,
        };
        let app = internal_router(AppState { auth, db });
        let res = send(app.clone(), "GET", "/api/me").await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        let req = Request::get("/api/me")
            .header("authorization", format!("Bearer {key}"))
            .body(Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let res = send(app, "GET", "/auth/login").await;
        assert_eq!(res.status(), StatusCode::NOT_FOUND, "no login here");
    }
}
