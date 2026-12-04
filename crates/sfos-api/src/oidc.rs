//! Single sign-on with OpenID Connect (authorization code flow with PKCE): Microsoft Entra ID, Google,
//! Okta, Keycloak... Optional; local accounts keep working. Configured through `OIDC_*` variables.
//!
//! The ID token is received directly from the provider's token endpoint over TLS, so (as OpenID Connect Core
//! 3.1.3.7 allows) its signature is not re-verified; issuer, audience, expiry and nonce are checked.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{Duration as ChronoDuration, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::net::SocketAddr;

use crate::api::AppState;
use crate::auth::{
    client_ip, hash_password, json_error, new_token, session_cookie, token_hash, valid_username,
    ROLES,
};

#[derive(Debug, Clone)]
pub struct OidcConfig {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub redirect_url: String,
    pub default_role: String,
    pub admin_emails: Vec<String>,
    pub allowed_domains: Vec<String>,
    pub label: String,
}

impl OidcConfig {
    pub fn from_env() -> Option<Self> {
        let env = |k: &str| {
            std::env::var(k)
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let list = |k: &str| {
            env(k)
                .map(|v| {
                    v.split(',')
                        .map(|x| x.trim().to_ascii_lowercase())
                        .filter(|x| !x.is_empty())
                        .collect()
                })
                .unwrap_or_default()
        };
        let role = env("OIDC_DEFAULT_ROLE").unwrap_or_else(|| "viewer".into());
        Some(Self {
            issuer: env("OIDC_ISSUER")?.trim_end_matches('/').to_string(),
            client_id: env("OIDC_CLIENT_ID")?,
            client_secret: env("OIDC_CLIENT_SECRET")?,
            redirect_url: env("OIDC_REDIRECT_URL")?,
            default_role: if ROLES.contains(&role.as_str()) {
                role
            } else {
                "viewer".into()
            },
            admin_emails: list("OIDC_ADMIN_EMAILS"),
            allowed_domains: list("OIDC_ALLOWED_DOMAINS"),
            label: env("OIDC_BUTTON_LABEL").unwrap_or_else(|| "Sign in with SSO".into()),
        })
    }
}

struct Pending {
    verifier: String,
    nonce: String,
    expires: Instant,
}

fn pending() -> &'static Mutex<HashMap<String, Pending>> {
    static P: OnceLock<Mutex<HashMap<String, Pending>>> = OnceLock::new();
    P.get_or_init(Default::default)
}

fn random_hex() -> String {
    format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}

/// PKCE S256 challenge for a code verifier.
pub fn pkce_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

#[derive(Debug, Clone)]
pub struct Discovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
}

fn http() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(|e| e.to_string())
}

pub async fn discover(cfg: &OidcConfig) -> Result<Discovery, String> {
    let v: Value = http()?
        .get(format!("{}/.well-known/openid-configuration", cfg.issuer))
        .send()
        .await
        .map_err(|e| format!("provider unreachable: {e}"))?
        .json()
        .await
        .map_err(|e| format!("bad discovery document: {e}"))?;
    let get = |k: &str| {
        v.get(k)
            .and_then(Value::as_str)
            .map(String::from)
            .ok_or(format!("discovery lacks {k}"))
    };
    Ok(Discovery {
        issuer: get("issuer")?,
        authorization_endpoint: get("authorization_endpoint")?,
        token_endpoint: get("token_endpoint")?,
        jwks_uri: get("jwks_uri")?,
    })
}

/// Verify the token signature (RS256 or ES256) against the provider's JSON Web Key Set.
pub fn verify_signature(token: &str, jwks: &Value) -> Result<(), String> {
    use ring::signature as sig;
    let b64 = |s: &str| {
        URL_SAFE_NO_PAD
            .decode(s)
            .map_err(|_| "malformed id_token or key".to_string())
    };
    let (signed, signature) = token.rsplit_once('.').ok_or("malformed id_token")?;
    let header = signed.split('.').next().ok_or("malformed id_token")?;
    let header: Value =
        serde_json::from_slice(&b64(header)?).map_err(|_| "malformed id_token header")?;
    let alg = header["alg"].as_str().unwrap_or("");
    let kty = match alg {
        "RS256" => "RSA",
        "ES256" => "EC",
        other => return Err(format!("unsupported id_token algorithm {other:?}")),
    };
    let signature = b64(signature)?;
    let kid = header["kid"].as_str();
    let ok = jwks["keys"]
        .as_array()
        .ok_or("the provider published no keys")?
        .iter()
        .filter(|k| k["kty"] == kty && k["use"] != "enc" && kid.is_none_or(|id| k["kid"] == id))
        .any(|k| {
            let part = |n: &str| k[n].as_str().and_then(|v| b64(v).ok());
            if kty == "RSA" {
                let (Some(n), Some(e)) = (part("n"), part("e")) else {
                    return false;
                };
                sig::RsaPublicKeyComponents { n, e }
                    .verify(
                        &sig::RSA_PKCS1_2048_8192_SHA256,
                        signed.as_bytes(),
                        &signature,
                    )
                    .is_ok()
            } else {
                let (Some(x), Some(y)) = (part("x"), part("y")) else {
                    return false;
                };
                let point = [vec![4u8], x, y].concat();
                sig::UnparsedPublicKey::new(&sig::ECDSA_P256_SHA256_FIXED, point)
                    .verify(signed.as_bytes(), &signature)
                    .is_ok()
            }
        });
    ok.then_some(())
        .ok_or_else(|| "the id_token signature is not valid".to_string())
}

/// Claims (payload) of a JWT; the signature is checked separately by `verify_signature`.
pub fn parse_id_token(token: &str) -> Result<Value, String> {
    let payload = token.split('.').nth(1).ok_or("malformed id_token")?;
    let bytes = URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|_| "malformed id_token")?;
    serde_json::from_slice(&bytes).map_err(|_| "malformed id_token".to_string())
}

/// Check issuer, audience, expiry and nonce; return the user's identity (e-mail or user name, lower case).
pub fn validate_claims(
    claims: &Value,
    cfg: &OidcConfig,
    issuer: &str,
    nonce: &str,
    now: i64,
) -> Result<String, String> {
    if claims.get("iss").and_then(Value::as_str) != Some(issuer) {
        return Err("the token was issued by an unexpected provider".into());
    }
    let aud_ok = match claims.get("aud") {
        Some(Value::String(a)) => a == &cfg.client_id,
        Some(Value::Array(a)) => a.iter().any(|x| x.as_str() == Some(&cfg.client_id)),
        _ => false,
    };
    if !aud_ok {
        return Err("the token was issued for another application".into());
    }
    if claims
        .get("exp")
        .and_then(Value::as_i64)
        .is_none_or(|e| e <= now)
    {
        return Err("the token has expired".into());
    }
    if claims.get("nonce").and_then(Value::as_str) != Some(nonce) {
        return Err("sign-in request does not match (nonce)".into());
    }
    if claims.get("email_verified").and_then(Value::as_bool) == Some(false) {
        return Err("the e-mail address is not verified".into());
    }
    let id = ["email", "preferred_username", "upn"]
        .iter()
        .find_map(|k| claims.get(*k).and_then(Value::as_str))
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .ok_or("the token has no e-mail address")?;
    if !cfg.allowed_domains.is_empty() {
        let domain = id.rsplit_once('@').map(|(_, d)| d).unwrap_or("");
        if !cfg.allowed_domains.iter().any(|d| d == domain) {
            return Err("accounts from this domain may not sign in".into());
        }
    }
    if !valid_username(&id) {
        return Err("the account name cannot be used as a Kira user name".into());
    }
    Ok(id)
}

/// Role for a new SSO user.
pub fn role_for(cfg: &OidcConfig, identity: &str) -> String {
    if cfg.admin_emails.iter().any(|a| a == identity) {
        "admin".into()
    } else {
        cfg.default_role.clone()
    }
}

pub async fn exchange(
    cfg: &OidcConfig,
    d: &Discovery,
    code: &str,
    verifier: &str,
) -> Result<Value, String> {
    let r = http()?
        .post(&d.token_endpoint)
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", cfg.redirect_url.as_str()),
            ("client_id", cfg.client_id.as_str()),
            ("client_secret", cfg.client_secret.as_str()),
            ("code_verifier", verifier),
        ])
        .send()
        .await
        .map_err(|e| format!("token request failed: {e}"))?;
    let v: Value = r
        .json()
        .await
        .map_err(|e| format!("bad token response: {e}"))?;
    let id_token = v.get("id_token").and_then(Value::as_str).ok_or_else(|| {
        format!(
            "the provider returned no id_token: {}",
            v.get("error_description")
                .and_then(Value::as_str)
                .unwrap_or("check the client id and secret")
        )
    })?;
    let jwks: Value = http()?
        .get(&d.jwks_uri)
        .send()
        .await
        .map_err(|e| format!("key request failed: {e}"))?
        .json()
        .await
        .map_err(|e| format!("bad key set: {e}"))?;
    verify_signature(id_token, &jwks)?;
    parse_id_token(id_token)
}

/// GET /api/v1/auth/config (public): lets the sign-in page show the SSO button.
pub async fn config() -> Json<Value> {
    match OidcConfig::from_env() {
        Some(c) => Json(json!({ "oidc": true, "label": c.label })),
        None => Json(json!({ "oidc": false })),
    }
}

fn page(msg: &str) -> Response {
    let esc = msg
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    (
        StatusCode::BAD_REQUEST,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        format!("<!doctype html><meta charset=utf-8><title>Sign-in failed</title><body style=\"font-family:sans-serif;background:#070b14;color:#cbd5e1;padding:2rem\"><h1>Single sign-on failed</h1><p>{esc}</p><p><a style=\"color:#7dd3fc\" href=\"/\">Back to sign-in</a></p>"),
    )
        .into_response()
}

/// GET /api/v1/auth/oidc/login: redirect to the provider.
pub async fn login(State(_state): State<AppState>) -> Response {
    let Some(cfg) = OidcConfig::from_env() else {
        return json_error(StatusCode::NOT_FOUND, "single sign-on is not configured");
    };
    let d = match discover(&cfg).await {
        Ok(d) => d,
        Err(e) => return page(&e),
    };
    let (state_id, nonce, verifier) = (random_hex(), random_hex(), random_hex());
    {
        let mut p = pending().lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        p.retain(|_, v| v.expires > now);
        if p.len() > 2000 {
            return json_error(
                StatusCode::TOO_MANY_REQUESTS,
                "too many sign-ins in progress",
            );
        }
        p.insert(
            state_id.clone(),
            Pending {
                verifier: verifier.clone(),
                nonce: nonce.clone(),
                expires: now + Duration::from_secs(600),
            },
        );
    }
    let url = reqwest::Url::parse_with_params(
        &d.authorization_endpoint,
        &[
            ("response_type", "code"),
            ("client_id", cfg.client_id.as_str()),
            ("redirect_uri", cfg.redirect_url.as_str()),
            ("scope", "openid email profile"),
            ("state", state_id.as_str()),
            ("nonce", nonce.as_str()),
            ("code_challenge", pkce_challenge(&verifier).as_str()),
            ("code_challenge_method", "S256"),
        ],
    );
    match url {
        Ok(u) => (StatusCode::FOUND, [(header::LOCATION, u.to_string())]).into_response(),
        Err(_) => page("the provider's authorization address is invalid"),
    }
}

#[derive(Deserialize)]
pub struct Callback {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

/// GET /api/v1/auth/oidc/callback: finish sign-in, create the session and go to the app.
pub async fn callback(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<Callback>,
) -> Response {
    let Some(cfg) = OidcConfig::from_env() else {
        return json_error(StatusCode::NOT_FOUND, "single sign-on is not configured");
    };
    let ip = client_ip(&state.auth.cfg, &headers, Some(peer));
    if let Some(e) = q.error {
        return page(&format!("{e}: {}", q.error_description.unwrap_or_default()));
    }
    let (Some(code), Some(sid)) = (q.code, q.state) else {
        return page("missing code or state");
    };
    let pend = pending()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&sid);
    let Some(pend) = pend.filter(|p| p.expires > Instant::now()) else {
        return page("the sign-in request expired, start again");
    };
    let outcome = async {
        let d = discover(&cfg).await?;
        let claims = exchange(&cfg, &d, &code, &pend.verifier).await?;
        validate_claims(
            &claims,
            &cfg,
            &d.issuer,
            &pend.nonce,
            Utc::now().timestamp(),
        )
    }
    .await;
    let identity = match outcome {
        Ok(i) => i,
        Err(e) => {
            state.store.audit(None, "sso_failed", &e, Some(&ip)).await;
            return page(&e);
        }
    };
    let user = match state.store.user_with_hash(&identity).await {
        Ok(Some(f)) => f.user,
        Ok(None) => {
            let pw = random_hex();
            let Ok(Ok(hash)) = tokio::task::spawn_blocking(move || hash_password(&pw)).await else {
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal server error");
            };
            let role = role_for(&cfg, &identity);
            match state.store.create_user(&identity, &hash, &role).await {
                Ok(u) => {
                    state
                        .store
                        .audit(Some(&identity), "sso_user_created", &role, Some(&ip))
                        .await;
                    u
                }
                Err(err) => {
                    tracing::error!(%err, "sso user create failed");
                    return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal server error");
                }
            }
        }
        Err(err) => {
            tracing::error!(%err, "sso lookup failed");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal server error");
        }
    };
    if user.disabled {
        state
            .store
            .audit(Some(&identity), "sso_failed", "account disabled", Some(&ip))
            .await;
        return page("this account is disabled");
    }
    let token = new_token();
    let ttl = ChronoDuration::hours(state.auth.cfg.session_hours);
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.chars().take(200).collect::<String>());
    if let Err(err) = state
        .store
        .create_session(
            user.id,
            &token_hash(&token),
            Utc::now() + ttl,
            Some(&ip),
            ua.as_deref(),
        )
        .await
    {
        tracing::error!(%err, "session create failed");
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal server error");
    }
    let _ = state.store.record_login(user.id).await;
    state
        .store
        .audit(Some(&user.username), "login", "sso", Some(&ip))
        .await;
    let cookie = session_cookie(&state.auth.cfg, &token, ttl.num_seconds());
    let mut res = (StatusCode::FOUND, [(header::LOCATION, "/")]).into_response();
    res.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie).expect("cookie"),
    );
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> OidcConfig {
        OidcConfig {
            issuer: "https://idp.example".into(),
            client_id: "kira".into(),
            client_secret: "s".into(),
            redirect_url: "https://kira.example/api/v1/auth/oidc/callback".into(),
            default_role: "reports".into(),
            admin_emails: vec!["boss@school.org".into()],
            allowed_domains: vec!["school.org".into()],
            label: "SSO".into(),
        }
    }

    fn claims(extra: Value) -> Value {
        let mut c = json!({"iss": "https://idp.example", "aud": "kira", "exp": 2_000, "nonce": "n1", "email": "Ann@School.org"});
        for (k, v) in extra.as_object().unwrap() {
            c[k] = v.clone();
        }
        c
    }

    #[test]
    fn pkce_challenge_matches_rfc_7636_example() {
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn claims_are_validated() {
        let c = cfg();
        assert_eq!(
            validate_claims(&claims(json!({})), &c, "https://idp.example", "n1", 1_000).unwrap(),
            "ann@school.org"
        );
        assert!(validate_claims(
            &claims(json!({"iss": "https://evil"})),
            &c,
            "https://idp.example",
            "n1",
            1_000
        )
        .is_err());
        assert!(validate_claims(
            &claims(json!({"aud": "other"})),
            &c,
            "https://idp.example",
            "n1",
            1_000
        )
        .is_err());
        assert!(validate_claims(
            &claims(json!({"aud": ["x", "kira"]})),
            &c,
            "https://idp.example",
            "n1",
            1_000
        )
        .is_ok());
        assert!(
            validate_claims(&claims(json!({})), &c, "https://idp.example", "n1", 3_000).is_err()
        );
        assert!(validate_claims(
            &claims(json!({})),
            &c,
            "https://idp.example",
            "other",
            1_000
        )
        .is_err());
        assert!(validate_claims(
            &claims(json!({"email": "x@gmail.com"})),
            &c,
            "https://idp.example",
            "n1",
            1_000
        )
        .is_err());
        assert!(validate_claims(
            &claims(json!({"email_verified": false})),
            &c,
            "https://idp.example",
            "n1",
            1_000
        )
        .is_err());
    }

    #[test]
    fn roles_for_new_users() {
        let c = cfg();
        assert_eq!(role_for(&c, "boss@school.org"), "admin");
        assert_eq!(role_for(&c, "ann@school.org"), "reports");
    }

    #[test]
    fn id_tokens_are_decoded() {
        let t = format!("h.{}.s", URL_SAFE_NO_PAD.encode(r#"{"email":"a@b.c"}"#));
        assert_eq!(parse_id_token(&t).unwrap()["email"], "a@b.c");
        assert!(parse_id_token("nonsense").is_err());
    }

    /// A mock identity provider on localhost: discovery plus a token endpoint.
    /// An RS256 token signed with the test key, and the matching key set.
    fn signed(claims: Value) -> (String, Value) {
        use ring::signature::{KeyPair, RsaKeyPair, RSA_PKCS1_SHA256};
        let pem = include_str!("../tests/fixtures/test_rsa_pkcs8.pem");
        let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        let der = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .unwrap();
        let key = RsaKeyPair::from_pkcs8(&der).unwrap();
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","kid":"t1"}"#),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let mut sig = vec![0; key.public().modulus_len()];
        key.sign(
            &RSA_PKCS1_SHA256,
            &ring::rand::SystemRandom::new(),
            input.as_bytes(),
            &mut sig,
        )
        .unwrap();
        let public = ring::signature::RsaPublicKeyComponents::<Vec<u8>>::from(key.public_key());
        let jwks = json!({"keys": [{"kty": "RSA", "kid": "t1", "n": URL_SAFE_NO_PAD.encode(public.n), "e": URL_SAFE_NO_PAD.encode(public.e)}]});
        (format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig)), jwks)
    }

    #[tokio::test]
    async fn discovery_and_code_exchange_against_a_mock_provider() {
        use axum::routing::{get, post};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let b2 = base.clone();
        let (id_token, jwks) = signed(
            json!({"iss": base, "aud": "kira", "exp": 4_000_000_000i64, "nonce": "nn", "email": "ann@school.org"}),
        );
        // A changed payload or an unsigned token must be rejected.
        assert!(verify_signature(&id_token, &jwks).is_ok());
        let mut parts: Vec<&str> = id_token.split('.').collect();
        let forged = URL_SAFE_NO_PAD.encode(r#"{"email":"mallory@school.org"}"#);
        parts[1] = &forged;
        assert!(verify_signature(&parts.join("."), &jwks).is_err());
        let none = format!("{}.{forged}.", URL_SAFE_NO_PAD.encode(r#"{"alg":"none"}"#));
        assert!(verify_signature(&none, &jwks).is_err());
        let app = axum::Router::new()
            .route(
                "/.well-known/openid-configuration",
                get(move || {
                    let b = b2.clone();
                    async move {
                        Json(json!({"issuer": b, "authorization_endpoint": format!("{b}/auth"), "token_endpoint": format!("{b}/token"), "jwks_uri": format!("{b}/keys")}))
                    }
                }),
            )
            .route("/keys", get(move || async move { Json(jwks) }))
            .route(
                "/token",
                post(move |axum::Form(f): axum::Form<HashMap<String, String>>| {
                    let t = id_token.clone();
                    async move {
                        if f.get("code").map(String::as_str) == Some("good") && f.contains_key("code_verifier") {
                            Json(json!({ "id_token": t }))
                        } else {
                            Json(json!({"error": "invalid_grant", "error_description": "bad code"}))
                        }
                    }
                }),
            );
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut c = cfg();
        c.issuer = base.clone();
        let d = discover(&c).await.expect("discovery");
        assert_eq!(d.issuer, base);
        let claims = exchange(&c, &d, "good", "verifier")
            .await
            .expect("exchange");
        assert_eq!(
            validate_claims(&claims, &c, &d.issuer, "nn", 1_000).unwrap(),
            "ann@school.org"
        );
        assert!(exchange(&c, &d, "bad", "verifier")
            .await
            .unwrap_err()
            .contains("bad code"));
    }
}
