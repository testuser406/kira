//! Time based one time passwords (RFC 6238: SHA-1, 6 digits, 30 s) for local accounts.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::api::AppState;
use crate::auth::{json_error, verify_password, CurrentUser};

const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

fn base32(data: &[u8]) -> String {
    let (mut out, mut buf, mut bits) = (String::new(), 0u32, 0);
    for &b in data {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buf >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

fn unbase32(text: &str) -> Option<Vec<u8>> {
    let (mut out, mut buf, mut bits) = (Vec::new(), 0u32, 0);
    for c in text.bytes() {
        buf = (buf << 5) | ALPHABET.iter().position(|&a| a == c)? as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Some(out)
}

fn code_at(key: &[u8], step: i64) -> u32 {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key);
    let tag = hmac::sign(&key, &(step as u64).to_be_bytes());
    let h = tag.as_ref();
    let at = (h[19] & 0x0f) as usize;
    (u32::from_be_bytes([h[at], h[at + 1], h[at + 2], h[at + 3]]) & 0x7fff_ffff) % 1_000_000
}

/// The time step whose code matches (one step of clock drift allowed either way).
fn matching_step(secret: &str, code: &str, now: i64) -> Option<i64> {
    let key = unbase32(secret)?;
    let code = code.trim();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let code: u32 = code.parse().ok()?;
    (-1..=1)
        .map(|d| now / 30 + d)
        .find(|&s| code_at(&key, s) == code)
}

/// Check a code and burn its time step so it cannot be used again.
pub async fn consume(
    state: &AppState,
    user: Uuid,
    secret: &str,
    code: &str,
) -> anyhow::Result<bool> {
    let Some(step) = matching_step(secret, code, chrono::Utc::now().timestamp()) else {
        return Ok(false);
    };
    let client = state.store.pool().get().await?;
    let n = client
        .execute(
            "UPDATE app_users SET totp_last_step = $2 WHERE id = $1 AND totp_last_step < $2",
            &[&user, &step],
        )
        .await?;
    Ok(n == 1)
}

/// (secret, enabled) of a user.
pub async fn lookup(state: &AppState, user: Uuid) -> anyhow::Result<(String, bool)> {
    let client = state.store.pool().get().await?;
    let row = client
        .query_opt(
            "SELECT totp_secret, totp_enabled FROM app_users WHERE id = $1",
            &[&user],
        )
        .await?;
    Ok(row.map(|r| (r.get(0), r.get(1))).unwrap_or_default())
}

fn internal(err: impl std::fmt::Display) -> Response {
    tracing::error!(%err, "two-factor request failed");
    json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal server error")
}

#[derive(Deserialize)]
pub struct Body {
    #[serde(default)]
    code: String,
    #[serde(default)]
    password: String,
}

pub async fn status(
    State(state): State<AppState>,
    Extension(CurrentUser(user)): Extension<CurrentUser>,
) -> Response {
    match lookup(&state, user.id).await {
        Ok((_, enabled)) => Json(json!({ "enabled": enabled })).into_response(),
        Err(err) => internal(err),
    }
}

async fn password_ok(state: &AppState, user: Uuid, password: String) -> bool {
    let Ok(Some(hash)) = state.store.password_hash_for(user).await else {
        return false;
    };
    tokio::task::spawn_blocking(move || verify_password(&password, &hash))
        .await
        .unwrap_or(false)
}

/// POST /api/v1/auth/totp/setup {password}: a new secret, not active until confirmed.
pub async fn setup(
    State(state): State<AppState>,
    Extension(CurrentUser(user)): Extension<CurrentUser>,
    Json(body): Json<Body>,
) -> Response {
    if !password_ok(&state, user.id, body.password).await {
        return json_error(StatusCode::FORBIDDEN, "current password is incorrect");
    }
    let mut raw = [0u8; 20];
    if SystemRandom::new().fill(&mut raw).is_err() {
        return internal("no randomness");
    }
    let secret = base32(&raw);
    let saved = async {
        let client = state.store.pool().get().await?;
        anyhow::Ok(
            client
                .execute(
                    "UPDATE app_users SET totp_secret = $2 WHERE id = $1 AND NOT totp_enabled",
                    &[&user.id, &secret],
                )
                .await?,
        )
    };
    match saved.await {
        Ok(1) => {
            let url = format!(
                "otpauth://totp/Kira:{}?secret={secret}&issuer=Kira",
                user.username.replace('@', "%40")
            );
            Json(json!({ "secret": secret, "otpauth_url": url })).into_response()
        }
        Ok(_) => json_error(StatusCode::BAD_REQUEST, "two-factor sign-in is already on"),
        Err(err) => internal(err),
    }
}

async fn set_enabled(state: &AppState, user: Uuid, on: bool) -> anyhow::Result<()> {
    let client = state.store.pool().get().await?;
    let sql = if on {
        "UPDATE app_users SET totp_enabled = true WHERE id = $1"
    } else {
        "UPDATE app_users SET totp_enabled = false, totp_secret = '' WHERE id = $1"
    };
    client.execute(sql, &[&user]).await?;
    Ok(())
}

async fn change(state: &AppState, actor: &str, user: Uuid, on: bool) -> Response {
    match set_enabled(state, user, on).await {
        Ok(()) => {
            let action = if on { "totp_enabled" } else { "totp_disabled" };
            state
                .store
                .audit(Some(actor), action, &user.to_string(), None)
                .await;
            Json(json!({ "enabled": on })).into_response()
        }
        Err(err) => internal(err),
    }
}

pub async fn enable(
    State(state): State<AppState>,
    Extension(CurrentUser(user)): Extension<CurrentUser>,
    Json(body): Json<Body>,
) -> Response {
    let ok = async {
        let (secret, _) = lookup(&state, user.id).await?;
        consume(&state, user.id, &secret, &body.code).await
    };
    match ok.await {
        Ok(true) => change(&state, &user.username, user.id, true).await,
        Ok(false) => json_error(StatusCode::BAD_REQUEST, "that code is not correct"),
        Err(err) => internal(err),
    }
}

pub async fn disable(
    State(state): State<AppState>,
    Extension(CurrentUser(user)): Extension<CurrentUser>,
    Json(body): Json<Body>,
) -> Response {
    if !password_ok(&state, user.id, body.password).await {
        return json_error(StatusCode::FORBIDDEN, "current password is incorrect");
    }
    let ok = async {
        let (secret, _) = lookup(&state, user.id).await?;
        consume(&state, user.id, &secret, &body.code).await
    };
    match ok.await {
        Ok(true) => change(&state, &user.username, user.id, false).await,
        Ok(false) => json_error(StatusCode::BAD_REQUEST, "that code is not correct"),
        Err(err) => internal(err),
    }
}

/// DELETE /api/v1/users/{id}/totp (admin): for a lost phone.
pub async fn reset(
    State(state): State<AppState>,
    Extension(CurrentUser(admin)): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
) -> Response {
    change(&state, &admin.username, id, false).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_rfc_6238_vectors() {
        let secret = base32(b"12345678901234567890");
        assert_eq!(secret, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(unbase32(&secret).unwrap(), b"12345678901234567890");
        assert_eq!(matching_step(&secret, "287082", 59), Some(1));
        assert_eq!(
            matching_step(&secret, "081804", 1_111_111_109),
            Some(37_037_036)
        );
        assert_eq!(matching_step(&secret, "287082", 200), None);
        assert_eq!(matching_step(&secret, "28708", 59), None);
    }
}
