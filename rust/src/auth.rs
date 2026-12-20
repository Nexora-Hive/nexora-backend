use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::time::{SystemTime, UNIX_EPOCH};

pub const SESSION_PREFIX: &str = "nx1.";
pub const SESSION_TTL_MS: i64 = 30 * 24 * 60 * 60 * 1000;

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub fn random_hex(bytes: usize) -> String {
    let mut buffer = vec![0u8; bytes];
    getrandom::getrandom(&mut buffer).expect("OS random source unavailable");
    hex::encode(buffer)
}

pub fn hmac_hex(secret: &str, message: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key length");
    mac.update(message.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

pub fn constant_time_eq(a: &str, b: &str) -> bool {
    let left = a.as_bytes();
    let right = b.as_bytes();
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for index in 0..left.len() {
        diff |= left[index] ^ right[index];
    }
    diff == 0
}

pub fn hash_password(password: &str, salt_hex: &str) -> String {
    let salt = hex::decode(salt_hex).unwrap_or_default();
    let mut output = [0u8; 32];
    pbkdf2_hmac::<Sha256>(password.as_bytes(), &salt, 100_000, &mut output);
    hex::encode(output)
}

#[derive(Serialize, Deserialize)]
struct SessionPayload {
    u: String,
    iat: i64,
    exp: i64,
}

#[derive(Clone, Debug)]
pub struct Session {
    pub username: String,
}

pub fn issue_session(username: &str, secret: &str) -> String {
    let now = now_ms();
    let payload = SessionPayload {
        u: username.to_string(),
        iat: now,
        exp: now + SESSION_TTL_MS,
    };
    let body = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).expect("serialize session payload"));
    let signature = hmac_hex(secret, &body);
    format!("{}{}.{}", SESSION_PREFIX, body, signature)
}

pub fn verify_session(token: &str, secret: &str) -> Option<Session> {
    let rest = token.strip_prefix(SESSION_PREFIX)?;
    let dot = rest.rfind('.')?;
    let (body, signature) = rest.split_at(dot);
    let signature = &signature[1..];
    let expected = hmac_hex(secret, body);
    if !constant_time_eq(signature, &expected) {
        return None;
    }
    let decoded = URL_SAFE_NO_PAD.decode(body).ok()?;
    let payload: SessionPayload = serde_json::from_slice(&decoded).ok()?;
    if payload.u.is_empty() || payload.exp < now_ms() {
        return None;
    }
    Some(Session {
        username: payload.u,
    })
}
