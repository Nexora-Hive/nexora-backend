use crate::auth::{
    constant_time_eq, hash_password, hmac_hex, issue_session, now_ms, random_hex, verify_session,
    Session,
};
use crate::db::{DeviceRecord, StoredCommand, UserRecord};
use crate::AppState;
use axum::body::{Body, Bytes};
use axum::extract::{Query, Request, State};
use axum::http::header::{self, HeaderName};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::time::Duration;

const CORS_HEADERS: [(&str, &str); 5] = [
    ("access-control-allow-origin", "*"),
    ("access-control-allow-methods", "GET,POST,OPTIONS"),
    (
        "access-control-allow-headers",
        "Content-Type,Authorization,Accept,X-Nexora-Ts,X-Nexora-Sign,X-Nexora-Device,X-Client-Version",
    ),
    (
        "access-control-expose-headers",
        "X-Nexora-Route,X-Nexora-Engine-Model",
    ),
    ("access-control-max-age", "86400"),
];

fn add_cors(headers: &mut HeaderMap) {
    for (name, value) in CORS_HEADERS {
        headers.insert(HeaderName::from_static(name), HeaderValue::from_static(value));
    }
}

pub async fn cors_middleware(req: Request, next: Next) -> Response {
    if req.method() == Method::OPTIONS {
        let mut response = StatusCode::NO_CONTENT.into_response();
        add_cors(response.headers_mut());
        return response;
    }
    let mut response = next.run(req).await;
    add_cors(response.headers_mut());
    response
}

pub fn json_resp(status: StatusCode, value: Value) -> Response {
    let mut response = (status, Json(value)).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn error_resp(status: StatusCode, message: &str) -> Response {
    json_resp(status, json!({ "error": { "message": message } }))
}

fn unauthorized_v1() -> Response {
    json_resp(
        StatusCode::UNAUTHORIZED,
        json!({
            "error": {
                "message": "API 接口无效",
                "type": "invalid_request_error",
                "code": "invalid_api_key"
            }
        }),
    )
}

fn truncate(text: &str, limit: usize) -> String {
    text.chars().take(limit).collect()
}

pub fn iso_now() -> String {
    let secs = now_ms() / 1000;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;
    // Howard Hinnant civil_from_days algorithm, UTC only.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    if month <= 2 {
        year += 1;
    }
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year, month, day, hour, minute, second
    )
}

fn bearer_token(headers: &HeaderMap) -> String {
    let Some(value) = headers.get(header::AUTHORIZATION).and_then(|item| item.to_str().ok()) else {
        return String::new();
    };
    let trimmed = value.trim();
    let mut parts = trimmed.splitn(2, char::is_whitespace);
    let scheme = parts.next().unwrap_or("");
    if !scheme.eq_ignore_ascii_case("bearer") {
        return String::new();
    }
    parts.next().unwrap_or("").trim().to_string()
}

fn header_text(headers: &HeaderMap, name: &str) -> String {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .trim()
        .to_string()
}

fn session_from_headers(state: &AppState, headers: &HeaderMap) -> Option<Session> {
    let token = bearer_token(headers);
    if token.is_empty() {
        return None;
    }
    verify_session(&token, &state.sign_secret)
}

fn is_hex_lower(text: &str) -> bool {
    text.chars()
        .all(|ch| ch.is_ascii_digit() || ('a'..='f').contains(&ch))
}

fn valid_ts(text: &str) -> bool {
    !text.is_empty() && text.len() <= 12 && text.chars().all(|ch| ch.is_ascii_digit())
}

fn valid_device_header(text: &str) -> bool {
    text.len() == 27 && text.starts_with("nx-") && is_hex_lower(&text[3..])
}

fn valid_username(username: &str) -> bool {
    let len = username.len();
    (3..=24).contains(&len)
        && username.chars().all(|ch| {
            ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_' || ch == '-'
        })
}

fn valid_device_id(device_id: &str) -> bool {
    let len = device_id.len();
    (8..=80).contains(&len)
        && device_id
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
}

fn verify_v1(state: &AppState, method: &str, path: &str, headers: &HeaderMap) -> bool {
    let key = bearer_token(headers);
    if !state.api_keys.iter().any(|allowed| constant_time_eq(allowed, &key)) {
        return false;
    }
    let ts = header_text(headers, "x-nexora-ts");
    let sign = header_text(headers, "x-nexora-sign").to_ascii_lowercase();
    let device = header_text(headers, "x-nexora-device");
    if !valid_ts(&ts) || sign.len() != 64 || !is_hex_lower(&sign) || !valid_device_header(&device) {
        return false;
    }
    let parsed_ts: i64 = ts.parse().unwrap_or(0);
    let now = now_ms() / 1000;
    if (now - parsed_ts).abs() > 600 {
        return false;
    }
    let expected = hmac_hex(
        &state.sign_secret,
        &format!("{}:{}:{}:{}", ts, method.to_ascii_uppercase(), path, device),
    );
    constant_time_eq(&sign, &expected)
}

fn parse_json_body(body: &Bytes) -> Result<Value, Response> {
    if body.is_empty() {
        return Ok(json!({}));
    }
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Object(map)) => Ok(Value::Object(map)),
        _ => Err(error_resp(StatusCode::BAD_REQUEST, "请求体不是合法 JSON")),
    }
}

fn extract_credentials(body: &Value) -> Result<(String, String), Response> {
    let username = body
        .get("username")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let password = body
        .get("password")
        .and_then(Value::as_str)
        .unwrap_or("");
    if !valid_username(&username) {
        return Err(error_resp(
            StatusCode::BAD_REQUEST,
            "账号需为 3-24 位字母、数字、下划线或短横线",
        ));
    }
    let password_len = password.chars().count();
    if !(6..=72).contains(&password_len) {
        return Err(error_resp(StatusCode::BAD_REQUEST, "密码需为 6-72 位"));
    }
    Ok((username, password.to_string()))
}

fn public_user_json(user: &UserRecord) -> Value {
    json!({
        "username": user.username,
        "createdAt": user.created_at,
        "plan": user.plan,
    })
}

fn device_json(device: &DeviceRecord, now: i64) -> Value {
    json!({
        "deviceId": device.device_id,
        "name": device.name,
        "platform": device.platform,
        "version": device.version,
        "createdAt": device.created_at,
        "lastSeen": device.last_seen,
        "online": now - device.last_seen < 15 * 60 * 1000,
    })
}

fn command_json(command: &StoredCommand) -> Value {
    json!({
        "id": command.id,
        "type": command.kind,
        "payload": command.payload,
        "fromDeviceId": command.from_device_id,
        "createdAt": command.created_at,
    })
}

pub async fn health(State(state): State<AppState>) -> Response {
    let engine = state.engine.health().await;
    json_resp(
        StatusCode::OK,
        json!({
            "ok": true,
            "service": "nexora-backend-rust",
            "runtime": "rust",
            "version": crate::VERSION,
            "release": crate::VERSION,
            "engine": engine,
            "database": {
                "driver": "redb",
                "file": state.store.path(),
            },
            "time": iso_now(),
        }),
    )
}

pub async fn version(State(state): State<AppState>) -> Response {
    json_resp(
        StatusCode::OK,
        json!({
            "ok": true,
            "service": "nexora-backend-rust",
            "runtime": "rust",
            "version": crate::VERSION,
            "engine": {
                "url": state.engine.base_url,
                "model": state.engine.configured_model,
            },
        }),
    )
}

pub async fn download_signal() -> Response {
    StatusCode::NO_CONTENT.into_response()
}

pub async fn register(State(state): State<AppState>, body: Bytes) -> Response {
    let value = match parse_json_body(&body) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let (username, password) = match extract_credentials(&value) {
        Ok(pair) => pair,
        Err(response) => return response,
    };
    match state.store.find_user(&username) {
        Ok(Some(_)) => return error_resp(StatusCode::CONFLICT, "这个账号已经注册了"),
        Ok(None) => {}
        Err(error) => {
            return json_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": { "message": "账号存储暂时不可用", "detail": truncate(&error, 200) } }),
            )
        }
    }
    let salt = random_hex(16);
    let hash = hash_password(&password, &salt);
    let record = UserRecord {
        username: username.clone(),
        salt,
        hash,
        plan: "free".to_string(),
        created_at: now_ms(),
    };
    match state.store.create_user(&record) {
        Ok(()) => {}
        Err(error) if error == "duplicate" => {
            return error_resp(StatusCode::CONFLICT, "这个账号已经注册了")
        }
        Err(error) => {
            return json_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": { "message": "注册失败，数据库暂时不可用", "detail": truncate(&error, 200) } }),
            )
        }
    }
    let token = issue_session(&username, &state.sign_secret);
    json_resp(
        StatusCode::OK,
        json!({ "ok": true, "token": token, "user": public_user_json(&record) }),
    )
}

pub async fn login(State(state): State<AppState>, body: Bytes) -> Response {
    let value = match parse_json_body(&body) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let (username, password) = match extract_credentials(&value) {
        Ok(pair) => pair,
        Err(response) => return response,
    };
    let record = match state.store.find_user(&username) {
        Ok(Some(record)) => record,
        Ok(None) => return error_resp(StatusCode::UNAUTHORIZED, "账号或密码不正确"),
        Err(error) => {
            return json_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": { "message": "账号存储暂时不可用", "detail": truncate(&error, 200) } }),
            )
        }
    };
    let hash = hash_password(&password, &record.salt);
    if !constant_time_eq(&hash, &record.hash) {
        return error_resp(StatusCode::UNAUTHORIZED, "账号或密码不正确");
    }
    let token = issue_session(&record.username, &state.sign_secret);
    json_resp(
        StatusCode::OK,
        json!({ "ok": true, "token": token, "user": public_user_json(&record) }),
    )
}

pub async fn logout() -> Response {
    json_resp(StatusCode::OK, json!({ "ok": true }))
}

pub async fn me(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(session) = session_from_headers(&state, &headers) else {
        return error_resp(StatusCode::UNAUTHORIZED, "登录已失效");
    };
    match state.store.find_user(&session.username) {
        Ok(Some(user)) => json_resp(
            StatusCode::OK,
            json!({ "ok": true, "user": public_user_json(&user) }),
        ),
        Ok(None) => error_resp(StatusCode::UNAUTHORIZED, "账号不存在"),
        Err(error) => json_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "error": { "message": "账号存储暂时不可用", "detail": truncate(&error, 200) } }),
        ),
    }
}

pub async fn auth_status(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let user = session_from_headers(&state, &headers)
        .and_then(|session| state.store.find_user(&session.username).ok().flatten());
    match user {
        Some(user) => json_resp(
            StatusCode::OK,
            json!({ "ok": true, "authenticated": true, "user": public_user_json(&user) }),
        ),
        None => json_resp(
            StatusCode::OK,
            json!({ "ok": true, "authenticated": false, "user": Value::Null }),
        ),
    }
}

pub async fn list_devices(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(session) = session_from_headers(&state, &headers) else {
        return error_resp(StatusCode::UNAUTHORIZED, "请先登录");
    };
    let now = now_ms();
    match state.store.list_devices(&session.username) {
        Ok(devices) => {
            let views: Vec<Value> = devices.iter().map(|device| device_json(device, now)).collect();
            let online = devices
                .iter()
                .filter(|device| now - device.last_seen < 15 * 60 * 1000)
                .count();
            json_resp(
                StatusCode::OK,
                json!({
                    "ok": true,
                    "devices": views,
                    "total": views.len(),
                    "online": online,
                }),
            )
        }
        Err(error) => json_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "error": { "message": "设备存储暂时不可用", "detail": truncate(&error, 200) } }),
        ),
    }
}

pub async fn upsert_device(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(session) = session_from_headers(&state, &headers) else {
        return error_resp(StatusCode::UNAUTHORIZED, "请先登录");
    };
    let value = match parse_json_body(&body) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let device_id = value
        .get("deviceId")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if !valid_device_id(&device_id) {
        return error_resp(StatusCode::BAD_REQUEST, "设备标识不合法");
    }
    let existing = state.store.get_device(&session.username, &device_id).ok().flatten();
    let now = now_ms();
    let record = DeviceRecord {
        device_id: device_id.clone(),
        name: value
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("未命名设备")
            .chars()
            .take(60)
            .collect(),
        platform: value
            .get("platform")
            .and_then(Value::as_str)
            .unwrap_or("desktop")
            .chars()
            .take(24)
            .collect(),
        version: value
            .get("version")
            .and_then(Value::as_str)
            .unwrap_or("")
            .chars()
            .take(40)
            .collect(),
        created_at: existing.map(|item| item.created_at).unwrap_or(now),
        last_seen: now,
    };
    if let Err(error) = state.store.upsert_device(&session.username, &record) {
        return json_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "error": { "message": "设备存储暂时不可用", "detail": truncate(&error, 200) } }),
        );
    }
    let devices = state.store.list_devices(&session.username).unwrap_or_default();
    let views: Vec<Value> = devices.iter().map(|device| device_json(device, now)).collect();
    let online = devices
        .iter()
        .filter(|device| now - device.last_seen < 15 * 60 * 1000)
        .count();
    let mut device_view = device_json(&record, now);
    if let Value::Object(ref mut map) = device_view {
        map.insert("online".to_string(), Value::Bool(true));
    }
    json_resp(
        StatusCode::OK,
        json!({
            "ok": true,
            "device": device_view,
            "devices": views,
            "total": views.len(),
            "online": online,
        }),
    )
}

pub async fn send_command(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(session) = session_from_headers(&state, &headers) else {
        return error_resp(StatusCode::UNAUTHORIZED, "请先登录");
    };
    let value = match parse_json_body(&body) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let target = value
        .get("targetDeviceId")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let kind = value
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("ping")
        .chars()
        .take(24)
        .collect::<String>();
    let from_device_id = value
        .get("fromDeviceId")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if target.is_empty() || target == from_device_id {
        return error_resp(StatusCode::BAD_REQUEST, "目标设备不合法");
    }
    if !matches!(state.store.get_device(&session.username, &target), Ok(Some(_))) {
        return error_resp(StatusCode::NOT_FOUND, "目标设备不在设备组里");
    }
    let payload = value
        .get("payload")
        .cloned()
        .filter(|item| item.is_object())
        .unwrap_or_else(|| json!({}));
    let created_at = now_ms();
    let command = StoredCommand {
        id: random_hex(24),
        kind,
        payload,
        from_device_id,
        created_at,
        username: session.username.clone(),
        target,
    };
    if let Err(error) = state.store.push_command(&command) {
        return json_resp(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({ "error": { "message": "指令发送失败", "detail": truncate(&error, 200) } }),
        );
    }
    json_resp(
        StatusCode::OK,
        json!({ "ok": true, "command": command_json(&command) }),
    )
}

pub async fn poll_commands(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let Some(session) = session_from_headers(&state, &headers) else {
        return error_resp(StatusCode::UNAUTHORIZED, "请先登录");
    };
    let device_id = query.get("deviceId").cloned().unwrap_or_default().trim().to_string();
    if device_id.is_empty() {
        return error_resp(StatusCode::BAD_REQUEST, "缺少 deviceId");
    }
    match state.store.take_commands(&session.username, &device_id) {
        Ok(commands) => {
            let views: Vec<Value> = commands.iter().map(command_json).collect();
            json_resp(StatusCode::OK, json!({ "ok": true, "commands": views }))
        }
        Err(error) => json_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "error": { "message": "读取指令失败", "detail": truncate(&error, 200) } }),
        ),
    }
}

async fn handle_chat(state: AppState, body: Value, force_stream: bool) -> Response {
    let messages_ok = body
        .get("messages")
        .and_then(Value::as_array)
        .map(|items| !items.is_empty())
        .unwrap_or(false);
    if !messages_ok {
        return error_resp(StatusCode::BAD_REQUEST, "messages 不能为空");
    }
    let stream = if force_stream {
        true
    } else {
        body.get("stream").and_then(Value::as_bool) != Some(false)
    };
    let requested_model = body.get("model").and_then(Value::as_str);
    let upstream_model = state.engine.effective_model(requested_model);
    let mut payload = body;
    if let Value::Object(ref mut map) = payload {
        map.insert("model".to_string(), Value::String(upstream_model.clone()));
        map.insert("stream".to_string(), Value::Bool(stream));
    }
    let upstream = match state.engine.chat(&payload).await {
        Ok(response) => response,
        Err(error) => {
            return json_resp(
                StatusCode::BAD_GATEWAY,
                json!({
                    "error": {
                        "message": "自研引擎暂时不可用",
                        "type": "upstream_unavailable",
                        "detail": truncate(&error, 300),
                    }
                }),
            )
        }
    };
    let status = upstream.status();
    if !status.is_success() {
        let detail = upstream.text().await.unwrap_or_default();
        return json_resp(
            StatusCode::BAD_GATEWAY,
            json!({
                "error": {
                    "message": "自研引擎暂时不可用",
                    "type": "upstream_unavailable",
                    "upstream_status": status.as_u16(),
                    "detail": truncate(&detail, 300),
                }
            }),
        );
    }
    if !stream {
        let mut data: Value = match upstream.json().await {
            Ok(value) => value,
            Err(_) => return error_resp(StatusCode::BAD_GATEWAY, "引擎返回了无法解析的内容"),
        };
        if let Value::Object(ref mut map) = data {
            map.insert("nexora_route".to_string(), Value::String("nexora-engine".to_string()));
            map.insert(
                "nexora_engine_model".to_string(),
                Value::String(upstream_model.clone()),
            );
        }
        return json_resp(StatusCode::OK, data);
    }
    let content_type = upstream
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(String::from)
        .unwrap_or_else(|| "text/event-stream; charset=utf-8".to_string());
    let stream_body = upstream.bytes_stream();
    let body = Body::from_stream(stream_body);
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CACHE_CONTROL, "no-store")
        .header("X-Nexora-Route", "nexora-engine")
        .header("X-Accel-Buffering", "no");
    if let Ok(value) = HeaderValue::from_str(&upstream_model) {
        builder = builder.header("X-Nexora-Engine-Model", value);
    }
    builder
        .body(body)
        .unwrap_or_else(|_| error_resp(StatusCode::INTERNAL_SERVER_ERROR, "响应构造失败"))
}

pub async fn chat_completions(
    State(state): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Response {
    if !verify_v1(&state, "POST", uri.path(), &headers) {
        return unauthorized_v1();
    }
    let value = match parse_json_body(&body) {
        Ok(value) => value,
        Err(response) => return response,
    };
    handle_chat(state, value, false).await
}

pub async fn chat_stream(
    State(state): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Response {
    if !verify_v1(&state, "POST", uri.path(), &headers) {
        return error_resp(StatusCode::UNAUTHORIZED, "API 接口无效（缺少设备签名或 API Key）");
    }
    let value = match parse_json_body(&body) {
        Ok(value) => value,
        Err(response) => return response,
    };
    handle_chat(state, value, true).await
}

pub async fn models_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    if !verify_v1(&state, "GET", uri.path(), &headers) {
        return unauthorized_v1();
    }
    match state.engine.list_models(Duration::from_secs(5)).await {
        Ok(list) => {
            let fallback_created = now_ms() / 1000;
            let mut data = Vec::new();
            for item in list {
                let id = item
                    .get("id")
                    .or_else(|| item.get("name"))
                    .or_else(|| item.get("model"))
                    .and_then(Value::as_str);
                let Some(id) = id else { continue };
                let created = item
                    .get("created")
                    .and_then(Value::as_i64)
                    .unwrap_or(fallback_created);
                let owned_by = item
                    .get("owned_by")
                    .and_then(Value::as_str)
                    .unwrap_or("nexora-engine");
                let available = item
                    .get("available")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                data.push(json!({
                    "id": id,
                    "object": "model",
                    "created": created,
                    "owned_by": owned_by,
                    "origin": "cn",
                    "available": available,
                    "description": "Nexora 自研引擎",
                    "backend": "nexora-engine",
                    "backend_label": "Nexora Engine",
                }));
            }
            json_resp(StatusCode::OK, json!({ "object": "list", "data": data }))
        }
        Err(error) => json_resp(
            StatusCode::BAD_GATEWAY,
            json!({
                "error": {
                    "message": "自研引擎暂时不可用",
                    "type": "upstream_unavailable",
                    "detail": truncate(&error, 300),
                }
            }),
        ),
    }
}

pub async fn ai_test(
    State(state): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Response {
    if !verify_v1(&state, "POST", uri.path(), &headers) {
        return error_resp(StatusCode::UNAUTHORIZED, "API 接口无效");
    }
    let value = match parse_json_body(&body) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let messages = value
        .get("messages")
        .and_then(Value::as_array)
        .filter(|items| !items.is_empty())
        .cloned()
        .unwrap_or_else(|| vec![json!({ "role": "user", "content": "Reply with exactly: NEXORA-AI-OK" })]);
    let model = state
        .engine
        .effective_model(value.get("model").and_then(Value::as_str));
    let payload = json!({
        "model": model,
        "messages": messages,
        "max_tokens": 64,
        "stream": false,
    });
    match state.engine.chat(&payload).await {
        Ok(response) => {
            let status = response.status();
            if !status.is_success() {
                let detail = response.text().await.unwrap_or_default();
                return json_resp(
                    StatusCode::BAD_GATEWAY,
                    json!({ "ok": false, "model": model, "error": format!("引擎返回 HTTP {}: {}", status.as_u16(), truncate(&detail, 300)) }),
                );
            }
            match response.json::<Value>().await {
                Ok(result) => json_resp(StatusCode::OK, json!({ "ok": true, "model": model, "result": result })),
                Err(error) => json_resp(
                    StatusCode::BAD_GATEWAY,
                    json!({ "ok": false, "model": model, "error": format!("引擎返回无法解析：{}", error) }),
                ),
            }
        }
        Err(error) => json_resp(
            StatusCode::BAD_GATEWAY,
            json!({ "ok": false, "model": model, "error": truncate(&error, 300) }),
        ),
    }
}

pub async fn audio_unsupported(
    State(state): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    if !verify_v1(&state, "POST", uri.path(), &headers) {
        return unauthorized_v1();
    }
    json_resp(
        StatusCode::NOT_IMPLEMENTED,
        json!({
            "error": {
                "message": "当前自研引擎未提供语音转写接口",
                "type": "not_supported",
                "code": "not_supported"
            }
        }),
    )
}

pub async fn fallback(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    if uri.path().starts_with("/v1/") && !verify_v1(&state, method.as_str(), uri.path(), &headers) {
        return unauthorized_v1();
    }
    error_resp(StatusCode::NOT_FOUND, "接口不存在")
}
