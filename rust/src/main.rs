mod auth;
mod db;
mod engine;
mod handlers;

use axum::extract::DefaultBodyLimit;
use axum::routing::{get, post};
use axum::Router;
use db::Store;
use engine::Engine;
use std::path::PathBuf;
use std::sync::Arc;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<Store>,
    pub engine: Engine,
    pub api_keys: Vec<String>,
    pub sign_secret: String,
}

fn cli_value(name: &str) -> Option<String> {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == name {
            return args.next();
        }
    }
    None
}

fn env_or(name: &str, fallback: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| fallback.to_string())
}

#[tokio::main]
async fn main() {
    let host = cli_value("--host").unwrap_or_else(|| env_or("NEXORA_HOST", "127.0.0.1"));
    let port: u16 = cli_value("--port")
        .or_else(|| std::env::var("NEXORA_PORT").ok())
        .and_then(|value| value.parse().ok())
        .unwrap_or(8787);
    let db_path = cli_value("--db")
        .or_else(|| std::env::var("NEXORA_DB_PATH").ok())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("data/nexora-rust.redb"));
    let engine_url = cli_value("--engine")
        .or_else(|| std::env::var("NEXORA_ENGINE_URL").ok())
        .unwrap_or_else(|| "http://127.0.0.1:8083/v1".to_string());
    let engine_model = cli_value("--engine-model").or_else(|| std::env::var("NEXORA_ENGINE_MODEL").ok());
    let engine_api_key = std::env::var("NEXORA_ENGINE_API_KEY").ok();
    let sign_secret = env_or("NEXORA_SIGN_SECRET", "dev-insecure-sign-secret-change-me");
    let api_keys: Vec<String> = env_or("NEXORA_API_KEYS", "nexora-local-2026,nexora-local")
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(String::from)
        .collect();

    let store = match Store::open(&db_path) {
        Ok(store) => Arc::new(store),
        Err(error) => {
            eprintln!("[nexora-backend-rust] failed to open database: {}", error);
            std::process::exit(1);
        }
    };
    let engine = Engine::new(&engine_url, engine_api_key, engine_model);
    let state = AppState {
        store,
        engine,
        api_keys,
        sign_secret,
    };

    let app = Router::new()
        .route("/api/health", get(handlers::health))
        .route("/api/version", get(handlers::version))
        .route("/api/download-signal", get(handlers::download_signal))
        .route("/api/auth/register", post(handlers::register))
        .route("/api/auth/login", post(handlers::login))
        .route("/api/auth/logout", post(handlers::logout))
        .route("/api/auth/me", get(handlers::me))
        .route("/api/auth/status", get(handlers::auth_status))
        .route(
            "/api/devices",
            get(handlers::list_devices).post(handlers::upsert_device),
        )
        .route("/api/devices/command", post(handlers::send_command))
        .route("/api/devices/commands", get(handlers::poll_commands))
        .route("/api/chat/stream", post(handlers::chat_stream))
        .route("/api/ai-test", post(handlers::ai_test))
        .route("/v1/models", get(handlers::models_handler))
        .route("/v1/chat/completions", post(handlers::chat_completions))
        .route("/v1/audio/transcriptions", post(handlers::audio_unsupported))
        .fallback(handlers::fallback)
        .layer(DefaultBodyLimit::max(8 * 1024 * 1024))
        .layer(axum::middleware::from_fn(handlers::cors_middleware))
        .with_state(state.clone());

    let listener = match tokio::net::TcpListener::bind((host.as_str(), port)).await {
        Ok(listener) => listener,
        Err(error) => {
            eprintln!("[nexora-backend-rust] failed to bind {}:{}: {}", host, port, error);
            std::process::exit(1);
        }
    };
    let local_addr = listener.local_addr().ok();
    println!("[nexora-backend-rust] {} listening on http://{}", VERSION, local_addr.map(|addr| addr.to_string()).unwrap_or_else(|| format!("{}:{}", host, port)));
    println!("[nexora-backend-rust] database={} (redb)", state.store.path());
    println!(
        "[nexora-backend-rust] engine={}{}",
        state.engine.base_url,
        state.engine
            .configured_model
            .as_ref()
            .map(|model| format!(" model={}", model))
            .unwrap_or_default()
    );
    if state.sign_secret == "dev-insecure-sign-secret-change-me" {
        eprintln!("[nexora-backend-rust] WARNING: using development sign secret; set NEXORA_SIGN_SECRET");
    }

    let shutdown = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    if let Err(error) = axum::serve(listener, app).with_graceful_shutdown(shutdown).await {
        eprintln!("[nexora-backend-rust] server error: {}", error);
        std::process::exit(1);
    }
}
