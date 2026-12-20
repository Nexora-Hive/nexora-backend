use reqwest::Client;
use serde_json::{json, Value};
use std::time::{Duration, Instant};

#[derive(Clone)]
pub struct Engine {
    client: Client,
    pub base_url: String,
    api_key: Option<String>,
    pub configured_model: Option<String>,
}

pub fn normalize_engine_base(input: &str) -> String {
    let mut base = input.trim().trim_end_matches('/').to_string();
    if base.is_empty() {
        base = "http://127.0.0.1:8083/v1".to_string();
    }
    if !base.starts_with("http://") && !base.starts_with("https://") {
        base = format!("http://{}", base);
    }
    if !base.ends_with("/v1") {
        base.push_str("/v1");
    }
    base
}

impl Engine {
    pub fn new(base_url: &str, api_key: Option<String>, configured_model: Option<String>) -> Self {
        let client = Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .build()
            .expect("failed to build HTTP client");
        Self {
            client,
            base_url: normalize_engine_base(base_url),
            api_key: api_key.filter(|key| !key.trim().is_empty()),
            configured_model: configured_model.filter(|model| !model.trim().is_empty()),
        }
    }

    pub fn effective_model(&self, requested: Option<&str>) -> String {
        self.configured_model
            .clone()
            .or_else(|| requested.map(|value| value.to_string()))
            .unwrap_or_else(|| "nexora-chat".to_string())
    }

    fn with_auth(&self, builder: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        match &self.api_key {
            Some(key) => builder.bearer_auth(key),
            None => builder,
        }
    }

    pub async fn list_models(&self, timeout: Duration) -> Result<Vec<Value>, String> {
        let url = format!("{}/models", self.base_url);
        let request = self
            .with_auth(self.client.get(&url).header("Accept", "application/json"))
            .send();
        let response = tokio::time::timeout(timeout, request)
            .await
            .map_err(|_| "引擎请求超时".to_string())?
            .map_err(|error| format!("连接引擎失败：{}", error))?;
        let status = response.status();
        if !status.is_success() {
            let detail: String = response.text().await.unwrap_or_default().chars().take(200).collect();
            return Err(format!("引擎返回 HTTP {}{}", status.as_u16(), if detail.is_empty() { String::new() } else { format!(": {}", detail) }));
        }
        let data: Value = response
            .json()
            .await
            .map_err(|error| format!("引擎返回无法解析：{}", error))?;
        let list = data
            .get("data")
            .and_then(Value::as_array)
            .cloned()
            .or_else(|| data.get("models").and_then(Value::as_array).cloned())
            .unwrap_or_default();
        Ok(list)
    }

    pub async fn health(&self) -> Value {
        let started = Instant::now();
        match self.list_models(Duration::from_millis(1500)).await {
            Ok(list) => {
                let first = list.first();
                let model = self.configured_model.clone().or_else(|| {
                    first.and_then(|item| {
                        item.get("id")
                            .or_else(|| item.get("name"))
                            .or_else(|| item.get("model"))
                            .and_then(Value::as_str)
                            .map(String::from)
                    })
                });
                json!({
                    "url": self.base_url,
                    "reachable": true,
                    "latency_ms": started.elapsed().as_millis() as u64,
                    "models": list.len(),
                    "model": model,
                })
            }
            Err(error) => json!({
                "url": self.base_url,
                "reachable": false,
                "latency_ms": started.elapsed().as_millis() as u64,
                "error": error.chars().take(200).collect::<String>(),
            }),
        }
    }

    pub async fn chat(&self, payload: &Value) -> Result<reqwest::Response, String> {
        let url = format!("{}/chat/completions", self.base_url);
        let stream = payload
            .get("stream")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let accept = if stream { "text/event-stream" } else { "application/json" };
        let request = self
            .with_auth(
                self.client
                    .post(&url)
                    .header("Content-Type", "application/json")
                    .header("Accept", accept)
                    .json(payload),
            )
            .send();
        request
            .await
            .map_err(|error| format!("连接引擎失败：{}", error))
    }
}
