import { normalizeEngineBase } from './util.mjs';

export class Engine {
  constructor({ baseUrl, apiKey, model }) {
    this.baseUrl = normalizeEngineBase(baseUrl);
    this.apiKey = String(apiKey || '').trim();
    this.model = String(model || '').trim();
  }

  headers(extra = {}) {
    const headers = { Accept: 'application/json', ...extra };
    if (this.apiKey) headers.Authorization = `Bearer ${this.apiKey}`;
    return headers;
  }

  async listModels(timeoutMs = 5000) {
    const response = await fetch(`${this.baseUrl}/models`, {
      headers: this.headers(),
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!response.ok) {
      const detail = (await response.text().catch(() => '')).slice(0, 200);
      throw new Error(`引擎返回 HTTP ${response.status}${detail ? `: ${detail}` : ''}`);
    }
    const data = await response.json();
    const list = Array.isArray(data?.data) ? data.data : Array.isArray(data?.models) ? data.models : [];
    return list;
  }

  async health() {
    const started = Date.now();
    try {
      const list = await this.listModels(1500);
      const first = list[0] || {};
      return {
        url: this.baseUrl,
        reachable: true,
        latency_ms: Date.now() - started,
        models: list.length,
        model: this.model || first.id || first.name || first.model || null,
      };
    } catch (error) {
      return {
        url: this.baseUrl,
        reachable: false,
        latency_ms: Date.now() - started,
        error: String(error?.message || error).slice(0, 200),
      };
    }
  }

  effectiveModel(requested) {
    return this.model || requested || 'nexora-chat';
  }

  async chat(payload, signal) {
    return fetch(`${this.baseUrl}/chat/completions`, {
      method: 'POST',
      headers: this.headers({
        'Content-Type': 'application/json',
        Accept: payload.stream ? 'text/event-stream' : 'application/json',
      }),
      body: JSON.stringify(payload),
      signal,
    });
  }
}
