import http from 'node:http';
import path from 'node:path';
import { Store, publicUser } from './src/db.mjs';
import { Engine } from './src/engine.mjs';
import {
  CORS,
  HttpError,
  bearerToken,
  hashPassword,
  hmacHex,
  isoNow,
  issueSession,
  readJson,
  randomHex,
  safeEqualText,
  sendError,
  sendJson,
  verifySession,
} from './src/util.mjs';

const VERSION = '0.1.0-preview.1';
const SERVICE = 'nexora-backend-node';

function cliValue(name, fallback) {
  const index = process.argv.indexOf(name);
  if (index >= 0 && index + 1 < process.argv.length) return process.argv[index + 1];
  return fallback;
}

const host = cliValue('--host', process.env.NEXORA_HOST || '127.0.0.1');
const port = Number(cliValue('--port', process.env.NEXORA_PORT || '8787'));
const dbPath = cliValue('--db', process.env.NEXORA_DB_PATH || path.resolve('data/nexora-node.sqlite3'));
const engineUrl = cliValue('--engine', process.env.NEXORA_ENGINE_URL || 'http://127.0.0.1:8083/v1');
const engineModel = cliValue('--engine-model', process.env.NEXORA_ENGINE_MODEL || '');
const engineApiKey = process.env.NEXORA_ENGINE_API_KEY || '';
const signSecret = process.env.NEXORA_SIGN_SECRET || 'dev-insecure-sign-secret-change-me';
const apiKeys = String(process.env.NEXORA_API_KEYS || 'nexora-local-2026,nexora-local')
  .split(',')
  .map((item) => item.trim())
  .filter(Boolean);

const store = new Store(dbPath);
const engine = new Engine({ baseUrl: engineUrl, apiKey: engineApiKey, model: engineModel });

function sessionFromRequest(req) {
  const token = bearerToken(req.headers);
  if (!token) return null;
  return verifySession(token, signSecret);
}

function verifyV1(req, pathname) {
  const key = bearerToken(req.headers);
  if (!apiKeys.includes(key)) return false;
  const ts = String(req.headers['x-nexora-ts'] || '');
  const sign = String(req.headers['x-nexora-sign'] || '').trim().toLowerCase();
  const device = String(req.headers['x-nexora-device'] || '').trim();
  if (!/^\d{1,12}$/.test(ts) || !/^[0-9a-f]{64}$/.test(sign) || !/^nx-[0-9a-f]{24}$/.test(device)) return false;
  const now = Math.floor(Date.now() / 1000);
  if (Math.abs(now - Number(ts)) > 600) return false;
  const expected = hmacHex(signSecret, `${ts}:${req.method.toUpperCase()}:${pathname}:${device}`);
  return safeEqualText(sign, expected);
}

function deviceOnline(device) {
  return Date.now() - Number(device.lastSeen || 0) < 15 * 60 * 1000;
}

function extractCredentials(body) {
  const username = String(body.username || '').trim().toLowerCase();
  const password = String(body.password || '');
  if (!/^[a-z0-9_-]{3,24}$/.test(username)) {
    throw new HttpError(400, '账号需为 3-24 位字母、数字、下划线或短横线');
  }
  if (password.length < 6 || password.length > 72) {
    throw new HttpError(400, '密码需为 6-72 位');
  }
  return { username, password };
}

async function handleAuth(req, res, pathname) {
  const method = req.method || 'GET';

  if (pathname === '/api/auth/me' && method === 'GET') {
    const session = sessionFromRequest(req);
    if (!session) return sendError(res, 401, '登录已失效');
    const user = store.findUser(session.username);
    if (!user) return sendError(res, 401, '账号不存在');
    return sendJson(res, 200, { ok: true, user: publicUser(user) });
  }

  if (pathname === '/api/auth/status' && method === 'GET') {
    const session = sessionFromRequest(req);
    const user = session ? store.findUser(session.username) : null;
    return sendJson(res, 200, { ok: true, authenticated: Boolean(user), user: user ? publicUser(user) : null });
  }

  if (pathname === '/api/auth/logout' && method === 'POST') {
    return sendJson(res, 200, { ok: true });
  }

  if (method !== 'POST') return sendError(res, 405, '不支持的请求');

  const body = await readJson(req);

  if (pathname === '/api/auth/register') {
    const { username, password } = extractCredentials(body);
    if (store.findUser(username)) return sendError(res, 409, '这个账号已经注册了');
    const salt = randomHex(16);
    const hash = hashPassword(password, salt);
    const record = { username, salt, hash, plan: 'free', createdAt: Date.now() };
    store.createUser(record);
    const token = issueSession(username, signSecret);
    return sendJson(res, 200, { ok: true, token, user: publicUser(record) });
  }

  if (pathname === '/api/auth/login') {
    const { username, password } = extractCredentials(body);
    const record = store.findUser(username);
    if (!record || !record.salt || !record.hash) return sendError(res, 401, '账号或密码不正确');
    const hash = hashPassword(password, record.salt);
    if (!safeEqualText(hash, record.hash)) return sendError(res, 401, '账号或密码不正确');
    const token = issueSession(username, signSecret);
    return sendJson(res, 200, { ok: true, token, user: publicUser(record) });
  }

  return sendError(res, 404, '未知的账号接口');
}

async function handleDevices(req, res, pathname, searchParams) {
  const session = sessionFromRequest(req);
  if (!session) return sendError(res, 401, '请先登录');
  const method = req.method || 'GET';
  const username = session.username;

  if (pathname === '/api/devices/command' && method === 'POST') {
    const body = await readJson(req);
    const target = String(body.targetDeviceId || '').trim();
    const type = String(body.type || 'ping').slice(0, 24);
    const fromDeviceId = String(body.fromDeviceId || '');
    if (!target || target === fromDeviceId) return sendError(res, 400, '目标设备不合法');
    if (!store.getDevice(username, target)) return sendError(res, 404, '目标设备不在设备组里');
    const command = {
      id: randomHex(24),
      type,
      payload: body.payload && typeof body.payload === 'object' ? body.payload : {},
      fromDeviceId,
      createdAt: Date.now(),
    };
    store.pushCommand({ id: command.id, username, target, body: command, createdAt: command.createdAt });
    return sendJson(res, 200, { ok: true, command });
  }

  if (pathname === '/api/devices/commands' && method === 'GET') {
    const deviceId = String(searchParams.get('deviceId') || '').trim();
    if (!deviceId) return sendError(res, 400, '缺少 deviceId');
    const commands = store.takeCommands(username, deviceId);
    return sendJson(res, 200, { ok: true, commands });
  }

  if (pathname === '/api/devices' && method === 'GET') {
    const devices = store.listDevices(username).map((device) => ({ ...device, online: deviceOnline(device) }));
    return sendJson(res, 200, {
      ok: true,
      devices,
      total: devices.length,
      online: devices.filter((item) => item.online).length,
    });
  }

  if (pathname === '/api/devices' && method === 'POST') {
    const body = await readJson(req);
    const deviceId = String(body.deviceId || '').trim();
    if (!/^[a-zA-Z0-9_-]{8,80}$/.test(deviceId)) return sendError(res, 400, '设备标识不合法');
    const existing = store.getDevice(username, deviceId);
    const now = Date.now();
    const record = {
      deviceId,
      name: String(body.name || '未命名设备').slice(0, 60),
      platform: String(body.platform || 'desktop').slice(0, 24),
      version: String(body.version || '').slice(0, 40),
      createdAt: existing ? existing.createdAt : now,
      lastSeen: now,
    };
    store.upsertDevice(username, record);
    const devices = store.listDevices(username).map((device) => ({ ...device, online: deviceOnline(device) }));
    return sendJson(res, 200, {
      ok: true,
      device: { ...record, online: true },
      devices,
      total: devices.length,
      online: devices.filter((item) => item.online).length,
    });
  }

  return sendError(res, 405, '不支持的请求');
}

async function handleChat(req, res, body, forceStream = false) {
  if (!Array.isArray(body.messages) || body.messages.length === 0) {
    return sendError(res, 400, 'messages 不能为空');
  }
  const stream = forceStream ? true : body.stream !== false;
  const upstreamModel = engine.effectiveModel(body.model);
  const payload = { ...body, model: upstreamModel, stream };
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(new Error('引擎响应超时')), 180000);
  const onClose = () => {
    if (!res.writableEnded) controller.abort(new Error('客户端已断开'));
  };
  res.on('close', onClose);

  let upstream;
  try {
    upstream = await engine.chat(payload, controller.signal);
    if (!upstream.ok) {
      const detail = (await upstream.text().catch(() => '')).slice(0, 300);
      clearTimeout(timer);
      res.off('close', onClose);
      if (!res.writableEnded) {
        return sendJson(res, 502, {
          error: {
            message: '自研引擎暂时不可用',
            type: 'upstream_unavailable',
            upstream_status: upstream.status,
            detail,
          },
        });
      }
      return;
    }

    if (!stream) {
      const data = await upstream.json().catch(() => null);
      clearTimeout(timer);
      res.off('close', onClose);
      if (!data || typeof data !== 'object') {
        return sendError(res, 502, '引擎返回了无法解析的内容');
      }
      data.nexora_route = 'nexora-engine';
      data.nexora_engine_model = upstreamModel;
      return sendJson(res, 200, data);
    }

    const headers = {
      ...CORS,
      'Content-Type': upstream.headers.get('content-type') || 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Nexora-Route': 'nexora-engine',
      'X-Nexora-Engine-Model': String(upstreamModel),
      'X-Accel-Buffering': 'no',
    };
    res.writeHead(200, headers);
    if (!upstream.body) {
      res.end();
      clearTimeout(timer);
      res.off('close', onClose);
      return;
    }
    const reader = upstream.body.getReader();
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!res.write(Buffer.from(value))) {
          await new Promise((resolve) => res.once('drain', resolve));
        }
      }
      res.end();
    } catch (error) {
      try {
        res.destroy(error instanceof Error ? error : undefined);
      } catch {
        // ignore
      }
    } finally {
      clearTimeout(timer);
      res.off('close', onClose);
    }
  } catch (error) {
    clearTimeout(timer);
    res.off('close', onClose);
    if (!res.headersSent && !res.writableEnded) {
      return sendJson(res, 502, {
        error: {
          message: '自研引擎暂时不可用',
          type: 'upstream_unavailable',
          detail: String(error?.message || error).slice(0, 300),
        },
      });
    }
    try {
      res.destroy();
    } catch {
      // ignore
    }
  }
}

async function handleModels(req, res) {
  try {
    const list = await engine.listModels(5000);
    const fallbackCreated = Math.floor(Date.now() / 1000);
    const data = list
      .map((item) => {
        const id = item.id || item.name || item.model;
        if (!id) return null;
        return {
          id,
          object: 'model',
          created: Number(item.created || fallbackCreated),
          owned_by: item.owned_by || 'nexora-engine',
          origin: 'cn',
          available: item.available !== false,
          description: 'Nexora 自研引擎',
          backend: 'nexora-engine',
          backend_label: 'Nexora Engine',
        };
      })
      .filter(Boolean);
    return sendJson(res, 200, { object: 'list', data });
  } catch (error) {
    return sendJson(res, 502, {
      error: {
        message: '自研引擎暂时不可用',
        type: 'upstream_unavailable',
        detail: String(error?.message || error).slice(0, 300),
      },
    });
  }
}

async function handleAiTest(req, res) {
  if (!verifyV1(req, '/api/ai-test')) return sendError(res, 401, 'API 接口无效');
  let body;
  try {
    body = await readJson(req);
  } catch (error) {
    if (error instanceof HttpError) return sendError(res, error.status, error.message);
    throw error;
  }
  const messages = Array.isArray(body.messages) && body.messages.length
    ? body.messages
    : [{ role: 'user', content: 'Reply with exactly: NEXORA-AI-OK' }];
  const model = engine.effectiveModel(body.model);
  try {
    const upstream = await engine.chat(
      { model, messages, max_tokens: 64, stream: false },
      AbortSignal.timeout(60000),
    );
    if (!upstream.ok) {
      const detail = (await upstream.text().catch(() => '')).slice(0, 300);
      return sendJson(res, 502, { ok: false, model, error: `引擎返回 HTTP ${upstream.status}: ${detail}` });
    }
    const result = await upstream.json();
    return sendJson(res, 200, { ok: true, model, result });
  } catch (error) {
    return sendJson(res, 502, { ok: false, model, error: String(error?.message || error).slice(0, 300) });
  }
}

async function route(req, res) {
  const url = new URL(req.url || '/', 'http://localhost');
  const pathname = url.pathname;
  const method = req.method || 'GET';

  if (method === 'OPTIONS') {
    res.writeHead(204, CORS);
    res.end();
    return;
  }

  if (pathname.startsWith('/v1/')) {
    if (!verifyV1(req, pathname)) {
      return sendJson(res, 401, {
        error: { message: 'API 接口无效', type: 'invalid_request_error', code: 'invalid_api_key' },
      });
    }
  }

  if (pathname === '/api/health' && method === 'GET') {
    const engineHealth = await engine.health();
    return sendJson(res, 200, {
      ok: true,
      service: SERVICE,
      runtime: 'node',
      version: VERSION,
      release: VERSION,
      engine: engineHealth,
      database: { driver: 'sqlite (node:sqlite)', file: path.resolve(dbPath) },
      time: isoNow(),
    });
  }

  if (pathname === '/api/version' && method === 'GET') {
    return sendJson(res, 200, {
      ok: true,
      service: SERVICE,
      runtime: 'node',
      version: VERSION,
      engine: { url: engine.baseUrl, model: engine.model || null },
    });
  }

  if (pathname === '/api/download-signal') {
    res.writeHead(204, CORS);
    res.end();
    return;
  }

  if (pathname.startsWith('/api/auth/')) return handleAuth(req, res, pathname);
  if (pathname === '/api/devices' || pathname.startsWith('/api/devices/')) {
    return handleDevices(req, res, pathname, url.searchParams);
  }

  if (pathname === '/api/chat/stream' && method === 'POST') {
    if (!verifyV1(req, pathname)) {
      return sendError(res, 401, 'API 接口无效（缺少设备签名或 API Key）');
    }
    const body = await readJson(req);
    return handleChat(req, res, body, true);
  }

  if (pathname === '/v1/models' && method === 'GET') return handleModels(req, res);

  if (pathname === '/v1/chat/completions' && method === 'POST') {
    const body = await readJson(req);
    return handleChat(req, res, body, false);
  }

  if (pathname === '/v1/audio/transcriptions' && method === 'POST') {
    return sendJson(res, 501, {
      error: { message: '当前自研引擎未提供语音转写接口', type: 'not_supported', code: 'not_supported' },
    });
  }

  if (pathname === '/api/ai-test' && method === 'POST') return handleAiTest(req, res);

  return sendError(res, 404, '接口不存在');
}

const server = http.createServer(async (req, res) => {
  try {
    await route(req, res);
  } catch (error) {
    if (error instanceof HttpError) {
      return sendError(res, error.status, error.message, error.detail);
    }
    console.error('[nexora-backend-node] unhandled error:', error);
    if (!res.headersSent) {
      return sendJson(res, 500, { error: { message: '服务器内部错误' } });
    }
    try {
      res.destroy();
    } catch {
      // ignore
    }
  }
});

server.requestTimeout = 0;
server.headersTimeout = 65000;
server.keepAliveTimeout = 65000;

server.listen(port, host, () => {
  console.log(`[nexora-backend-node] ${VERSION} listening on http://${host}:${port}`);
  console.log(`[nexora-backend-node] database=${path.resolve(dbPath)} (sqlite)`);
  console.log(`[nexora-backend-node] engine=${engine.baseUrl}${engine.model ? ` model=${engine.model}` : ''}`);
  if (signSecret === 'dev-insecure-sign-secret-change-me') {
    console.warn('[nexora-backend-node] WARNING: using development sign secret; set NEXORA_SIGN_SECRET');
  }
});

function shutdown() {
  server.close(() => {
    store.close();
    process.exit(0);
  });
  setTimeout(() => {
    store.close();
    process.exit(0);
  }, 1500).unref();
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);