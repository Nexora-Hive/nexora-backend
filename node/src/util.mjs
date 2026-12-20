import crypto from 'node:crypto';

export const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type,Authorization,Accept,X-Nexora-Ts,X-Nexora-Sign,X-Nexora-Device,X-Client-Version',
  'Access-Control-Expose-Headers': 'X-Nexora-Route,X-Nexora-Engine-Model',
  'Access-Control-Max-Age': '86400',
};

export class HttpError extends Error {
  constructor(status, message, detail) {
    super(message);
    this.status = status;
    this.detail = detail;
  }
}

export function isoNow() {
  return new Date().toISOString();
}

export function randomHex(bytes) {
  return crypto.randomBytes(bytes).toString('hex');
}

export function hmacHex(secret, message) {
  return crypto.createHmac('sha256', secret).update(message).digest('hex');
}

export function safeEqualText(a, b) {
  const ba = Buffer.from(String(a ?? ''), 'utf8');
  const bb = Buffer.from(String(b ?? ''), 'utf8');
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

export function hashPassword(password, saltHex) {
  const salt = Buffer.from(saltHex, 'hex');
  return crypto.pbkdf2Sync(String(password), salt, 100000, 32, 'sha256').toString('hex');
}

export function b64urlEncode(text) {
  return Buffer.from(text, 'utf8').toString('base64url');
}

export function b64urlDecode(text) {
  return Buffer.from(String(text), 'base64url').toString('utf8');
}

export const SESSION_PREFIX = 'nx1.';
export const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000;

export function issueSession(username, secret) {
  const now = Date.now();
  const body = b64urlEncode(JSON.stringify({ u: username, iat: now, exp: now + SESSION_TTL_MS }));
  return `${SESSION_PREFIX}${body}.${hmacHex(secret, body)}`;
}

export function verifySession(token, secret) {
  if (!token || !token.startsWith(SESSION_PREFIX)) return null;
  const rest = token.slice(SESSION_PREFIX.length);
  const dot = rest.lastIndexOf('.');
  if (dot <= 0) return null;
  const body = rest.slice(0, dot);
  const signature = rest.slice(dot + 1);
  const expected = hmacHex(secret, body);
  if (!safeEqualText(signature, expected)) return null;
  let parsed;
  try {
    parsed = JSON.parse(b64urlDecode(body));
  } catch {
    return null;
  }
  if (!parsed || typeof parsed.u !== 'string') return null;
  if (!Number.isFinite(Number(parsed.exp)) || Number(parsed.exp) < Date.now()) return null;
  return { token, username: parsed.u, createdAt: Number(parsed.iat || 0) };
}

export function bearerToken(headers) {
  const header = headers?.authorization || headers?.Authorization || '';
  const match = String(header).match(/^Bearer\s+(.+)$/i);
  return match ? match[1].trim() : '';
}

export function sendJson(res, status, data) {
  if (res.writableEnded) return;
  const payload = JSON.stringify(data, null, 2);
  res.writeHead(status, {
    ...CORS,
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'Content-Length': Buffer.byteLength(payload),
  });
  res.end(payload);
}

export function sendError(res, status, message, detail) {
  const error = { message: String(message) };
  if (detail !== undefined) error.detail = String(detail);
  sendJson(res, status, { error });
}

export function sendText(res, status, message) {
  if (res.writableEnded) return;
  const payload = String(message);
  res.writeHead(status, {
    ...CORS,
    'Content-Type': 'text/plain; charset=utf-8',
    'Cache-Control': 'no-store',
    'Content-Length': Buffer.byteLength(payload),
  });
  res.end(payload);
}

export function readBody(req, limit = 8 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    let done = false;
    const fail = (error) => {
      if (done) return;
      done = true;
      reject(error);
    };
    req.on('data', (chunk) => {
      if (done) return;
      size += chunk.length;
      if (size > limit) {
        fail(new HttpError(413, '请求体过大'));
        req.resume();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (done) return;
      done = true;
      resolve(Buffer.concat(chunks));
    });
    req.on('error', (error) => fail(new HttpError(400, `读取请求体失败：${error.message}`)));
    req.on('aborted', () => fail(new HttpError(400, '请求已中断')));
  });
}

export async function readJson(req, limit) {
  const raw = await readBody(req, limit);
  if (!raw.length) return {};
  try {
    const parsed = JSON.parse(raw.toString('utf8'));
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('root must be object');
    }
    return parsed;
  } catch {
    throw new HttpError(400, '请求体不是合法 JSON');
  }
}

export function normalizeEngineBase(input) {
  let base = String(input || '').trim().replace(/\/+$/, '');
  if (!base) base = 'http://127.0.0.1:8083/v1';
  if (!/^https?:\/\//i.test(base)) base = `http://${base}`;
  if (!base.endsWith('/v1')) base = `${base}/v1`;
  return base;
}
