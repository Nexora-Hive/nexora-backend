// Conformance tests shared by the Node and Rust standalone backends.
// Usage:
//   node shared/conformance.mjs --base http://127.0.0.1:18710 --phase 1 --state state.json --out result.json
//   node shared/conformance.mjs --base http://127.0.0.1:18710 --phase 2 --state state.json --out result.json
import crypto from 'node:crypto';
import fs from 'node:fs';

function arg(name, fallback) {
  const index = process.argv.indexOf(name);
  return index >= 0 && index + 1 < process.argv.length ? process.argv[index + 1] : fallback;
}

const base = String(arg('--base', 'http://127.0.0.1:18710')).replace(/\/+$/, '');
const phase = String(arg('--phase', '1'));
const statePath = arg('--state', '');
const outPath = arg('--out', '');
const apiKey = arg('--api-key', process.env.NEXORA_API_KEY || 'nexora-local-2026');
const signSecret = arg('--sign-secret', process.env.NEXORA_SIGN_SECRET || 'dev-insecure-sign-secret-change-me');
const expectEngineReachable = arg('--require-engine', 'true') !== 'false';
const label = arg('--label', 'backend');

const checks = [];
const info = {};

function assert(condition, message, detail) {
  if (!condition) {
    const suffix = detail === undefined ? '' : ` :: ${JSON.stringify(detail).slice(0, 500)}`;
    throw new Error(`ASSERT FAILED: ${message}${suffix}`);
  }
  checks.push(message);
  console.log(`  ok  ${message}`);
}

async function request(path, { method = 'GET', headers = {}, body, rawBody } = {}) {
  const payload = rawBody !== undefined ? rawBody : body !== undefined ? JSON.stringify(body) : undefined;
  const finalHeaders = { ...headers };
  if (body !== undefined) finalHeaders['Content-Type'] = 'application/json';
  const started = Date.now();
  const response = await fetch(`${base}${path}`, {
    method,
    headers: finalHeaders,
    body: payload,
    signal: AbortSignal.timeout(180000),
  });
  const text = await response.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* SSE or plain text */ }
  return { status: response.status, headers: response.headers, text, json, ms: Date.now() - started };
}

const DEVICE_SIGN = `nx-${'a1'.repeat(12)}`;

function signedHeaders(path, method) {
  const ts = String(Math.floor(Date.now() / 1000));
  const sign = crypto.createHmac('sha256', signSecret).update(`${ts}:${method}:${path}:${DEVICE_SIGN}`).digest('hex');
  return {
    Authorization: `Bearer ${apiKey}`,
    'X-Nexora-Ts': ts,
    'X-Nexora-Device': DEVICE_SIGN,
    'X-Nexora-Sign': sign,
  };
}

function parseSse(text) {
  const deltas = [];
  let sawDone = false;
  let sawFinish = false;
  for (const raw of String(text).split(/\r?\n/)) {
    if (!raw.startsWith('data:')) continue;
    const payload = raw.slice(5).trim();
    if (payload === '[DONE]') { sawDone = true; continue; }
    try {
      const item = JSON.parse(payload);
      const choice = item.choices?.[0];
      const piece = choice?.delta?.content ?? choice?.message?.content ?? choice?.text;
      if (typeof piece === 'string' && piece) deltas.push(piece);
      if (choice?.finish_reason) sawFinish = true;
    } catch {
      // ignore comments / keepalive
    }
  }
  return { text: deltas.join(''), sawDone, sawFinish };
}

async function runPhase1() {
  console.log(`\n[${label}] phase 1 against ${base}`);

  const health = await request('/api/health');
  assert(health.status === 200, 'health returns 200', health.status);
  assert(health.json?.ok === true, 'health.ok is true', health.json);
  assert(typeof health.json?.service === 'string' && health.json.service.includes('nexora-backend'), 'health identifies nexora-backend', health.json?.service);
  info.service = health.json.service;
  info.runtime = health.json.runtime;
  info.version = health.json.version;
  info.engine = health.json.engine;
  info.database = health.json.database;
  assert(Boolean(health.json?.database?.file), 'health reports standalone database file', health.json?.database);
  assert(fs.existsSync(health.json.database.file), 'database file exists on disk', health.json.database.file);
  assert(fs.statSync(health.json.database.file).size > 0, 'database file is non-empty');
  if (expectEngineReachable) {
    assert(health.json?.engine?.reachable === true, 'engine is reachable', health.json?.engine);
    assert(Number(health.json?.engine?.models) >= 1, 'engine reports at least one model', health.json?.engine);
  }

  const unsignedModels = await request('/v1/models');
  assert(unsignedModels.status === 401, 'unsigned /v1/models is rejected with 401', unsignedModels.status);

  const models = await request('/v1/models', { headers: signedHeaders('/v1/models', 'GET') });
  assert(models.status === 200, 'signed /v1/models returns 200', models.status);
  assert(Array.isArray(models.json?.data) && models.json.data.length >= 1, 'models list is non-empty', models.json);
  const modelId = models.json.data[0].id;
  info.model = modelId;
  assert(models.json.data[0].backend === 'nexora-engine', 'models are marked as engine-backed', models.json.data[0]);

  const suffix = `${Date.now().toString(36)}${crypto.randomBytes(2).toString('hex')}`.slice(-9);
  const username = `qa_${suffix}`;
  const password = `Qa!${suffix}pass`;
  const deviceA = `qa-device-a-${suffix}`;
  const deviceB = `qa-device-b-${suffix}`;

  const register = await request('/api/auth/register', { method: 'POST', body: { username, password } });
  assert(register.status === 200, 'register returns 200', { status: register.status, json: register.json });
  assert(typeof register.json?.token === 'string' && register.json.token.startsWith('nx1.'), 'register returns nx1 session token');
  assert(register.json?.user?.username === username, 'register returns public user');

  const duplicate = await request('/api/auth/register', { method: 'POST', body: { username, password } });
  assert(duplicate.status === 409, 'duplicate register returns 409', duplicate.status);

  const badLogin = await request('/api/auth/login', { method: 'POST', body: { username, password: 'wrong-password' } });
  assert(badLogin.status === 401, 'wrong password returns 401', badLogin.status);

  const login = await request('/api/auth/login', { method: 'POST', body: { username, password } });
  assert(login.status === 200 && typeof login.json?.token === 'string', 'login returns token', login.status);
  const token = login.json.token;
  const authHeaders = { Authorization: `Bearer ${token}` };

  const me = await request('/api/auth/me', { headers: authHeaders });
  assert(me.status === 200 && me.json?.user?.username === username, 'auth/me returns the logged-in user', me.json);

  const statusCheck = await request('/api/auth/status', { headers: authHeaders });
  assert(statusCheck.status === 200 && statusCheck.json?.authenticated === true, 'auth/status reports authenticated session', statusCheck.json);

  const emptyDevices = await request('/api/devices', { headers: authHeaders });
  assert(emptyDevices.status === 200 && emptyDevices.json?.total === 0, 'new account starts with zero devices', emptyDevices.json);

  const addA = await request('/api/devices', {
    method: 'POST', headers: authHeaders,
    body: { deviceId: deviceA, name: 'QA Node A', platform: 'windows', version: '0.1.0' },
  });
  assert(addA.status === 200 && addA.json?.device?.deviceId === deviceA, 'device A registered', addA.json);
  await new Promise((resolve) => setTimeout(resolve, 15));
  const addB = await request('/api/devices', {
    method: 'POST', headers: authHeaders,
    body: { deviceId: deviceB, name: 'QA Node B', platform: 'linux', version: '0.1.0' },
  });
  assert(addB.status === 200 && addB.json?.total === 2, 'device B registered; list has 2 devices', addB.json);
  assert(addB.json.devices?.[0]?.deviceId === deviceB, 'device list is sorted by lastSeen descending', addB.json.devices);

  const selfCommand = await request('/api/devices/command', {
    method: 'POST', headers: authHeaders,
    body: { targetDeviceId: deviceA, fromDeviceId: deviceA, type: 'ping', payload: {} },
  });
  assert(selfCommand.status === 400, 'command to self is rejected', selfCommand.status);

  const missingCommand = await request('/api/devices/command', {
    method: 'POST', headers: authHeaders,
    body: { targetDeviceId: 'unknown-device-id', fromDeviceId: deviceA, type: 'ping', payload: {} },
  });
  assert(missingCommand.status === 404, 'command to unknown device returns 404', missingCommand.status);

  const send = await request('/api/devices/command', {
    method: 'POST', headers: authHeaders,
    body: { targetDeviceId: deviceB, fromDeviceId: deviceA, type: 'ping', payload: { seq: 7 } },
  });
  assert(send.status === 200 && send.json?.command?.type === 'ping', 'command queued for device B', send.json);
  const commandId = send.json.command.id;

  const poll = await request(`/api/devices/commands?deviceId=${encodeURIComponent(deviceB)}`, { headers: authHeaders });
  assert(poll.status === 200 && poll.json?.commands?.length === 1 && poll.json.commands[0].id === commandId, 'device B receives queued command', poll.json);

  const pollAgain = await request(`/api/devices/commands?deviceId=${encodeURIComponent(deviceB)}`, { headers: authHeaders });
  assert(pollAgain.status === 200 && pollAgain.json?.commands?.length === 0, 'commands are consumed after one poll', pollAgain.json);

  const badJson = await request('/v1/chat/completions', {
    method: 'POST',
    headers: { ...signedHeaders('/v1/chat/completions', 'POST'), 'Content-Type': 'application/json' },
    rawBody: '{not-json',
  });
  assert(badJson.status === 400, 'invalid JSON chat body returns 400', badJson.status);

  const emptyMessages = await request('/v1/chat/completions', {
    method: 'POST',
    headers: signedHeaders('/v1/chat/completions', 'POST'),
    body: { model: modelId, messages: [], stream: false },
  });
  assert(emptyMessages.status === 400, 'empty messages returns 400', emptyMessages.status);

  const unauthChat = await request('/v1/chat/completions', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: { model: modelId, messages: [{ role: 'user', content: 'hi' }], stream: false },
  });
  assert(unauthChat.status === 401, 'unsigned chat is rejected', unauthChat.status);

  const chat = await request('/v1/chat/completions', {
    method: 'POST',
    headers: signedHeaders('/v1/chat/completions', 'POST'),
    body: { model: modelId, messages: [{ role: 'user', content: '只回复两个字：正常' }], max_tokens: 16, stream: false },
  });
  assert(chat.status === 200, 'non-stream chat returns 200', { status: chat.status, body: chat.text.slice(0, 300) });
  const content = chat.json?.choices?.[0]?.message?.content;
  assert(typeof content === 'string' && content.length > 0, 'non-stream chat has assistant content', chat.json);
  assert(chat.json?.nexora_route === 'nexora-engine', 'non-stream chat is routed through engine', chat.json?.nexora_route);
  assert(typeof chat.json?.nexora_engine_model === 'string' && chat.json.nexora_engine_model.length > 0, 'non-stream chat reports engine model');
  info.non_stream_preview = content.slice(0, 80);

  const stream = await request('/v1/chat/completions', {
    method: 'POST',
    headers: signedHeaders('/v1/chat/completions', 'POST'),
    body: { model: modelId, messages: [{ role: 'user', content: '数到3' }], max_tokens: 16, stream: true },
  });
  assert(stream.status === 200, 'stream chat returns 200', { status: stream.status, body: stream.text.slice(0, 300) });
  assert((stream.headers.get('content-type') || '').includes('text/event-stream'), 'stream chat returns SSE content type', stream.headers.get('content-type'));
  assert(stream.headers.get('x-nexora-route') === 'nexora-engine', 'stream chat has engine route header', stream.headers.get('x-nexora-route'));
  const parsed = parseSse(stream.text);
  assert(parsed.text.length > 0, 'stream chat yields assistant deltas', stream.text.slice(0, 400));
  assert(parsed.sawDone || parsed.sawFinish, 'stream chat terminates properly', { sawDone: parsed.sawDone, sawFinish: parsed.sawFinish });
  info.stream_preview = parsed.text.slice(0, 80);

  const compatStream = await request('/api/chat/stream', {
    method: 'POST',
    headers: signedHeaders('/api/chat/stream', 'POST'),
    body: { model: modelId, messages: [{ role: 'user', content: '数到3' }], max_tokens: 16 },
  });
  assert(compatStream.status === 200, '/api/chat/stream returns 200', { status: compatStream.status, body: compatStream.text.slice(0, 200) });
  assert(parseSse(compatStream.text).text.length > 0, '/api/chat/stream yields SSE deltas even without stream flag');

  const aiTest = await request('/api/ai-test', {
    method: 'POST',
    headers: signedHeaders('/api/ai-test', 'POST'),
    body: { model: modelId, messages: [{ role: 'user', content: '只回复：正常' }] },
  });
  assert(aiTest.status === 200 && aiTest.json?.ok === true, '/api/ai-test reaches engine', { status: aiTest.status, body: aiTest.text.slice(0, 300) });

  const state = { username, password, token, deviceA, deviceB, commandId, modelId, service: info.service };
  if (statePath) fs.writeFileSync(statePath, JSON.stringify(state, null, 2));
  return info;
}

async function runPhase2() {
  console.log(`\n[${label}] phase 2 (restart persistence) against ${base}`);
  const state = JSON.parse(fs.readFileSync(statePath, 'utf8'));

  const health = await request('/api/health');
  assert(health.status === 200 && health.json?.ok === true, 'health returns 200 after restart', health.status);
  assert(fs.existsSync(health.json.database.file), 'database file still exists after restart');

  const login = await request('/api/auth/login', { method: 'POST', body: { username: state.username, password: state.password } });
  assert(login.status === 200 && typeof login.json?.token === 'string', 'account persists across restart', login.status);
  const authHeaders = { Authorization: `Bearer ${login.json.token}` };

  const devices = await request('/api/devices', { headers: authHeaders });
  const ids = (devices.json?.devices || []).map((item) => item.deviceId).sort();
  assert(devices.status === 200 && ids.includes(state.deviceA) && ids.includes(state.deviceB), 'devices persist across restart', devices.json);

  const send = await request('/api/devices/command', {
    method: 'POST', headers: authHeaders,
    body: { targetDeviceId: state.deviceA, fromDeviceId: state.deviceB, type: 'ping', payload: { afterRestart: true } },
  });
  assert(send.status === 200, 'command queue works after restart', send.status);
  const poll = await request(`/api/devices/commands?deviceId=${encodeURIComponent(state.deviceA)}`, { headers: authHeaders });
  assert(poll.status === 200 && poll.json?.commands?.length === 1, 'queued command delivered after restart', poll.json);

  const models = await request('/v1/models', { headers: signedHeaders('/v1/models', 'GET') });
  assert(models.status === 200 && models.json?.data?.length >= 1, 'models still served after restart', models.status);
  return { service: state.service, restart_persistence: true };
}

let summary;
try {
  summary = phase === '2' ? await runPhase2() : await runPhase1();
  console.log(`\n[${label}] ALL ${checks.length} CHECKS PASSED`);
  const result = {
    label,
    base,
    phase,
    passed: true,
    checks: checks.length,
    ...info,
    ...(summary || {}),
    finished_at: new Date().toISOString(),
  };
  if (outPath) fs.writeFileSync(outPath, JSON.stringify(result, null, 2));
} catch (error) {
  console.error(`\n[${label}] FAILED: ${error.message}`);
  const result = { label, base, phase, passed: false, checks: checks.length, error: error.message, failed_at: new Date().toISOString() };
  if (outPath) fs.writeFileSync(outPath, JSON.stringify(result, null, 2));
  process.exit(1);
}
