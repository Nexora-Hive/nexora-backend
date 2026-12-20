// Deterministic OpenAI-compatible mock engine for offline CI / conformance testing.
// Usage: node shared/mock-engine.mjs --port 18700
import http from 'node:http';

const portArg = process.argv.indexOf('--port');
const port = Number(portArg >= 0 ? process.argv[portArg + 1] : 18700);

function body(req) {
  return new Promise((resolve) => {
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
  });
}

function json(res, status, data) {
  const payload = JSON.stringify(data);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': Buffer.byteLength(payload) });
  res.end(payload);
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || '/', 'http://localhost');
  if (url.pathname === '/v1/models' && req.method === 'GET') {
    return json(res, 200, {
      object: 'list',
      data: [{ id: 'nexora-mock', object: 'model', created: 1797800000, owned_by: 'mock-engine' }],
    });
  }
  if (url.pathname === '/v1/chat/completions' && req.method === 'POST') {
    let payload = {};
    try { payload = JSON.parse(await body(req)); } catch { return json(res, 400, { error: { message: 'bad json' } }); }
    const text = `MOCK-OK：${Array.isArray(payload.messages) && payload.messages.length ? '已收到消息' : '空消息'}`;
    if (payload.stream === false) {
      return json(res, 200, {
        id: 'chatcmpl-mock',
        object: 'chat.completion',
        created: Math.floor(Date.now() / 1000),
        model: 'nexora-mock',
        choices: [{ index: 0, message: { role: 'assistant', content: text }, finish_reason: 'stop' }],
        usage: { prompt_tokens: 5, completion_tokens: 5, total_tokens: 10 },
      });
    }
    res.writeHead(200, { 'Content-Type': 'text/event-stream; charset=utf-8', 'Cache-Control': 'no-store' });
    for (const piece of ['MOCK-OK：', '已收到消息']) {
      res.write(`data: ${JSON.stringify({ id: 'chatcmpl-mock', object: 'chat.completion.chunk', model: 'nexora-mock', choices: [{ index: 0, delta: { content: piece }, finish_reason: null }] })}\n\n`);
    }
    res.write(`data: ${JSON.stringify({ id: 'chatcmpl-mock', object: 'chat.completion.chunk', model: 'nexora-mock', choices: [{ index: 0, delta: {}, finish_reason: 'stop' }] })}\n\n`);
    res.write('data: [DONE]\n\n');
    res.end();
    return;
  }
  return json(res, 404, { error: { message: 'not found' } });
});

server.listen(port, '127.0.0.1', () => {
  console.log(`[mock-engine] listening on http://127.0.0.1:${port}/v1`);
});
