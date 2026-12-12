// Disposable endpoints for the isolated Compose drill.
import http from 'node:http';
import https from 'node:https';
import { readFileSync } from 'node:fs';
import { Miniflare } from 'miniflare';

const read = (file) => readFileSync('/fixture/' + file);
const worker = new Miniflare({
  modules: true,
  scriptPath: '/fixture/worker.js',
  compatibilityDate: '2026-04-01',
  compatibilityFlags: ['nodejs_compat'],
  host: '127.0.0.1',
  port: 0,
  kvNamespaces: ['SESSIONS'],
  bindings: {
    PUBLIC_BASE_URL: 'https://fixture:8443',
    WALLET_BASE_URL: 'https://wallet.invalid',
    ISSUER_PRIVATE_JWK: read('drill-key.json').toString(),
  },
});
await worker.ready;
let mode = 'healthy';
let lastHeartbeat = 0;
const events = new Set();

https.createServer({ key: read('tls.key'), cert: read('tls.crt') }, async (req, res) => {
  res.setHeader('content-type', 'application/json');
  if (!['/health', '/.well-known/jwks.json'].includes(req.url)) return res.writeHead(404).end();
  const response = await worker.dispatchFetch('https://fixture:8443' + req.url);
  const body = await response.json();
  if (mode === 'wrong-service' && req.url === '/health') body.service = 'other';
  if (mode === 'wrong-key' && body.keys?.length) body.keys[0].x = body.keys[0].y;
  res.writeHead(response.status).end(JSON.stringify(body));
}).listen(8443);

http.createServer(async (req, res) => {
  if (req.url === '/heartbeat' && req.method === 'POST') {
    if (events.has('monitor-missing')) events.add('monitor-restored');
    lastHeartbeat = Date.now();
    events.add('heartbeat');
  } else if (req.url === '/alert' && req.method === 'POST') {
    let body = '';
    for await (const chunk of req) body += chunk;
    for (const alert of JSON.parse(body).alerts) {
      events.add([alert.labels.alertname, alert.labels.check, alert.status].join('/'));
    }
  } else if (req.url.startsWith('/mode/') && req.method === 'POST') {
    mode = req.url.slice('/mode/'.length);
  } else if (req.url === '/events') {
    res.end(JSON.stringify([...events]));
    return;
  } else {
    res.writeHead(404).end();
    return;
  }
  res.writeHead(200).end();
}).listen(8080);

setInterval(() => {
  if (lastHeartbeat && Date.now() - lastHeartbeat > 100_000) events.add('monitor-missing');
}, 1000);
