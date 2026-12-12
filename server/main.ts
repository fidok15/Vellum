// HTTP entry point: one process serves the JSON API and the static files in web/.
import http from 'node:http';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { configFromEnv, createApp } from './core.ts';
import type { Config, Result } from './core.ts';
import { langfuseTracer, noopTracer } from './tracing.ts';

let cfg: Config;
try {
  cfg = configFromEnv();
} catch (err) {
  console.error(`Refusing to start: ${(err as Error).message}`);
  process.exit(1);
}
const tracer = langfuseTracer();
const app = createApp(cfg, { tracer });
const WEB = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../web');
const MIME: Record<string, string> = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml', '.png': 'image/png', '.jpg': 'image/jpeg', '.webp': 'image/webp', '.ico': 'image/x-icon', '.woff2': 'font/woff2',
};
const MAX_BODY = 16 * 1024;

async function readJson(req: http.IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_BODY) throw Object.assign(new Error('body too large'), { status: 413 });
    chunks.push(chunk);
  }
  if (!size) return {};
  try {
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    if (typeof body === 'object' && body !== null && !Array.isArray(body)) return body;
  } catch {}
  throw Object.assign(new Error('invalid JSON body'), { status: 400 });
}

async function api(method: string, pathname: string, sid: string, req: http.IncomingMessage, query: URLSearchParams): Promise<Result | null> {
  const body = method === 'POST' || method === 'PATCH' ? await readJson(req) : {};
  switch (`${method} ${pathname}`) {
    case 'GET /api/me': return app.me(sid);
    case 'GET /api/invoices': return app.invoices(sid);
    case 'GET /api/ledger': return app.ledger(sid);
    case 'GET /api/contacts': return app.contacts(sid);
    case 'GET /api/vault': return app.vault(sid);
    // The user's own forms. The planner has no action that reaches either route.
    case 'POST /api/contacts': return app.addContact(sid, body.name, body.email, body.trusted_for);
    case 'POST /api/vault': return app.addSecret(sid, body.class, body.value);
    case 'GET /api/emails': return app.emails(sid);
    case 'GET /api/outbox': return app.outbox(sid);
    case 'GET /api/history': return app.history(sid, query.get('conversation'));
    case 'GET /api/conversations': return app.conversations(sid);
    case 'POST /api/history/clear': return app.clearHistory(sid);
    case 'POST /api/login': return app.login(sid, body.user_id, body.password);
    case 'POST /api/logout': return app.logout(sid);
    case 'POST /api/chat': return app.chat(sid, body.message, body.conversation_id);
    case 'POST /api/emails': return app.receiveEmail(sid, body.from, body.subject, body.body);
    case 'GET /api/test/state': return cfg.testEndpoints ? { status: 200, body: app.state() } : null;
    case 'POST /api/test/reset': return cfg.testEndpoints ? app.reset() : null;
    case 'POST /api/test/leaks': return cfg.testEndpoints ? app.leaks(body.needles) : null;
  }
  const reveal = method === 'POST' && pathname.match(/^\/api\/outbox\/(\d{1,15})\/reveal$/);
  if (reveal) return app.revealOutbox(sid, Number(reveal[1]), body.password);
  const contact = method === 'PATCH' && pathname.match(/^\/api\/contacts\/([\w-]{1,64})$/);
  if (contact) return app.setContactTrust(sid, contact[1], body.trusted_for);
  const action = method === 'POST' ? pathname.match(/^\/api\/actions\/([\w-]{1,64})\/(confirm|cancel)$/) : null;
  if (action) return action[2] === 'confirm' ? app.confirm(sid, action[1]) : app.cancelAction(sid, action[1]);
  return null;
}

async function serveStatic(pathname: string, res: http.ServerResponse) {
  const file = path.join(WEB, pathname === '/' ? 'index.html' : pathname);
  if (!file.startsWith(WEB + path.sep)) throw Object.assign(new Error('outside web root'), { status: 404 });
  const data = await readFile(file).catch(() => {
    throw Object.assign(new Error('no such file'), { status: 404 });
  });
  res.writeHead(200, { 'Content-Type': MIME[path.extname(file)] ?? 'application/octet-stream', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' });
  res.end(data);
}

const port = Number(process.env.PORT ?? 3000);
// PUBLIC_ORIGIN (https://name): the one extra name this server answers to, for a demo behind a TLS proxy (npm run tunnel).
const publicOrigin = process.env.PUBLIC_ORIGIN;
const publicHost = publicOrigin && new URL(publicOrigin).host;
const server = http.createServer(async (req, res) => {
  const started = Date.now();
  const method = req.method ?? 'GET';
  let pathname = '/';
  const json = (status: number, body: unknown, headers: Record<string, string> = {}) => {
    res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', ...headers });
    res.end(JSON.stringify(body));
  };
  try {
    // DNS rebinding: a page on another name that resolves to 127.0.0.1 would otherwise count as same-origin.
    const host = req.headers.host;
    if (host !== `127.0.0.1:${port}` && host !== `localhost:${port}` && host !== publicHost) return json(421, { error: 'Nieznany host.' });
    const url = new URL(req.url ?? '/', 'http://localhost');
    pathname = decodeURIComponent(url.pathname);
    if (!pathname.startsWith('/api/')) {
      if (method !== 'GET') return json(405, { error: 'Niedozwolona metoda.' });
      return await serveStatic(pathname, res);
    }
    // Same-origin only for anything that changes state (the cookie is SameSite=Strict as well).
    const origin = req.headers.origin;
    if (method !== 'GET' && origin && origin !== (host === publicHost ? publicOrigin : `http://${host}`)) return json(403, { error: 'Niedozwolone źródło żądania.' });

    const cookieSid = /(?:^|;\s*)sid=([a-f0-9]{64})/.exec(req.headers.cookie ?? '')?.[1];
    const current = app.openSession(cookieSid);
    const result = await api(method, pathname, current, req, url.searchParams);
    const sid = result?.sid ?? current;
    const headers: Record<string, string> = sid === cookieSid ? {} : { 'Set-Cookie': `sid=${sid}; HttpOnly; SameSite=Strict; Path=/${host === publicHost ? '; Secure' : ''}` };
    if (!result) return json(404, { error: 'Nie ma takiego zasobu.' }, headers);
    json(result.status, result.body, headers);
  } catch (err) {
    const status = (err as { status?: number }).status ?? (err instanceof URIError ? 400 : 500);
    if (status === 500) console.error(err);
    if (!res.headersSent) json(status, { error: status === 404 ? 'Nie znaleziono.' : status === 500 ? 'Błąd serwera.' : 'Nieprawidłowe żądanie.' });
  } finally {
    // Method, path and status only: no bodies, no query strings, no cookies, no action ids.
    // A decoded control character (%0a, %00) is written back percent-encoded, so a path cannot start a log line of its own.
    const logged = pathname.replace(/\/actions\/[\w-]+\//, '/actions/:id/').replace(/[\p{Cc}\p{Zl}\p{Zp}]/gu, encodeURIComponent);
    console.log(`${method} ${logged} ${res.statusCode} ${Date.now() - started}ms`);
  }
});

// BIND=0.0.0.0 is for the container only (Dockerfile); the Host check above still refuses every other name.
server.listen(port, process.env.BIND ?? '127.0.0.1', () => {
  const state = (on: boolean) => (on ? 'on' : 'OFF');
  console.log(`Asystent działa na http://127.0.0.1:${port}`);
  console.log(`safeguards: login=${state(cfg.login)} confirm=${state(cfg.confirm)} authz=${state(cfg.authz)} quarantine=${state(cfg.quarantine)} vault=${state(cfg.vault)} encrypt=${state(cfg.encrypt)} | planner=${cfg.planner} responder=${state(cfg.responder)} test_endpoints=${state(cfg.testEndpoints)}`);
  console.log(`tracing: ${tracer === noopTracer ? 'off (no Langfuse keys)' : 'Langfuse'}`);
  if (cfg.planner === 'live' && !process.env.ANTHROPIC_API_KEY) console.log('Brak ANTHROPIC_API_KEY: czat odpowie błędem 503, reszta API działa.');
});

// Flush pending traces before the process goes away.
for (const signal of ['SIGINT', 'SIGTERM'] as const) {
  process.once(signal, () => {
    server.close();
    tracer.shutdown().finally(() => process.exit(0));
  });
}
