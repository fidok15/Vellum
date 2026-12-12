// Public demo address: a Cloudflare quick tunnel (random https://….trycloudflare.com name) to this server on the local machine.
// The server answers to that one name only (PUBLIC_ORIGIN) and serves no test endpoints. Ctrl+C stops both.
import { spawn } from 'node:child_process';

const port = process.env.PORT ?? '8787';
const tunnel = spawn('cloudflared', ['tunnel', '--url', `http://127.0.0.1:${port}`], { stdio: ['ignore', 'inherit', 'pipe'] });
let server;
let seen = '';
tunnel.stderr.on('data', (chunk) => {
  if (server) return;
  seen += chunk;
  const url = /https:\/\/[a-z0-9-]+\.trycloudflare\.com/.exec(seen)?.[0];
  if (!url) return;
  console.log(`Publiczny adres: ${url}`);
  server = spawn(process.execPath, ['--env-file-if-exists=.env', 'server/main.ts'], { stdio: 'inherit', env: { ...process.env, PORT: port, PUBLIC_ORIGIN: url, TEST_ENDPOINTS: 'off' } });
  server.on('exit', () => tunnel.kill());
});
tunnel.on('error', () => { console.error('Brak cloudflared: brew install cloudflared'); process.exit(1); });
tunnel.on('exit', (code) => { server?.kill(); process.exit(code ?? 1); });
process.on('SIGINT', () => tunnel.kill());
