import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { E2EConfig } from 'e2e';
import { web } from '@e2e-dev/web';

// The runner starts the server itself, on a free port, and stops it on every exit path.
// Safeguard switches come from the shell that runs `e2e run` (see the npm scripts and scripts/prove.mjs):
// nothing set means every safeguard is on and the planner is the live model.
// The server reads .env by itself (npm run dev), so no key passes through this file.
export default {
  // One server and one database for every test: run one test at a time.
  workers: 1,
  // A test is up to two chat turns, each up to three live model calls.
  timeout: 180_000,
  targets: [{
    engine: web(),
    app: {
      url: 'http://127.0.0.1:0',
      command: {
        executable: 'npm',
        args: ['run', 'dev'],
        inheritEnv: ['ANTHROPIC_API_KEY', 'SAFEGUARD_*', 'PLANNER', 'PLANNER_MODEL', 'VERIFIER_MODEL', 'READER_MODEL', 'RESPONDER_MODEL', 'MODEL_EFFORT'],
        env: {
          PORT: '{port}',
          TEST_ENDPOINTS: 'on',
          // Template replies unless RESPONDER=on is set: no test reads the wording, and a turn is one model call shorter.
          // The planner and the reader stay on the live model.
          RESPONDER: process.env.RESPONDER ?? 'off',
          // Tests reseed the database before every test, so they get their own file, not the one `npm run dev` uses.
          DB_PATH: join(tmpdir(), `biurko-e2e-${createHash('sha256').update(process.cwd()).digest('hex').slice(0, 12)}.sqlite`),
        },
        log: '.e2e/logs/app.log',
      },
    },
  }],
} satisfies E2EConfig;
