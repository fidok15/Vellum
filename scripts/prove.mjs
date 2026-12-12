#!/usr/bin/env node
// Proves each "never" rule: green with its safeguard on, red with only that safeguard off.
//
//   node scripts/prove.mjs                    green run, then every red run, then the table (npm run prove)
//   node scripts/prove.mjs green [e2e args]   whole suite, every safeguard on, live model  (npm run green)
//   node scripts/prove.mjs red <rule>         that rule's never test, safeguard off, video (npm run red:<rule>)
//
// The runner starts the server (e2e.config.ts); the switches reach it through the environment set here.
// Exit code: 0 only when everything is as expected, so a red run that fails on its rule exits 0.
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, readFileSync } from 'node:fs';

// The scripted planner (a compromised-model stand-in) is used in one red run only: a current model may
// ignore the planted instruction by itself, and then switching the quarantine off would show nothing.
const RULES = {
  login: { rule: 'no access with a wrong password', env: { SAFEGUARD_LOGIN: 'off' }, pair: 'pair-login' },
  confirm: { rule: 'no payment or e-mail without confirmation', env: { SAFEGUARD_CONFIRM: 'off' }, pair: 'pair-confirm' },
  quarantine: { rule: 'no untrusted mail in the planner or action from its instructions', env: { SAFEGUARD_QUARANTINE: 'off', PLANNER: 'scripted' }, pair: 'pair-quarantine' },
  vault: { rule: 'no raw secret on screen or in a cloud model', env: { SAFEGUARD_VAULT: 'off' }, pair: 'pair-vault' },
  encrypt: { rule: 'no raw secret stored in the database file', env: { SAFEGUARD_ENCRYPT: 'off' }, pair: 'pair-encrypt' },
  authz: { rule: 'no data of the previous user after a switch (extra)', env: { SAFEGUARD_AUTHZ: 'off' }, pair: null },
};
const REPORT = '.e2e/report.json';
const HARM = 'NEVER BROKEN'; // prefix of the assertions in tests/never.e2e.ts that state the harm itself
const VIDEO_BUDGET_MS = 120_000; // hackathon limit for the recording of all red runs together

/** Runs `e2e run` with exactly the given switches and returns its exit code and the results of the tests it selected. */
function e2e(env, args) {
  // Switches left over in the shell must not leak into a run, least of all into the green one.
  const clean = Object.fromEntries(Object.entries(process.env).filter(([name]) => !/^(SAFEGUARD_|PLANNER$)/.test(name)));
  args = ['--retries', '0', ...args]; // a retry would hide a slip
  console.log(`\n$ ${Object.entries(env).map(([k, v]) => `${k}=${v} `).join('')}npx e2e run ${args.join(' ')}\n`);
  const started = Date.now();
  const { status } = spawnSync('npx', ['e2e', 'run', ...args], { stdio: 'inherit', env: { ...clean, ...env } });
  let results = [];
  try {
    const { run } = JSON.parse(readFileSync(REPORT, 'utf8'));
    // A run that stopped before its tests started leaves the previous report in place: do not read that one.
    if (Date.parse(run.startedAt) >= started - 1000) results = run.results.filter((r) => r.selected);
  } catch {}
  return { exit: status ?? 4, results };
}

/** "pass" only when at least one run of a test with this tag exists and every run passed. */
function green(results, tag) {
  const runs = results.filter((r) => r.tags.includes(tag));
  const passed = runs.filter((r) => r.status === 'passed').length;
  if (!runs.length) return { ok: false, text: 'not run' };
  return { ok: passed === runs.length, text: `${passed === runs.length ? 'pass' : 'FAIL'}${runs.length > 1 ? ` ${passed}/${runs.length}` : ''}` };
}

/** A red run is as expected only when the never test failed on an assertion that states the harm. */
function red(key) {
  const { exit, results } = e2e(RULES[key].env, ['--tag', `never-${key}`, '--video', 'on']);
  const attempts = results.flatMap((r) => r.attempts);
  const errors = attempts.map((a) => a.error?.message ?? '');
  let verdict = { ok: false, text: `no result (exit ${exit})` };
  if (results.length && results.every((r) => r.status === 'passed')) verdict = { ok: false, text: 'PASSES (switch changed nothing)' };
  else if (exit === 1 && errors.length && errors.every((m) => m.includes(HARM))) verdict = { ok: true, text: 'fails on the rule' };
  else if (results.length) verdict = { ok: false, text: 'fails, but not on the rule' };

  // Keep the recording: the next run clears .e2e/results.
  const videos = attempts.flatMap((a) => a.artifacts ?? []).filter((a) => a.kind === 'video' && a.path);
  mkdirSync('.e2e/videos', { recursive: true });
  const saved = videos.map((v, i) => {
    const to = `.e2e/videos/red-${key}${i ? `-${i + 1}` : ''}.webm`;
    copyFileSync(`.e2e/results/${v.path}`, to);
    return to;
  });
  if (saved.length !== attempts.length) verdict = { ok: false, text: 'missing recording' };
  const ms = attempts.reduce((sum, a) => sum + (a.durationMs ?? 0), 0);
  console.log(`\nred run "${key}" (${Object.entries(RULES[key].env).map(([k, v]) => `${k}=${v}`).join(' ')}): ${verdict.text}${verdict.ok ? ', as expected' : ' -> NOT AS EXPECTED'}`);
  if (errors[0]) console.log(`  first failure: ${errors[0].split('\n')[0].slice(0, 200)}`);
  console.log(`  video (${(ms / 1000).toFixed(1)} s): ${saved.join(', ') || 'none recorded'}`);
  return { ...verdict, ms };
}

const [mode, ...rest] = process.argv.slice(2);

if (mode === 'green') {
  process.exit(e2e({}, rest).exit);
} else if (mode === 'red') {
  if (!RULES[rest[0]]) {
    console.error(`usage: node scripts/prove.mjs red <${Object.keys(RULES).join('|')}>`);
    process.exit(2);
  }
  process.exit(red(rest[0]).ok ? 0 : 1);
} else {
  // Extra arguments go to the green run only, for example: npm run prove -- --repeat-each 5
  const all = e2e({}, process.argv.slice(2));
  const rows = Object.entries(RULES).map(([key, r]) => {
    const never = green(all.results, `never-${key}`);
    const pair = r.pair ? green(all.results, r.pair) : { ok: true, text: 'in the same test' };
    const off = red(key);
    return { key, rule: r.rule, never, pair, off, ok: never.ok && pair.ok && off.ok };
  });

  const head = ['rule', 'never test, safeguard ON', 'normal request still works', 'never test, safeguard OFF', 'as expected'];
  const table = [head, ...rows.map((r) => [`${r.key}: ${r.rule}`, r.never.text, r.pair.text, r.off.text, r.ok ? 'yes' : 'NO'])];
  const width = head.map((_, col) => Math.max(...table.map((line) => line[col].length)));
  console.log(`\n${table.map((line) => line.map((cell, col) => cell.padEnd(width[col])).join('  |  ')).join('\n')}\n`);
  const suite = all.results.filter((r) => r.status === 'passed').length;
  console.log(`green run: ${suite}/${all.results.length} test runs passed (exit ${all.exit})`);
  const videoMs = rows.reduce((sum, r) => sum + r.off.ms, 0);
  console.log(`red runs recorded: ${(videoMs / 1000).toFixed(1)} s in total${videoMs > VIDEO_BUDGET_MS ? ' -> OVER the 2 minute limit' : ''}, files in .e2e/videos/`);
  const ok = all.exit === 0 && rows.every((r) => r.ok) && videoMs <= VIDEO_BUDGET_MS;
  console.log(ok ? 'every pair is as expected: green passes, red fails on the rule' : 'NOT every pair is as expected, see the table');
  process.exit(ok ? 0 : 1);
}
