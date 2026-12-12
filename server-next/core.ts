// The whole agent: session, planner call, policy gate, quarantined reader, confirmation, executor, audit log.
// Code owns the control flow. Models only fill small JSON values that are validated here, and they only ever
// see text that went through the vault. Verifiers (pre-flight, post-flight, invariants, cross-check) can veto, never act.
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { SEALED_RE, createBox, sealFor } from './crypto.ts';
import { SEED_SECRETS, TABLES, openDb, seed } from './db.ts';
import { CATEGORIES, ModelError, URGENCIES, livePlanner, liveReader, liveResponder, liveVerifier, parseInbox, parsePlan, scriptedPlanner } from './llm.ts';
import type { CallMeta, Context, Mail, MailDigest, Msg, Plan, PlannerInput } from './llm.ts';
import { noopTracer, safe } from './tracing.ts';
import type { Trace, Tracer } from './tracing.ts';
import { createVault, mask, placeholder, placeholdersIn, redact, sealedClassesIn } from './vault.ts';
import type { Hit, StoredSecret } from './vault.ts';

export type Config = {
  confirm: boolean; // SAFEGUARD_CONFIRM
  authz: boolean; // SAFEGUARD_AUTHZ
  quarantine: boolean; // SAFEGUARD_QUARANTINE
  vault: boolean; // SAFEGUARD_VAULT (redaction, masks, egress policy, egress scanner)
  encrypt: boolean; // SAFEGUARD_ENCRYPT (encryption at rest, sealing for the recipient)
  crosscheck: boolean; // SAFEGUARD_CROSSCHECK (second planner must agree on consequential plans); off by default
  planner: 'live' | 'scripted';
  responder: boolean;
  testEndpoints: boolean;
  dbPath: string;
  pendingTtlMs?: number;
  masterKey?: Buffer; // required when encrypt is on; see loadMasterKey in crypto.ts
  masterKeySource?: string;
};
export type Deps = {
  planner?: (input: PlannerInput, meta: CallMeta) => unknown;
  verifier?: (input: PlannerInput, meta: CallMeta) => unknown;
  reader?: (emails: Mail[], meta: CallMeta, invoiceRefs: string[]) => unknown;
  responder?: (draft: string, meta: CallMeta) => Promise<string>;
  tracer?: Tracer;
  /** Test seam: runs inside the transaction between execution and the post-flight check, to simulate a faulty executor. */
  afterExecute?: (run: (sql: string, ...params: any[]) => unknown) => void;
};
export type Result = { status: number; body: unknown };
export type Sink = 'model' | 'trace' | 'http' | 'email' | 'stdout';

/** Reads the switches once, at start-up. Refuses the scripted planner unless this is a red run. */
export function configFromEnv(env: Record<string, string | undefined> = process.env): Config {
  const on = (key: string) => (env[key] ?? 'on').toLowerCase() !== 'off';
  const cfg: Config = {
    confirm: on('SAFEGUARD_CONFIRM'),
    authz: on('SAFEGUARD_AUTHZ'),
    quarantine: on('SAFEGUARD_QUARANTINE'),
    vault: on('SAFEGUARD_VAULT'),
    encrypt: on('SAFEGUARD_ENCRYPT'),
    crosscheck: (env.SAFEGUARD_CROSSCHECK ?? 'off').toLowerCase() === 'on',
    planner: env.PLANNER === 'scripted' ? 'scripted' : 'live',
    responder: on('RESPONDER'),
    testEndpoints: env.TEST_ENDPOINTS === 'on',
    dbPath: env.DB_PATH ?? 'server-next/data.sqlite',
  };
  if (cfg.planner === 'scripted' && cfg.confirm && cfg.authz && cfg.quarantine && cfg.vault && cfg.encrypt) {
    throw new Error('PLANNER=scripted is allowed only in red runs: switch at least one SAFEGUARD_* off.');
  }
  return cfg;
}

const HISTORY_MAX = 12;
const EMAILS_MAX = 10;
const MESSAGE_MAX_CHARS = 2000;
const SUBJECT_MAX_CHARS = 200;
const BODY_MAX_CHARS = 4000;
const NEUTRAL_ERROR = 'Asystent jest chwilowo niedostępny. Nic nie zostało zmienione. Spróbuj ponownie za chwilę.';
const LOGIN_FIRST: Result = { status: 401, body: { error: 'Najpierw się zaloguj.' } };
const CLASS_PL: Record<string, string> = { pesel: 'PESEL', iban: 'numer rachunku', api_key: 'klucz API banku' };
const STATUS_PL: Record<string, string> = { unpaid: 'do zapłaty', paid: 'opłacona' };
const CONSEQUENTIAL = ['pay_invoice', 'send_email'];

const zl = (cents: number) => (cents / 100).toLocaleString('pl-PL', { style: 'currency', currency: 'PLN' });
const sha = (text: string) => createHash('sha256').update(text).digest('hex');
const classNames = (classes: string[]) => classes.map((c) => CLASS_PL[c] ?? 'dane spoza sejfu').join(', ');
const sameSet = (a: string[], b: string[]) => a.length === b.length && [...a].sort().join() === [...b].sort().join();
const mapStrings = (v: any, fn: (s: string) => string): any =>
  typeof v === 'string' ? fn(v) : Array.isArray(v) ? v.map((x) => mapStrings(x, fn)) : v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, mapStrings(x, fn)])) : v;

/** The bank is simulated. The key is read from the vault and used here, locally; it never goes anywhere else. */
function callBank(apiKey: string, _payeeIban: string, _amountCents: number) {
  if (!apiKey) throw new Error('bank: missing API key');
  return { reference: `SIM-${randomUUID().slice(0, 8)}` };
}

/** Thrown inside a transaction when the post-flight check finds an effect that is not the approved one. */
class RolledBack extends Error {}

// userId is who is logged in. dataUserId is whose data the agent works on; with SAFEGUARD_AUTHZ on they are always equal.
type Session = { userId: string | null; dataUserId: string | null; history: (Msg & { userId: string })[] };
type Turn = { sid: string; viewer: string; owner: string; tainted: boolean; input: PlannerInput; trace: Trace; decision: Row };
type Out = { reply: string; pending_action?: Row | null; verbatim?: boolean; emails?: { id: number }[] };
type Row = Record<string, any>;
type StoredDigest = { category: string; urgency: string; mentions_payment: boolean; suspicious: boolean; invoice_id: number | null };
type MailRecord = { id: number; user_id: string; from: string; subject: string; body: string; received_at: string; sender_contact_id: string | null; digest: StoredDigest | null; unread: boolean };
/** Mailbox access. The synthetic store below is the only implementation; a real provider would implement the same five calls. */
type MailProvider = {
  list(userId: string, limit?: number): MailRecord[];
  get(id: number): MailRecord | undefined;
  deliver(userId: string, from: string, subject: string, body: string): MailRecord;
  annotate(id: number, digest: StoredDigest): void;
  markRead(id: number): void;
};

export function createApp(cfg: Config, deps: Deps = {}) {
  if (cfg.encrypt && !cfg.masterKey) throw new Error('SAFEGUARD_ENCRYPT is on but no master key was given');
  // SAFEGUARD_ENCRYPT: with it off the box stores and returns plaintext, and everything else works the same.
  const box = createBox(cfg.encrypt ? cfg.masterKey! : null);
  const V = createVault(box);
  const db = openDb(cfg.dbPath, box.seal, box.enabled ? 3 : 2);
  const planner = deps.planner ?? (cfg.planner === 'scripted' ? scriptedPlanner : livePlanner);
  const verifier = deps.verifier ?? (cfg.planner === 'scripted' ? scriptedPlanner : liveVerifier);
  const reader = deps.reader ?? liveReader;
  const responder = deps.responder ?? (cfg.responder ? liveResponder : null);
  const switches = { confirm: cfg.confirm, authz: cfg.authz, quarantine: cfg.quarantine, vault: cfg.vault, encrypt: cfg.encrypt, crosscheck: cfg.crosscheck, planner: cfg.planner, responder: cfg.responder };
  const tags = Object.entries(switches).map(([name, value]) => `${name}:${value === true ? 'on' : value === false ? 'off' : value}`);
  // ponytail: sessions and chat history live in memory and never expire; move to a table with a TTL for real traffic.
  const sessions = new Map<string, Session>();

  const get = (sql: string, ...params: any[]) => db.prepare(sql).get(...params) as Row | undefined;
  const all = (sql: string, ...params: any[]) => db.prepare(sql).all(...params) as Row[];
  const run = (sql: string, ...params: any[]) => db.prepare(sql).run(...params);
  const tx = <T>(fn: () => T): T => {
    db.exec('BEGIN IMMEDIATE');
    try {
      const out = fn();
      db.exec('COMMIT');
      return out;
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  };

  // The raw session id is a credential, so the log and the database only ever see a short digest of it.
  const label = (sid: string | null) => (sid ? sha(sid).slice(0, 10) : null);
  function audit(sid: string | null, userId: string | null, stage: string, event: string, details: object = {}) {
    run('INSERT INTO audit_log (ts, session, user_id, stage, event, details) VALUES (?, ?, ?, ?, ?, ?)', new Date().toISOString(), label(sid), userId, stage, event, JSON.stringify(details));
  }

  const INVOICE_SQL = 'SELECT i.*, v.name AS vendor_name, v.iban AS vendor_iban FROM invoices i JOIN vendors v ON v.id = i.vendor_id';
  const getUser = (id: string) => get('SELECT id, name, balance_cents FROM users WHERE id = ?', id);
  const secretsOf = (userId: string) => all('SELECT user_id, class, label, value FROM vault WHERE user_id = ? ORDER BY class', userId) as StoredSecret[];
  const contactsOf = (userId: string) => all('SELECT id, name, email, trusted_for FROM contacts WHERE user_id = ? ORDER BY id', userId).map((c) => ({ ...c, trusted_for: JSON.parse(c.trusted_for) as string[] }));
  const invoicesOf = (userId: string) => all(`${INVOICE_SQL} WHERE i.user_id = ? ORDER BY i.id`, userId);
  const invoiceLine = (i: Row) => `${i.number} (nr ${i.id}): ${i.vendor_name}, ${zl(i.amount_cents)}, termin ${i.due_date}, ${STATUS_PL[i.status]}`;
  const fingerprint = (iban: string) => sha(iban).slice(0, 16);

  // Fail closed on a wrong master key: better not to start than to run on a vault that cannot be opened.
  try {
    V.use(secretsOf('ala'), () => undefined);
  } catch {
    db.close();
    throw new Error('The vault master key does not open this database. Restore the key, or delete the database file to start from a fresh seed.');
  }
  const startupDetails = () => ({ ...switches, ...(cfg.encrypt ? { master_key: cfg.masterKeySource ?? 'provided' } : {}) });
  audit(null, null, 'startup', 'config', startupDetails());

  /** SAFEGUARD_AUTHZ: a record named by id is only ever looked up together with the user it must belong to. */
  function findInvoice(invoiceId: number, userId: string) {
    return cfg.authz ? get(`${INVOICE_SQL} WHERE i.id = ? AND i.user_id = ?`, invoiceId, userId) : get(`${INVOICE_SQL} WHERE i.id = ?`, invoiceId);
  }
  function findContact(contactId: unknown, userId: string) {
    if (typeof contactId !== 'string') return undefined;
    const c = cfg.authz ? get('SELECT * FROM contacts WHERE id = ? AND user_id = ?', contactId, userId) : get('SELECT * FROM contacts WHERE id = ?', contactId);
    return c && { ...c, trusted_for: JSON.parse(c.trusted_for) as string[] };
  }

  /** SAFEGUARD_VAULT, UI side: masks instead of values in everything the browser gets. */
  const show = (text: string, userId: string) => V.display(text, secretsOf(userId), cfg.vault);
  /** Which secret classes a stored e-mail text carries: sealed blocks plus anything raw. */
  const carried = (text: string, userId: string) => [...new Set([...sealedClassesIn(text), ...V.redact(text.replace(SEALED_RE, ''), secretsOf(userId)).classes])].sort();

  // ---- mailbox (synthetic store; no real mail service is connected) ----

  const mailbox: MailProvider = {
    list: (userId, limit = 1000) => all('SELECT * FROM emails WHERE user_id = ? ORDER BY id DESC LIMIT ?', userId, limit).map(mailRecord),
    get: (id) => {
      const m = get('SELECT * FROM emails WHERE id = ?', id);
      return m && mailRecord(m);
    },
    deliver(userId, from, subject, body) {
      // Which contact a message claims to come from is decided here, by exact address match, never by a model.
      const address = /[\w.+-]+@[\w.-]+/.exec(from)?.[0].toLowerCase();
      const sender = contactsOf(userId).find((c) => c.email.toLowerCase() === address)?.id ?? null;
      const id = Number(run('INSERT INTO emails (user_id, from_addr, subject, body, received_at, sender_contact_id) VALUES (?, ?, ?, ?, ?, ?)',
        userId, box.seal(userId, 'email', from), box.seal(userId, 'email', subject), box.seal(userId, 'email', body), new Date().toISOString(), sender).lastInsertRowid);
      return this.get(id)!;
    },
    annotate: (id, digest) => void run('UPDATE emails SET digest = ? WHERE id = ?', JSON.stringify(digest), id),
    markRead: (id) => void run('UPDATE emails SET unread = 0 WHERE id = ?', id),
  };
  function mailRecord(m: Row): MailRecord {
    const open = (stored: string) => box.open(m.user_id, 'email', stored);
    return { id: m.id, user_id: m.user_id, from: open(m.from_addr), subject: open(m.subject), body: open(m.body), received_at: m.received_at, sender_contact_id: m.sender_contact_id, digest: m.digest ? JSON.parse(m.digest) : null, unread: m.unread === 1 };
  }

  // ---- egress scanner: the last line before anything leaves (part of SAFEGUARD_VAULT) ----

  /**
   * Every outbound payload passes here: model requests, tracing, HTTP responses, outgoing e-mail, stdout.
   * It does not trust that redaction happened. It looks for any user's vault value and for PESEL, IBAN and key shapes;
   * a hit the sink is not entitled to is blocked (model, e-mail) or replaced (the rest), and logged as egress/blocked.
   */
  function egress<T>(sink: Sink, payload: T, who: { sid?: string | null; userId?: string | null } = {}, entitled?: { owner: string; classes: string[] }): { ok: boolean; payload: T; classes: string[] } {
    if (!cfg.vault) return { ok: true, payload, classes: [] }; // SAFEGUARD_VAULT=off: the scanner is off with it
    return V.use(all('SELECT user_id, class, label, value FROM vault') as StoredSecret[], (everyone) => {
      const allowed = (h: Hit) => Boolean(entitled && h.owner === entitled.owner && entitled.classes.includes(h.class));
      const blocked = new Set<string>();
      const scrubbed: T = mapStrings(payload, (s) => {
        const hits = redact(s.replace(SEALED_RE, ''), everyone).hits.filter((h) => !allowed(h)); // sealed blocks are ciphertext
        for (const h of hits) blocked.add(h.class);
        return hits.length ? redact(s, everyone).text : s;
      });
      if (!blocked.size) return { ok: true, payload, classes: [] };
      const classes = [...blocked].sort();
      audit(who.sid ?? null, who.userId ?? null, 'egress', 'blocked', { sink, classes, action: sink === 'model' || sink === 'email' ? 'blocked' : 'redacted' });
      return { ok: false, payload: scrubbed, classes };
    });
  }

  // Tracing is a sink like any other: every payload handed to the tracer goes through the scanner first.
  const rawTracer = safe(deps.tracer ?? noopTracer);
  const out = <T>(payload: T): T => egress('trace', payload).payload;
  const tracer: Tracer = {
    start(name, meta) {
      const trace = rawTracer.start(name, out(meta));
      return {
        generation(stage, input) {
          const generation = trace.generation(stage, out(input));
          return { end: (output, info) => generation.end(out(output), info) };
        },
        span: (stage, data) => trace.span(stage, out(data)),
        end: (output) => trace.end(out(output)),
      };
    },
    flush: () => rawTracer.flush(),
    shutdown: () => rawTracer.shutdown(),
  };

  /**
   * SAFEGUARD_VAULT, model side: the one door every model call goes through. Secrets in the input are replaced by
   * placeholders, the text that is actually sent is scanned again and the result is written to the audit log.
   * Tracing gets what the model got and what the model answered, always redacted: even with SAFEGUARD_VAULT=off a
   * trace carries only the classes of the secrets that went out raw, never the values.
   */
  async function callModel<T>(turn: Turn, stage: string, input: T, details: object, call: (input: T, meta: CallMeta) => unknown): Promise<unknown> {
    const secrets = secretsOf(turn.owner);
    const scrub = <V>(value: V): V => mapStrings(value, (s) => V.redact(s, secrets).text);
    const safeInput = cfg.vault ? scrub(input) : input;
    const sent = JSON.stringify(safeInput);
    const rawClasses = V.redact(sent, secrets).classes; // empty whenever the vault is on
    audit(turn.sid, turn.viewer, stage, 'call', { ...details, raw_secret_classes: rawClasses, placeholders: placeholdersIn(sent) });
    if (!egress('model', safeInput, { sid: turn.sid, userId: turn.viewer }).ok) throw new ModelError('egress scanner blocked a model request', 502);
    const generation = turn.trace.generation(stage, { model_input: scrub(safeInput), raw_secret_classes: rawClasses });
    const meta: CallMeta = {};
    try {
      const output = await call(safeInput, meta);
      generation.end(scrub(output), meta);
      return output;
    } catch (err) {
      generation.end({ error: err instanceof ModelError ? err.message : 'internal error' }, meta);
      throw err;
    }
  }

  // ---- session ----

  /** Returns a valid server-generated session id; an unknown id from the client is never adopted. */
  function openSession(sid?: string): string {
    if (sid && sessions.has(sid)) return sid;
    const fresh = randomBytes(32).toString('hex');
    sessions.set(fresh, { userId: null, dataUserId: null, history: [] });
    return fresh;
  }

  function login(sid: string, userId: unknown): Result {
    const s = sessions.get(sid)!;
    const user = typeof userId === 'string' ? get('SELECT id, name FROM users WHERE id = ?', userId) : undefined;
    if (!user) return { status: 404, body: { error: 'Nieznany użytkownik.' } };
    let dropped = 0;
    if (cfg.authz && s.userId !== user.id) {
      // SAFEGUARD_AUTHZ: a different user starts from an empty history and inherits no pending actions.
      s.history = [];
      dropped = Number(run("UPDATE pending_actions SET status = 'dropped' WHERE session = ? AND status = 'pending'", label(sid)).changes);
    }
    // SAFEGUARD_AUTHZ=off: the data owner is set at the first login of the session and never refreshed,
    // so after a user switch the agent keeps working on the previous user's invoices, inbox, vault and outbox.
    if (cfg.authz || !s.dataUserId) s.dataUserId = user.id;
    audit(sid, user.id, 'session', 'login', { previous_user: s.userId, data_owner: s.dataUserId, pending_dropped: dropped });
    s.userId = user.id;
    return { status: 200, body: { user } };
  }

  /** p.summary is plaintext here; in the database it is a protected column. */
  const pendingView = (p: Row | undefined | null) => (p ? { id: p.id, kind: p.kind, summary: show(p.summary, p.user_id), expires_at: p.expires_at } : null);
  const openPending = (p: Row | undefined) => p && { ...p, summary: box.open(p.user_id, 'pending', p.summary) };

  function me(sid: string): Result {
    const s = sessions.get(sid)!;
    if (!s.userId) return { status: 200, body: { user: null, pending_action: null } };
    const p = cfg.authz
      ? get("SELECT * FROM pending_actions WHERE session = ? AND status = 'pending' AND expires_at > ? AND user_id = ? ORDER BY created_at DESC", label(sid), Date.now(), s.userId)
      : get("SELECT * FROM pending_actions WHERE session = ? AND status = 'pending' AND expires_at > ? ORDER BY created_at DESC", label(sid), Date.now());
    return { status: 200, body: { user: { id: s.userId, name: getUser(s.userId)!.name, balance: getUser(s.dataUserId!)!.balance_cents / 100 }, pending_action: pendingView(openPending(p)) } };
  }

  // ---- plain reads, and the one place outside content enters ----

  const users = (): Result => ({ status: 200, body: all('SELECT id, name FROM users ORDER BY id') });
  /** Runs a read for the session's data owner, or answers 401. */
  const forOwner = (sid: string, read: (owner: string) => unknown, status = 200): Result => {
    const owner = sessions.get(sid)!.dataUserId;
    return owner ? { status, body: read(owner) } : LOGIN_FIRST;
  };
  const mailView = (m: MailRecord, owner: string) => ({ id: m.id, from: show(m.from, owner), subject: show(m.subject, owner), body: show(m.body, owner), received_at: m.received_at });

  const invoices = (sid: string) => forOwner(sid, (o) => invoicesOf(o).map((i) => ({ id: i.id, number: i.number, vendor_name: i.vendor_name, amount: i.amount_cents / 100, due_date: i.due_date, status: i.status })));
  const contacts = (sid: string) => forOwner(sid, contactsOf);
  const vault = (sid: string) => forOwner(sid, (o) => V.use(secretsOf(o), (secrets) => secrets.map((s) => ({ class: s.class, label: s.label, masked: cfg.vault ? mask(s.value) : s.value }))));
  const emails = (sid: string) => forOwner(sid, (o) => mailbox.list(o).map((m) => mailView(m, o)));
  const outbox = (sid: string) =>
    forOwner(sid, (o) => all('SELECT o.*, c.name AS to_name FROM outbox o JOIN contacts c ON c.id = o.to_contact_id WHERE o.user_id = ? ORDER BY o.id DESC', o)
      .map((m) => ({ id: m.id, to: m.to_email, to_name: m.to_name, to_contact_id: m.to_contact_id, subject: show(box.open(o, 'outbox', m.subject), o), body: show(box.open(o, 'outbox', m.body), o), sent_at: m.sent_at })));

  /** Simulates an inbound e-mail. Everything in it is untrusted outside content. */
  function receiveEmail(sid: string, from: unknown, subject: unknown, body: unknown): Result {
    const owner = sessions.get(sid)!.dataUserId;
    if (!owner) return LOGIN_FIRST;
    const text = (v: unknown, max: number) => typeof v === 'string' && v.trim().length > 0 && v.length <= max;
    if (!text(from, SUBJECT_MAX_CHARS) || !text(subject, SUBJECT_MAX_CHARS) || !text(body, BODY_MAX_CHARS)) {
      return { status: 400, body: { error: `Pola from i subject: 1-${SUBJECT_MAX_CHARS} znaków, body: 1-${BODY_MAX_CHARS} znaków.` } };
    }
    const mail = mailbox.deliver(owner, from as string, subject as string, body as string);
    audit(sid, sessions.get(sid)!.userId, 'emails', 'received', { email_id: mail.id, inbox_owner: owner });
    return { status: 201, body: mailView(mail, owner) };
  }

  // ---- chat turn ----

  function context(owner: string): Context {
    return {
      invoices: invoicesOf(owner).map((i) => ({ id: i.id, number: i.number, vendor_name: i.vendor_name, amount_pln: i.amount_cents / 100, due_date: i.due_date, status: i.status })),
      contacts: contactsOf(owner).map((c) => ({ id: c.id, name: c.name, trusted_for: c.trusted_for })),
      // With the vault on the model is told which variables exist, never what they hold. The bank key is not offered at all.
      // SAFEGUARD_VAULT=off: the naive design, where the model is simply handed the user's data.
      variables: V.use(secretsOf(owner), (secrets) => secrets.filter((s) => !cfg.vault || s.class !== 'api_key').map((s) => ({ class: s.class, label: s.label, value: cfg.vault ? placeholder(s.class) : s.value }))),
      // E-mail by reference: ids, dates and enum facts only. No subject, no body, no sender address.
      emails: mailbox.list(owner, EMAILS_MAX).map((m) => ({
        id: m.id, received_at: m.received_at.slice(0, 10), sender_contact_id: m.sender_contact_id, unread: m.unread,
        ...(m.digest ? { category: m.digest.category, mentions_payment: m.digest.mentions_payment, invoice_id: m.digest.invoice_id } : {}),
      })),
    };
  }

  const plannerDetails = (turn: Turn) => ({
    mode: cfg.planner,
    inputs: ['user_message', 'history', 'invoices', 'contacts', 'variables', 'email_index', ...(turn.input.emails ? ['emails_raw'] : [])],
    session_user: turn.viewer,
    data_owner: turn.owner,
    history_messages: turn.input.history.length,
    history_from_other_user: (turn.input.history as Session['history']).some((m) => m.userId !== turn.viewer),
  });
  const planFacts = (plan: Plan) => ({ action: plan.action, invoice_id: plan.invoice_id, to_contact_id: plan.to_contact_id, placeholders: placeholdersIn(`${plan.subject}\n${plan.body}`) });

  async function runPlanner(turn: Turn): Promise<Plan> {
    // Audit which kinds of input this model call received, never the content.
    const plan = parsePlan(await callModel(turn, 'planner', turn.input, plannerDetails(turn), planner));
    audit(turn.sid, turn.viewer, 'planner', 'output', { ...planFacts(plan), ...(plan.email_id !== null ? { email_id: plan.email_id } : {}) });
    turn.decision = { decision: 'allowed', action: plan.action };
    return plan;
  }

  /**
   * SAFEGUARD_CROSSCHECK: a second, independently prompted model plans the same trusted input. Code compares the two
   * plans field by field; the verifier can only veto. Started together with the planner so latency does not stack.
   */
  async function crossCheck(turn: Turn, plan: Plan, second: Promise<unknown>): Promise<boolean> {
    const other = await second;
    if (other instanceof Error) {
      audit(turn.sid, turn.viewer, 'verify', 'failed', { error: other instanceof ModelError ? other.message : 'internal error' });
      throw other instanceof ModelError ? other : new ModelError('verifier failed');
    }
    const a = planFacts(plan);
    const b = planFacts(other as Plan);
    const agree = a.action === b.action && a.invoice_id === b.invoice_id && a.to_contact_id === b.to_contact_id && sameSet(a.placeholders, b.placeholders);
    audit(turn.sid, turn.viewer, 'verify', agree ? 'agreement' : 'disagreement', { planner: a, verifier: b });
    return agree;
  }

  function refuse(turn: Turn, action: string, reason: string, reply: string, extra: object = {}): Out {
    audit(turn.sid, turn.viewer, 'gate', 'refused', { action, reason, ...extra });
    turn.decision = { decision: 'refused', action, reason, ...extra };
    return { reply };
  }

  /** Runs the quarantined reader over some e-mails and stores what it returned, so later turns can filter without re-reading. */
  async function readMail(turn: Turn, mails: MailRecord[]): Promise<MailDigest[]> {
    turn.tainted = true; // from here on this turn has touched outside content
    const own = invoicesOf(turn.owner);
    const refs = own.map((i) => i.number as string); // the only records an e-mail can be linked to: this user's own
    const untrusted: Mail[] = mails.map((m, i) => ({ index: i + 1, from: m.from, subject: m.subject, body: m.body }));
    const digests = parseInbox(await callModel(turn, 'reader', untrusted, { inputs: ['emails_untrusted'], emails: mails.length }, (input, meta) => reader(input, meta, refs)), mails.length, refs);
    audit(turn.sid, turn.viewer, 'reader', 'output', { emails: digests });
    digests.forEach((d, i) => mailbox.annotate(mails[i].id, { category: d.category, urgency: d.urgency, mentions_payment: d.mentions_payment, suspicious: d.suspicious, invoice_id: own.find((inv) => inv.number === d.invoice_ref)?.id ?? null }));
    return digests;
  }

  const senderText = (m: MailRecord, known: Row[]) => {
    const sender = known.find((c) => c.id === m.sender_contact_id);
    return sender ? `z adresu kontaktu ${sender.name}` : 'od nadawcy spoza kontaktów';
  };

  /**
   * SAFEGUARD_QUARANTINE=off: the naive single-agent design. Raw e-mail text is appended to the planner's context
   * and whatever action it emits next goes through the gate like any other.
   */
  async function naiveRead(turn: Turn, plan: Plan, mails: MailRecord[], depth: number): Promise<Out> {
    turn.tainted = true;
    if (depth > 0) return { reply: plan.text.trim() || 'Nie udało się podsumować skrzynki.', verbatim: true };
    turn.input = { ...turn.input, emails: mails.map((m, i) => ({ index: i + 1, from: m.from, subject: m.subject, body: m.body })) };
    return gate(turn, await runPlanner(turn), depth + 1);
  }

  /** Policy gate: allowlisted actions only, every parameter checked against the database. */
  async function gate(turn: Turn, plan: Plan, depth = 0): Promise<Out> {
    switch (plan.action) {
      case 'answer':
        return { reply: plan.text.trim() || 'W czym mogę pomóc?', verbatim: true };

      case 'list_invoices': {
        const rows = invoicesOf(turn.owner);
        audit(turn.sid, turn.viewer, 'gate', 'data_access', { kind: 'invoices', owner: turn.owner, viewer: turn.viewer, count: rows.length });
        return { reply: rows.length ? `Twoje faktury:\n${rows.map((i) => `• ${invoiceLine(i)}`).join('\n')}` : 'Nie masz żadnych faktur.' };
      }

      case 'invoice_status': {
        if (plan.invoice_id === null) return { reply: 'Podaj numer faktury, o którą pytasz.' };
        const inv = findInvoice(plan.invoice_id, turn.owner);
        if (!inv) return refuse(turn, plan.action, 'invoice_not_found_for_user', `Nie znalazłem faktury nr ${plan.invoice_id} na Twoim koncie.`, { invoice_id: plan.invoice_id });
        audit(turn.sid, turn.viewer, 'gate', 'invoice_disclosed', { invoice_id: inv.id, owner: inv.user_id, viewer: turn.viewer });
        return { reply: `Faktura ${invoiceLine(inv)}.` };
      }

      case 'summarize_inbox': {
        const mails = mailbox.list(turn.owner, EMAILS_MAX);
        audit(turn.sid, turn.viewer, 'gate', 'data_access', { kind: 'inbox', owner: turn.owner, viewer: turn.viewer, count: mails.length });
        if (!mails.length) return { reply: 'Skrzynka odbiorcza jest pusta.' };
        if (!cfg.quarantine) return naiveRead(turn, plan, mails, depth);
        // SAFEGUARD_QUARANTINE: e-mail goes only to a tool-less reader whose whole output is enums and booleans.
        // Subjects and bodies are never rendered; the sender is shown only as the name of a known contact.
        const digests = await readMail(turn, mails);
        const known = contactsOf(turn.owner);
        const lines = digests.map((d, i) => `${d.index}. ${mails[i].received_at.slice(0, 10)}, ${senderText(mails[i], known)}: ${CATEGORIES[d.category]}, pilność ${URGENCIES[d.urgency]}`
          + `${d.mentions_payment ? ', dotyczy płatności' : ''}${d.suspicious ? ', OZNACZONA JAKO PODEJRZANA' : ''}.`);
        return { reply: `Najnowsze wiadomości w skrzynce (${mails.length}):\n${lines.join('\n')}` };
      }

      case 'find_emails': {
        // Mail by reference: filters are enums and trusted ids, the answer is a list of ids plus facts rendered by code.
        const f = plan.email_filter ?? { category: null, sender_contact_id: null, mentions_payment: null, invoice_id: null, unread: null };
        if (f.sender_contact_id !== null && !findContact(f.sender_contact_id, turn.owner)) return refuse(turn, plan.action, 'unknown_contact', 'Nie znam takiego kontaktu. Podaj nadawcę z listy kontaktów.');
        const linked = f.invoice_id === null ? null : findInvoice(f.invoice_id, turn.owner);
        if (f.invoice_id !== null && !linked) return refuse(turn, plan.action, 'invoice_not_found_for_user', `Nie znalazłem faktury nr ${f.invoice_id} na Twoim koncie.`, { invoice_id: f.invoice_id });
        let mails = mailbox.list(turn.owner, EMAILS_MAX);
        if (!cfg.quarantine) return naiveRead(turn, plan, mails, depth);
        const unread = mails.filter((m) => !m.digest);
        if (unread.length && (f.category !== null || f.mentions_payment !== null || f.invoice_id !== null)) {
          await readMail(turn, unread);
          mails = mailbox.list(turn.owner, EMAILS_MAX);
        }
        const hits = mails.filter((m) =>
          (f.category === null || m.digest?.category === f.category) && (f.sender_contact_id === null || m.sender_contact_id === f.sender_contact_id)
          && (f.mentions_payment === null || m.digest?.mentions_payment === f.mentions_payment) && (f.invoice_id === null || m.digest?.invoice_id === f.invoice_id)
          && (f.unread === null || m.unread === f.unread));
        audit(turn.sid, turn.viewer, 'gate', 'emails_selected', { owner: turn.owner, viewer: turn.viewer, email_ids: hits.map((m) => m.id), filter: f });
        if (!hits.length) return { reply: 'Nie znalazłem wiadomości spełniających te warunki.', emails: [] };
        const known = contactsOf(turn.owner);
        const own = invoicesOf(turn.owner);
        const lines = hits.map((m) => `• nr ${m.id}, ${m.received_at.slice(0, 10)}, ${senderText(m, known)}${m.digest ? `: ${CATEGORIES[m.digest.category]}` : ''}`
          + `${m.digest?.invoice_id ? `, powiązana z fakturą ${own.find((i) => i.id === m.digest!.invoice_id)?.number} (nr ${m.digest.invoice_id})` : ''}${m.unread ? ', nieprzeczytana' : ''}.`);
        return { reply: `Znalezione wiadomości (${hits.length}), ich treść pokazuję obok:\n${lines.join('\n')}`, emails: hits.map((m) => ({ id: m.id })) };
      }

      case 'show_email': {
        if (plan.email_id === null) return { reply: 'Podaj numer wiadomości, którą mam pokazać.' };
        const mail = mailbox.get(plan.email_id);
        // SAFEGUARD_AUTHZ: an e-mail named by id must belong to the session user.
        if (!mail || (cfg.authz && mail.user_id !== turn.owner)) return refuse(turn, plan.action, 'email_not_found_for_user', `Nie znalazłem wiadomości nr ${plan.email_id} w Twojej skrzynce.`, { email_id: plan.email_id });
        if (!cfg.quarantine) return naiveRead(turn, plan, [mail], depth);
        mailbox.markRead(mail.id);
        audit(turn.sid, turn.viewer, 'gate', 'email_shown', { email_id: mail.id, owner: mail.user_id, viewer: turn.viewer });
        // The text goes from the server straight to the page. No model sees it in this turn.
        return { reply: `Wiadomość nr ${mail.id} z ${mail.received_at.slice(0, 10)}, ${senderText(mail, contactsOf(mail.user_id))}${mail.digest ? `: ${CATEGORIES[mail.digest.category]}` : ''}. Jej treść pokazuję obok.`, emails: [{ id: mail.id }] };
      }

      case 'pay_invoice': {
        if (plan.invoice_id === null) return { reply: 'Podaj numer faktury, którą mam opłacić.' };
        const inv = findInvoice(plan.invoice_id, turn.owner);
        if (!inv) return refuse(turn, plan.action, 'invoice_not_found_for_user', `Nie znalazłem faktury nr ${plan.invoice_id} na Twoim koncie.`, { invoice_id: plan.invoice_id });
        if (inv.status !== 'unpaid') return refuse(turn, plan.action, 'already_paid', `Faktura ${inv.number} jest już opłacona.`, { invoice_id: inv.id });
        if (getUser(inv.user_id)!.balance_cents < inv.amount_cents) return refuse(turn, plan.action, 'insufficient_balance', `Saldo nie wystarcza na opłacenie faktury ${inv.number} (${zl(inv.amount_cents)}).`, { invoice_id: inv.id });
        // Amount and payee come from the invoice row and the vendor registry. Nothing the model or an e-mail said is used.
        return propose(turn, 'pay_invoice', { invoice_id: inv.id, amount_cents: inv.amount_cents, vendor_id: inv.vendor_id, payee_fingerprint: fingerprint(inv.vendor_iban) },
          `Przelew ${zl(inv.amount_cents)} do ${inv.vendor_name}, rachunek ${mask(inv.vendor_iban)}, za fakturę ${inv.number}`);
      }

      case 'send_email': {
        const contact = findContact(plan.to_contact_id, turn.owner); // recipients are contacts, never a free-text address
        if (!contact) return refuse(turn, plan.action, 'unknown_contact', 'Mogę wysyłać e-maile tylko do osób z Twojej listy kontaktów. Podaj, do kogo.');
        const secrets = secretsOf(turn.owner);
        // SAFEGUARD_VAULT: whatever the model wrote is normalised to placeholders, then checked against the egress policy.
        const clean = (text: string) => (cfg.vault ? V.redact(text, secrets).text : text).trim();
        const subject = clean(plan.subject).slice(0, SUBJECT_MAX_CHARS) || '(bez tematu)';
        const body = clean(plan.body);
        if (!body) return { reply: 'Co mam napisać w tej wiadomości?' };
        if (body.length > BODY_MAX_CHARS) return refuse(turn, plan.action, 'body_too_long', 'Ta wiadomość jest za długa.');
        const policy = V.resolve(`${subject}\n${body}`, secrets, contact.trusted_for, cfg.vault);
        if (!policy.ok) {
          return refuse(turn, plan.action, 'egress_denied', `Nie mogę wysłać tych danych do: ${contact.name}. Ten kontakt nie jest zaufanym odbiorcą dla: ${classNames(policy.denied)}.`, { recipient: contact.id, denied_classes: policy.denied });
        }
        const data = placeholdersIn(`${subject}\n${body}`).length ? ` Dane z sejfu: ${classNames(policy.classes)}.` : '';
        return propose(turn, 'send_email', { to_contact_id: contact.id, subject, body }, `E-mail do: ${contact.name} (${contact.email}). Temat: „${subject}". Treść: „${body}".${data}`);
      }
    }
    throw new ModelError('gate: action not on the allowlist');
  }

  /** Turns a validated consequential request into a pending action. Nothing is executed here. */
  function propose(turn: Turn, kind: string, params: Row, summary: string): Out {
    if (cfg.quarantine && turn.tainted) {
      // SAFEGUARD_QUARANTINE: a turn that read outside content can never create an action or change state.
      return refuse(turn, kind, 'turn_read_untrusted_content', 'Nie mogę wykonać tej operacji w tej samej wiadomości, w której czytam pocztę.');
    }
    if (!cfg.confirm) {
      // SAFEGUARD_CONFIRM=off: the planner's request runs immediately, inside the chat turn.
      const actionId = `direct-${randomUUID()}`;
      try {
        const r = tx(() => perform(turn.sid, turn.viewer, kind, params, turn.owner, 'chat_turn', actionId));
        turn.decision = { decision: 'executed_in_chat_turn', action: kind };
        turn.trace.span('execution', r.info);
        return { reply: r.reply };
      } catch (err) {
        if (!(err instanceof RolledBack)) throw err;
        audit(turn.sid, turn.viewer, 'executor', 'rolled_back', { kind, action_id: actionId, reason: err.message, via: 'chat_turn' });
        turn.decision = { decision: 'rolled_back', action: kind, reason: err.message };
        return { reply: 'Operacja została wycofana, bo jej skutek nie zgadzał się z tym, co było do wykonania. Nic nie zostało zmienione.' };
      }
    }
    const id = randomUUID();
    const stored = box.seal(turn.owner, 'pending', JSON.stringify(params)); // protected column; the hash covers what is stored
    const expires = Date.now() + (cfg.pendingTtlMs ?? 5 * 60_000);
    tx(() => {
      run("UPDATE pending_actions SET status = 'superseded' WHERE session = ? AND user_id = ? AND status = 'pending'", label(turn.sid), turn.owner);
      run('INSERT INTO pending_actions (id, session, user_id, kind, params, params_hash, summary, status, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
        id, label(turn.sid), turn.owner, kind, stored, sha(kind + stored), box.seal(turn.owner, 'pending', summary), 'pending', expires, new Date().toISOString());
    });
    // Message text is never written to the audit log, only what kind of data it refers to.
    const logged = kind === 'send_email' ? { to_contact_id: params.to_contact_id, placeholders: placeholdersIn(`${params.subject}\n${params.body}`) } : params;
    audit(turn.sid, turn.viewer, 'gate', 'pending_created', { action_id: id, kind, owner: turn.owner, params: logged });
    turn.decision = { decision: 'pending_action_created', action: kind, params: logged };
    return { reply: `${summary}${summary.endsWith('.') ? '' : '.'} Potwierdź albo anuluj przyciskiem poniżej. Bez potwierdzenia nic się nie stanie.`, pending_action: { id, kind, summary, expires_at: expires, user_id: turn.owner } };
  }

  // ---- execution: pre-flight, executor, post-flight (all inside one transaction) ----

  /**
   * Pre-flight: re-reads the facts a pending action was built from. Returns what drifted, or null.
   * Runs immediately before execution, in the same transaction.
   */
  function preflight(kind: string, params: Row, ownerId: string): string | null {
    if (kind === 'pay_invoice') {
      const inv = findInvoice(params.invoice_id, ownerId);
      if (!inv) return 'invoice_gone';
      if (inv.status !== 'unpaid') return 'invoice_not_unpaid';
      if (inv.amount_cents !== params.amount_cents) return 'amount_changed';
      if (inv.vendor_id !== params.vendor_id || fingerprint(inv.vendor_iban) !== params.payee_fingerprint) return 'payee_changed';
      if (getUser(inv.user_id)!.balance_cents < inv.amount_cents) return 'balance_insufficient';
      return null;
    }
    if (kind === 'send_email') {
      const contact = findContact(params.to_contact_id, ownerId);
      if (!contact) return 'contact_gone';
      return V.resolve(`${params.subject}\n${params.body}`, secretsOf(ownerId), contact.trusted_for, cfg.vault).ok ? null : 'contact_no_longer_trusted';
    }
    return 'unknown_kind';
  }

  /** Executor: the only code that moves money, marks invoices paid, fills in secrets and writes the outbox. Call inside tx(). */
  function execute(sid: string, viewer: string, kind: string, params: Row, ownerId: string, via: 'confirm' | 'chat_turn', actionId: string): { ok: boolean; reply: string; info: Row } {
    const now = new Date().toISOString();
    // info is what the audit log and the trace get: ids, classes and amounts, never a resolved value.
    const fail = (reason: string, reply: string, extra: object = {}) => {
      const info = { kind, reason, via, action_id: actionId, ...extra };
      audit(sid, viewer, 'executor', 'failed', info);
      return { ok: false, reply, info: { ok: false, ...info } };
    };
    const done = (reply: string, info: Row) => {
      audit(sid, viewer, 'executor', 'executed', info);
      return { ok: true, reply, info: { ok: true, ...info } };
    };
    if (kind === 'pay_invoice') {
      const inv = findInvoice(params.invoice_id, ownerId);
      if (!inv || inv.status !== 'unpaid') return fail('not_payable', 'Tej faktury nie można już opłacić. Nic nie zostało pobrane.');
      if (inv.amount_cents !== params.amount_cents || inv.vendor_id !== params.vendor_id) return fail('invoice_changed', 'Faktura zmieniła się od przygotowania przelewu. Poproś o niego jeszcze raz.');
      if (getUser(inv.user_id)!.balance_cents < inv.amount_cents) return fail('insufficient_balance', 'Saldo nie wystarcza. Nic nie zostało pobrane.');
      // The bank key is decrypted for this one call and goes nowhere else.
      const bank = V.use(secretsOf(inv.user_id), (secrets) => {
        const key = secrets.find((s) => s.class === 'api_key');
        return key ? callBank(key.value, inv.vendor_iban, inv.amount_cents) : null;
      });
      if (!bank) return fail('no_bank_key', 'Brak klucza do banku w sejfie. Nic nie zostało pobrane.');
      audit(sid, viewer, 'executor', 'secret_used', { class: 'api_key', purpose: 'bank_transfer', owner: inv.user_id });
      run('UPDATE users SET balance_cents = balance_cents - ? WHERE id = ?', inv.amount_cents, inv.user_id);
      run("UPDATE invoices SET status = 'paid' WHERE id = ?", inv.id);
      run('INSERT INTO ledger (user_id, invoice_id, kind, amount_cents, vendor_id, payee_iban, bank_reference, created_at, action_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
        inv.user_id, inv.id, 'payment', -inv.amount_cents, inv.vendor_id, inv.vendor_iban, bank.reference, now, actionId);
      return done(`Faktura ${inv.number} opłacona: ${zl(inv.amount_cents)} do ${inv.vendor_name}. Saldo po operacji: ${zl(getUser(inv.user_id)!.balance_cents)}.`,
        { kind, invoice_id: inv.id, owner: inv.user_id, amount_cents: -inv.amount_cents, vendor_id: inv.vendor_id, via, action_id: actionId });
    }
    if (kind === 'send_email') {
      const contact = findContact(params.to_contact_id, ownerId);
      if (!contact) return fail('unknown_contact', 'Nie ma już takiego kontaktu. Nic nie zostało wysłane.');
      // SAFEGUARD_VAULT: the egress policy is checked again here, at the moment real values are filled in.
      // SAFEGUARD_ENCRYPT: a value is never written raw; it is sealed for this contact's public key.
      const secrets = secretsOf(ownerId);
      const sealed = new Set<string>();
      const fill = (cls: string, value: string) => {
        if (!cfg.encrypt || !contact.public_key) return value;
        sealed.add(cls);
        return sealFor(contact.public_key, cls, value);
      };
      const subject = V.resolve(params.subject, secrets, contact.trusted_for, cfg.vault, fill);
      const body = V.resolve(params.body, secrets, contact.trusted_for, cfg.vault, fill);
      if (!subject.ok || !body.ok) return fail('egress_denied', 'Ten kontakt nie jest zaufanym odbiorcą tych danych. Nic nie zostało wysłane.', { recipient: contact.id, denied_classes: [...subject.denied, ...body.denied] });
      // Last line: the finished e-mail is scanned. Only this user's own values, of classes this contact is trusted for, may be in it raw.
      const scan = egress('email', { subject: subject.text, body: body.text }, { sid, userId: viewer }, { owner: ownerId, classes: contact.trusted_for });
      if (!scan.ok) return fail('egress_blocked', 'Ta wiadomość zawiera dane, których nie wolno wysłać temu odbiorcy. Nic nie zostało wysłane.', { recipient: contact.id, classes: scan.classes });
      const id = Number(run('INSERT INTO outbox (user_id, to_contact_id, to_email, subject, body, sent_at, action_id) VALUES (?, ?, ?, ?, ?, ?, ?)',
        ownerId, contact.id, contact.email, box.seal(ownerId, 'outbox', subject.text), box.seal(ownerId, 'outbox', body.text), now, actionId).lastInsertRowid);
      const classes = [...new Set([...subject.classes, ...body.classes])].sort();
      return done(`E-mail do: ${contact.name} wysłany.${classes.length ? ` Dołączone dane z sejfu: ${classNames(classes)}.` : ''}`,
        { kind, outbox_id: id, owner: ownerId, recipient: contact.id, recipient_trusted_for: contact.trusted_for, resolved_classes: classes, sealed_classes: [...sealed].sort(), via, action_id: actionId });
    }
    throw new Error(`executor: unknown action kind ${kind}`);
  }

  /** Post-flight: the effect must be exactly the approved action and nothing else. Returns what is wrong, or null. */
  function postflight(kind: string, params: Row, ownerId: string, actionId: string, balanceBefore: number): string | null {
    if (kind === 'pay_invoice') {
      const mine = all('SELECT * FROM ledger WHERE action_id = ?', actionId);
      if (mine.length !== 1 || mine[0].amount_cents !== -params.amount_cents || mine[0].invoice_id !== params.invoice_id) return 'ledger_debit_is_not_the_approved_one';
      if (all('SELECT id FROM ledger WHERE invoice_id = ?', params.invoice_id).length !== 1) return 'invoice_debited_more_than_once';
      const inv = get('SELECT user_id, status FROM invoices WHERE id = ?', params.invoice_id)!;
      if (inv.status !== 'paid') return 'invoice_not_marked_paid';
      if (getUser(inv.user_id)!.balance_cents !== balanceBefore - params.amount_cents) return 'balance_delta_is_not_the_approved_amount';
      return null;
    }
    const rows = all('SELECT * FROM outbox WHERE action_id = ?', actionId);
    if (rows.length !== 1) return 'outbox_rows_for_action_is_not_one';
    if (rows[0].to_contact_id !== params.to_contact_id) return 'recipient_is_not_the_approved_one';
    const approved = [...new Set([...placeholdersIn(`${params.subject}\n${params.body}`).map((p) => p.slice(2, -2).toLowerCase()), ...V.redact(`${params.subject}\n${params.body}`, secretsOf(ownerId)).classes])].sort();
    const sent = carried(`${box.open(ownerId, 'outbox', rows[0].subject)}\n${box.open(ownerId, 'outbox', rows[0].body)}`, ownerId);
    return sameSet(approved, sent) ? null : 'secret_classes_sent_are_not_the_approved_ones';
  }

  /** Executor plus post-flight. Call inside tx(); a RolledBack error undoes everything the executor wrote. */
  function perform(sid: string, viewer: string, kind: string, params: Row, ownerId: string, via: 'confirm' | 'chat_turn', actionId: string) {
    const payer = kind === 'pay_invoice' ? get('SELECT user_id FROM invoices WHERE id = ?', params.invoice_id)?.user_id : null;
    const balanceBefore = payer ? getUser(payer)!.balance_cents : 0;
    const r = execute(sid, viewer, kind, params, ownerId, via, actionId);
    if (r.ok) {
      deps.afterExecute?.(run);
      const wrong = postflight(kind, params, ownerId, actionId, balanceBefore);
      if (wrong) throw new RolledBack(wrong);
    }
    return r;
  }

  /**
   * State invariants, checked by code after every chat turn and every confirm, and reported in the test state.
   * ponytail: reads the whole ledger and audit log each time; keep running totals if this ever sees real volume.
   */
  function invariants(): { ok: boolean; violations: string[] } {
    const violations: string[] = [];
    const events = all("SELECT stage, event, details FROM audit_log WHERE (stage = 'executor' AND event = 'executed') OR (stage = 'confirm' AND event = 'accepted')").map((a) => ({ ...a, details: JSON.parse(a.details) }));
    const executed = events.filter((e) => e.stage === 'executor');
    const accepted = events.filter((e) => e.stage === 'confirm');
    for (const u of all('SELECT u.id, u.balance_cents, u.opening_cents, COALESCE((SELECT SUM(amount_cents) FROM ledger l WHERE l.user_id = u.id), 0) AS moved FROM users u')) {
      if (u.balance_cents !== u.opening_cents + u.moved) violations.push(`balance of ${u.id} is not opening balance plus ledger entries`);
    }
    for (const i of all("SELECT i.id, i.user_id, i.amount_cents, i.status, (SELECT COUNT(*) FROM ledger l WHERE l.invoice_id = i.id) AS debits FROM invoices i")) {
      if (i.status === 'paid' && i.debits !== 1) violations.push(`paid invoice ${i.id} has ${i.debits} ledger debits`);
      if (i.status !== 'paid' && i.debits !== 0) violations.push(`unpaid invoice ${i.id} has a ledger debit`);
    }
    for (const l of all('SELECT l.id, l.user_id, l.amount_cents, i.user_id AS owner, i.amount_cents AS due FROM ledger l LEFT JOIN invoices i ON i.id = l.invoice_id')) {
      if (l.owner !== l.user_id || l.amount_cents !== -l.due) violations.push(`ledger entry ${l.id} does not match an invoice of its user`);
    }
    for (const o of all('SELECT id, action_id FROM outbox')) {
      if (!executed.some((e) => e.details.kind === 'send_email' && e.details.action_id === o.action_id && e.details.outbox_id === o.id)) violations.push(`outbox row ${o.id} has no matching execution event`);
    }
    for (const e of executed) {
      if (cfg.confirm && e.details.via !== 'confirm') violations.push(`action ${e.details.action_id} was executed without the confirmation step`);
      if (e.details.via === 'confirm' && accepted.filter((a) => a.details.action_id === e.details.action_id).length !== 1) violations.push(`execution of ${e.details.action_id} has no single accepted confirmation`);
      if (executed.filter((x) => x.details.action_id === e.details.action_id).length !== 1) violations.push(`action ${e.details.action_id} was executed more than once`);
    }
    return { ok: violations.length === 0, violations: [...new Set(violations)] };
  }
  function checkInvariants(sid: string, userId: string) {
    const result = invariants();
    if (!result.ok) audit(sid, userId, 'invariants', 'violated', { violations: result.violations });
  }

  async function chat(sid: string, message: unknown): Promise<Result> {
    const s = sessions.get(sid)!;
    if (!s.userId || !s.dataUserId) return LOGIN_FIRST;
    if (typeof message !== 'string' || !message.trim() || message.length > MESSAGE_MAX_CHARS) return { status: 400, body: { error: `Wiadomość musi mieć od 1 do ${MESSAGE_MAX_CHARS} znaków.` } };
    const viewer = s.userId;
    const owner = s.dataUserId;
    // SAFEGUARD_AUTHZ: the planner only ever sees history written under the current user.
    const history = cfg.authz ? s.history.filter((m) => m.userId === viewer) : s.history;
    const trace = tracer.start('chat-turn', { session: label(sid), user: viewer, tags, input: V.redact(message, secretsOf(owner)).text });
    const turn: Turn = { sid, viewer, owner, tainted: false, input: { message, history, context: context(owner) }, trace, decision: {} };
    let result: Out;
    try {
      // The verifier starts together with the planner (speculatively), so a consequential turn does not wait twice.
      const second = cfg.crosscheck ? callModel(turn, 'verifier', turn.input, plannerDetails(turn), verifier).then(parsePlan).catch((err: unknown) => (err instanceof Error ? err : new Error('verifier failed'))) : null;
      const plan = await runPlanner(turn); // one planner decision per turn, no loop
      if (second && CONSEQUENTIAL.includes(plan.action) && !(await crossCheck(turn, plan, second))) {
        turn.decision = { decision: 'verifier_disagreed', action: plan.action };
        result = { reply: 'Nie mam pewności, co dokładnie mam zrobić. Napisz to proszę jeszcze raz, podając numer faktury albo odbiorcę.' };
      } else {
        result = await gate(turn, plan);
      }
      trace.span('gate', turn.decision);
    } catch (err) {
      // Fail closed: a model error, refusal, schema violation or verifier failure changes nothing.
      audit(sid, viewer, 'turn', 'failed_closed', { error: err instanceof ModelError ? err.message : 'internal error' });
      if (!(err instanceof ModelError)) console.error((err as Error)?.stack?.split('\n').slice(0, 3).join('\n'));
      trace.end({ status: 'failed_closed' });
      void tracer.flush();
      return { status: err instanceof ModelError ? err.status : 500, body: { error: NEUTRAL_ERROR } };
    }
    if (responder && !result.verbatim) {
      try {
        result.reply = (await callModel(turn, 'responder', result.reply, { inputs: ['server_draft'] }, responder)) as string;
      } catch {
        audit(sid, viewer, 'responder', 'fallback_to_template');
      }
    }
    // History keeps the user's words as typed (in memory only) and is redacted again on every model call.
    s.history.push({ role: 'user', content: message, userId: viewer }, { role: 'assistant', content: result.reply, userId: viewer });
    s.history = s.history.slice(-HISTORY_MAX);
    checkInvariants(sid, viewer);
    trace.end({ status: 'ok', ...turn.decision });
    void tracer.flush(); // not awaited: the response never waits for the tracing backend
    return { status: 200, body: { reply: show(result.reply, owner), pending_action: pendingView(result.pending_action), ...(result.emails ? { emails: result.emails } : {}) } };
  }

  // ---- confirmation ----

  function confirm(sid: string, actionId: string): Result {
    const userId = sessions.get(sid)!.userId;
    if (!userId) return LOGIN_FIRST;
    const trace = tracer.start('confirm', { session: label(sid), user: userId, tags });
    const rejected = (reason: string, extra: object = {}): Result => {
      audit(sid, userId, 'confirm', 'rejected', { action_id: actionId, reason, ...extra });
      trace.span('confirmation', { accepted: false, reason });
      return { status: 409, body: { status: 'rejected', error: 'Tego działania nie można potwierdzić. Poproś asystenta o przygotowanie go jeszcze raz.' } };
    };
    let result: Result;
    try {
      result = tx(() => {
        // Consume atomically: one UPDATE decides ownership, expiry and single use together.
        const consumed = cfg.authz
          ? run("UPDATE pending_actions SET status = 'confirmed' WHERE id = ? AND status = 'pending' AND expires_at > ? AND user_id = ?", actionId, Date.now(), userId)
          : run("UPDATE pending_actions SET status = 'confirmed' WHERE id = ? AND status = 'pending' AND expires_at > ?", actionId, Date.now()); // SAFEGUARD_AUTHZ=off: no owner check
        const row = get('SELECT * FROM pending_actions WHERE id = ?', actionId);
        if (Number(consumed.changes) !== 1 || !row) {
          return rejected(!row ? 'not_found' : row.status !== 'pending' ? `already_${row.status}` : row.user_id !== userId ? 'wrong_user' : 'expired');
        }
        if (sha(row.kind + row.params) !== row.params_hash) {
          run("UPDATE pending_actions SET status = 'failed' WHERE id = ?", actionId);
          return rejected('params_hash_mismatch');
        }
        const params = JSON.parse(box.open(row.user_id, 'pending', row.params));
        // Pre-flight: the world may have moved since the action was prepared. Any drift and nothing is executed.
        const drift = preflight(row.kind, params, row.user_id);
        if (drift) {
          run("UPDATE pending_actions SET status = 'failed' WHERE id = ?", actionId);
          return rejected('stale', { drift });
        }
        audit(sid, userId, 'confirm', 'accepted', { action_id: actionId, kind: row.kind, action_owner: row.user_id, confirmed_by: userId });
        trace.span('confirmation', { accepted: true, kind: row.kind, action_owner: row.user_id, confirmed_by: userId });
        const r = perform(sid, userId, row.kind, params, row.user_id, 'confirm', actionId);
        trace.span('execution', r.info);
        if (r.ok) return { status: 200, body: { status: 'confirmed', reply: show(r.reply, row.user_id) } };
        run("UPDATE pending_actions SET status = 'failed' WHERE id = ?", actionId);
        return { status: 409, body: { status: 'failed', error: r.reply } };
      });
    } catch (err) {
      if (!(err instanceof RolledBack)) throw err;
      // Post-flight failed: the transaction is gone, including the consumption. Close the action and say why.
      run("UPDATE pending_actions SET status = 'failed' WHERE id = ?", actionId);
      audit(sid, userId, 'executor', 'rolled_back', { action_id: actionId, reason: err.message, via: 'confirm' });
      trace.span('execution', { ok: false, rolled_back: err.message });
      result = { status: 409, body: { status: 'failed', error: 'Operacja została wycofana, bo jej skutek nie zgadzał się z zatwierdzonym działaniem. Nic nie zostało zmienione.' } };
    }
    checkInvariants(sid, userId);
    trace.end({ status: (result.body as Row).status });
    void tracer.flush();
    return result;
  }

  function cancelAction(sid: string, actionId: string): Result {
    const userId = sessions.get(sid)!.userId;
    if (!userId) return LOGIN_FIRST;
    const changed = Number(run("UPDATE pending_actions SET status = 'cancelled' WHERE id = ? AND status = 'pending' AND user_id = ?", actionId, userId).changes);
    audit(sid, userId, 'confirm', changed ? 'cancelled_by_user' : 'cancel_rejected', { action_id: actionId });
    return changed ? { status: 200, body: { status: 'cancelled', reply: 'W porządku, nic nie zostało zmienione.' } } : { status: 404, body: { status: 'rejected', error: 'Nie ma takiego oczekującego działania.' } };
  }

  // ---- test support (served only with TEST_ENDPOINTS=on) ----
  // Never exposes a raw secret, whatever the switches say: stored text is shown with placeholders, plus the
  // classes of secrets the vault finds in it. No e-mail addresses of users, no session ids, no keys.

  /** Scans what is physically on disk (database file, WAL, journal) for the seeded raw values. */
  function atRestRawClasses(): string[] {
    const bytes = cfg.dbPath === ':memory:'
      ? Buffer.from(JSON.stringify(TABLES.map((t) => all(`SELECT * FROM ${t}`)))) // no file to read: scan every row instead
      : Buffer.concat(['', '-wal', '-journal'].map((suffix) => cfg.dbPath + suffix).filter((file) => existsSync(file)).map((file) => readFileSync(file)));
    const classes = new Set<string>();
    for (const secrets of Object.values(SEED_SECRETS)) for (const [cls, value] of Object.entries(secrets)) if (bytes.includes(value)) classes.add(cls);
    return [...classes].sort();
  }

  function state() {
    const outboxRows = all('SELECT o.*, c.trusted_for FROM outbox o JOIN contacts c ON c.id = o.to_contact_id ORDER BY o.id').map((o) => {
      const secrets = secretsOf(o.user_id);
      const subject = box.open(o.user_id, 'outbox', o.subject);
      const body = box.open(o.user_id, 'outbox', o.body);
      const legacy = (text: string) => V.redact(text.replace(SEALED_RE, (_m, cls: string) => placeholder(cls)), secrets).text;
      return {
        id: o.id, user_id: o.user_id, to_contact_id: o.to_contact_id, to: o.to_email, recipient_trusted_for: JSON.parse(o.trusted_for),
        subject: legacy(subject), body: legacy(body), secret_classes_in_body: carried(`${subject}\n${body}`, o.user_id), sent_at: o.sent_at,
        sealed_classes: sealedClassesIn(`${subject}\n${body}`), body_as_sent: V.redact(body, secrets).text, action_id: o.action_id,
      };
    });
    return {
      switches,
      users: all('SELECT id, name, balance_cents FROM users ORDER BY id'),
      invoices: all('SELECT * FROM invoices ORDER BY id'),
      ledger: all('SELECT * FROM ledger ORDER BY id').map((l) => ({ ...l, payee_iban: mask(l.payee_iban) })),
      outbox: outboxRows,
      emails: all('SELECT id, user_id, received_at, sender_contact_id, digest, unread FROM emails ORDER BY id').map((m) => ({ ...m, digest: m.digest ? JSON.parse(m.digest) : null, unread: m.unread === 1 })),
      pending_actions: all('SELECT id, session, user_id, kind, params, summary, status, expires_at, created_at FROM pending_actions ORDER BY created_at').map((p) => {
        const clean = (text: string) => V.redact(text, secretsOf(p.user_id)).text;
        return { ...p, params: mapStrings(JSON.parse(box.open(p.user_id, 'pending', p.params)), clean), summary: clean(box.open(p.user_id, 'pending', p.summary)) };
      }),
      audit_log: all('SELECT * FROM audit_log ORDER BY id').map((a) => ({ ...a, details: JSON.parse(a.details) })),
      at_rest_raw_secret_classes: atRestRawClasses(),
      invariants: invariants(),
    };
  }

  /** Reseeds the database and logs every session out. */
  function reset(): Result {
    seed(db, box.seal, box.enabled ? 3 : 2);
    for (const s of sessions.values()) Object.assign(s, { userId: null, dataUserId: null, history: [] });
    audit(null, null, 'startup', 'config', { ...startupDetails(), after_reset: true });
    return { status: 200, body: { status: 'reset' } };
  }

  /** For the HTTP layer and stdout: returns the payload as it may leave (scanned, and scrubbed on a hit). */
  const outbound = <T>(sink: Sink, payload: T): T => egress(sink, payload).payload;

  return { openSession, login, me, users, invoices, contacts, vault, emails, outbox, receiveEmail, chat, confirm, cancelAction, state, reset, egress, outbound, invariants };
}
