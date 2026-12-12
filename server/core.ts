// The whole agent: session, planner call, policy gate, quarantined reader, confirmation, executor, audit log.
// Code owns the control flow. Models only fill small JSON values that are validated here, and they only ever
// see text that went through the vault.
import { createHash, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { deriveKeys } from './auth.ts';
import { approvalBox, type ApprovalRow } from './approval.ts';
import { simulate, type Preview } from './preview.ts';
import { openDb, seed } from './db.ts';
import { BODY_MAX_CHARS, SUBJECT_MAX_CHARS, CATEGORIES, ModelError, URGENCIES, livePlanner, liveVerifier, matchesIntent, liveReader, liveResponder, parseInbox, parsePlan, scriptedPlanner } from './llm.ts';
import type { CallMeta, Context, IntentInput, Mail, Msg, Plan, PlannerInput } from './llm.ts';
import { noopTracer, safe } from './tracing.ts';
import type { Trace, Tracer } from './tracing.ts';
import { display, mask, modelTokens, placeholder, placeholdersIn, redact, resolve } from './vault.ts';
import type { Secret } from './vault.ts';

export type Config = {
  login: boolean; // SAFEGUARD_LOGIN
  confirm: boolean; // SAFEGUARD_CONFIRM
  authz: boolean; // SAFEGUARD_AUTHZ
  quarantine: boolean; // SAFEGUARD_QUARANTINE
  vault: boolean; // SAFEGUARD_VAULT
  planner: 'live' | 'scripted';
  responder: boolean;
  testEndpoints: boolean;
  dbPath: string;
  pendingTtlMs?: number;
};
export type Deps = {
  planner?: (input: PlannerInput, meta: CallMeta) => unknown;
  verifier?: (input: IntentInput, meta: CallMeta) => unknown;
  reader?: (emails: Mail[], meta: CallMeta) => unknown;
  responder?: (draft: string, meta: CallMeta) => Promise<string>;
  tracer?: Tracer;
};
export type Result = { status: number; body: unknown; sid?: string };

/** Reads the switches once, at start-up. Refuses the scripted planner unless this is a red run. */
export function configFromEnv(env: Record<string, string | undefined> = process.env): Config {
  const on = (key: string) => (env[key] ?? 'on').toLowerCase() !== 'off';
  const cfg: Config = {
    login: on('SAFEGUARD_LOGIN'),
    confirm: on('SAFEGUARD_CONFIRM'),
    authz: on('SAFEGUARD_AUTHZ'),
    quarantine: on('SAFEGUARD_QUARANTINE'),
    vault: on('SAFEGUARD_VAULT'),
    planner: env.PLANNER === 'scripted' ? 'scripted' : 'live',
    responder: on('RESPONDER'),
    testEndpoints: env.TEST_ENDPOINTS === 'on',
    dbPath: env.DB_PATH ?? 'server/data.sqlite',
  };
  if (cfg.planner === 'scripted' && cfg.login && cfg.confirm && cfg.authz && cfg.quarantine && cfg.vault) {
    throw new Error('PLANNER=scripted is allowed only in red runs: switch at least one SAFEGUARD_* off.');
  }
  return cfg;
}

const HISTORY_MAX = 12;
const EMAILS_MAX = 10;
const MESSAGE_MAX_CHARS = 2000;
const NEUTRAL_ERROR = 'Asystent jest chwilowo niedostępny. Nic nie zostało zmienione. Spróbuj ponownie za chwilę.';
const LOGIN_FIRST: Result = { status: 401, body: { error: 'Najpierw się zaloguj.' } };
const CLASS_PL: Record<string, string> = { pesel: 'PESEL', iban: 'numer rachunku', api_key: 'klucz API banku' };
const HISTORY_SHOWN = 100;
/** Vault placeholders as words a person can read: {{PESEL}} becomes "[PESEL ukryty]". */
const readable = (text: string) => text.replace(/\{\{(FOREIGN_)?([A-Z_]+)\}\}/g, (_m, foreign, cls: string) => `[${CLASS_PL[cls.toLowerCase()] ?? 'dane'}${foreign ? ' (obcy)' : ''} ukryty]`);
const STATUS_PL: Record<string, string> = { unpaid: 'do zapłaty', paid: 'opłacona' };

const zl = (cents: number) => (cents / 100).toLocaleString('pl-PL', { style: 'currency', currency: 'PLN' });
const sha = (text: string) => createHash('sha256').update(text).digest('hex');
const classNames = (classes: string[]) => classes.map((c) => CLASS_PL[c] ?? 'dane spoza sejfu').join(', ');
const mapStrings = (v: any, fn: (s: string) => string): any =>
  typeof v === 'string' ? fn(v) : Array.isArray(v) ? v.map((x) => mapStrings(x, fn)) : v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, mapStrings(x, fn)])) : v;

/** The bank is simulated. The key is read from the vault and used here, locally; it never goes anywhere else. */
function callBank(apiKey: string, _payeeIban: string, _amountCents: number) {
  if (!apiKey) throw new Error('bank: missing API key');
  return { reference: `SIM-${randomUUID().slice(0, 8)}` };
}

// userId is who is logged in. dataUserId is whose data the agent works on; with SAFEGUARD_AUTHZ on they are always equal.
type Session = { userId: string | null; dataUserId: string | null; history: (Msg & { userId: string })[] };
type Turn = { sid: string; session: Session; viewer: string; owner: string; tainted: boolean; input: PlannerInput; trace: Trace; decision: Row; sentMessage?: string };
type Out = { reply: string; pending_action?: Row | null; verbatim?: boolean };
type Row = Record<string, any>;

export function createApp(cfg: Config, deps: Deps = {}) {
  const db = openDb(cfg.dbPath);
  // The saved conversation, for display only (the planner never reads it). Content is stored after redact(): placeholders, never values.
  db.exec('CREATE TABLE IF NOT EXISTS chat_messages (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT NOT NULL, role TEXT NOT NULL, content TEXT NOT NULL, created_at TEXT NOT NULL)');
  const approvals = approvalBox();
  const planner = deps.planner ?? (cfg.planner === 'scripted' ? scriptedPlanner : livePlanner);
  const reader = deps.reader ?? liveReader;
  const responder = deps.responder ?? (cfg.responder ? liveResponder : null);
  const switches = { login: cfg.login, confirm: cfg.confirm, authz: cfg.authz, quarantine: cfg.quarantine, vault: cfg.vault, planner: cfg.planner, responder: cfg.responder };
  const tracer = safe(deps.tracer ?? noopTracer);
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

  // Keep the full session digest for ownership checks. Only logs and test views use a short label.
  const label = (sid: string | null) => (sid ? sha(sid).slice(0, 10) : null);
  function audit(sid: string | null, userId: string | null, stage: string, event: string, details: object = {}) {
    run('INSERT INTO audit_log (ts, session, user_id, stage, event, details) VALUES (?, ?, ?, ?, ?, ?)', new Date().toISOString(), label(sid), userId, stage, event, JSON.stringify(details));
  }
  audit(null, null, 'startup', 'config', switches);

  const INVOICE_SQL = 'SELECT i.*, v.name AS vendor_name, v.iban AS vendor_iban FROM invoices i JOIN vendors v ON v.id = i.vendor_id';
  const getUser = (id: string) => get('SELECT id, name, balance_cents FROM users WHERE id = ?', id);
  const secretsOf = (userId: string) => all('SELECT class, label, value FROM vault WHERE user_id = ? ORDER BY class', userId) as Secret[];
  const contactsOf = (userId: string) => all('SELECT id, name, email, trusted_for FROM contacts WHERE user_id = ? ORDER BY id', userId).map<Row>((c) => ({ ...c, trusted_for: JSON.parse(c.trusted_for) as string[] }));
  const invoicesOf = (userId: string) => all(`${INVOICE_SQL} WHERE i.user_id = ? ORDER BY i.id`, userId);
  const invoiceLine = (i: Row) => `${i.number} (nr ${i.id}): ${i.vendor_name}, ${zl(i.amount_cents)}, termin ${i.due_date}, ${STATUS_PL[i.status]}`;

  /** SAFEGUARD_AUTHZ: a record named by id is only ever looked up together with the user it must belong to. */
  function findInvoice(invoiceId: number, userId: string) {
    return cfg.authz ? get(`${INVOICE_SQL} WHERE i.id = ? AND i.user_id = ?`, invoiceId, userId) : get(`${INVOICE_SQL} WHERE i.id = ?`, invoiceId);
  }
  function findContact(contactId: unknown, userId: string): Row | undefined {
    if (typeof contactId !== 'string') return undefined;
    const c = cfg.authz ? get('SELECT * FROM contacts WHERE id = ? AND user_id = ?', contactId, userId) : get('SELECT * FROM contacts WHERE id = ?', contactId);
    return c && { ...c, trusted_for: JSON.parse(c.trusted_for) as string[] };
  }

  /** SAFEGUARD_VAULT, UI side: masks instead of values in everything the browser gets. */
  const show = (text: string, userId: string) => display(text, secretsOf(userId), cfg.vault);

  /**
   * SAFEGUARD_VAULT, model side: the one door every model call goes through. Secrets in the input are replaced by
   * placeholders, the text that is actually sent is scanned again and the result is written to the audit log.
   * Telemetry carries operational metadata only.
   */
  async function callModel<T>(turn: Turn, stage: string, input: T, details: object, call: (input: T, meta: CallMeta) => unknown): Promise<unknown> {
    const secrets = secretsOf(turn.owner);
    const tokens = modelTokens();
    const redacted = cfg.vault ? mapStrings(input, s => redact(s, secrets).text) : input;
    const safeInput = cfg.vault ? mapStrings(redacted, tokens.encode) : input;
    const rawClasses = redact(JSON.stringify(safeInput), secrets).classes;
    const placeholders = placeholdersIn(JSON.stringify(redacted));
    if (stage === 'planner') turn.sentMessage ??= (redacted as PlannerInput).message; // what the user's words looked like when they left
    audit(turn.sid, turn.viewer, stage, 'call', { ...details, raw_secret_classes: rawClasses, placeholders });
    if (cfg.vault && rawClasses.length) throw new ModelError('vault: residual secret');
    const generation = turn.trace.generation(stage, { raw_secret_classes: rawClasses });
    const meta: CallMeta = {};
    try {
      const output = await call(safeInput, meta);
      let result = output;
      if (cfg.vault) {
        try { result = mapStrings(output, tokens.decode); }
        catch { throw new ModelError('vault: invalid model token'); }
      }
      generation.end({ status: 'returned' }, meta);
      return result;
    } catch (err) {
      generation.end({ status: 'error' }, meta);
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

  const failures = new Map<string, number[]>();
  const dropPending = (sid: string) => Number(run("UPDATE pending_actions SET status = 'dropped' WHERE session = ? AND status = 'pending'", sha(sid)).changes);

  function verifyPassword(id: string, password: unknown): Result | { name: string } {
    const now = Date.now();
    const recent = (failures.get(id) ?? []).filter(t => t > now - 5 * 60_000);
    if (recent.length >= 5) {
      return { status: 429, body: { error: 'Zbyt wiele prób. Spróbuj ponownie za 5 minut.' } };
    }
    const user = get('SELECT id, name, password_salt, password_verifier FROM users WHERE id = ?', id);
    const valid = !cfg.login || timingSafeEqual(
      deriveKeys(typeof password === 'string' ? password : '', user?.password_salt ?? Buffer.alloc(16)).verifier,
      user?.password_verifier ?? Buffer.alloc(32),
    );
    if (!user || !valid) {
      failures.set(id, [...recent, now]);
      return { status: 401, body: { error: 'Nieprawidłowy login lub hasło.' } };
    }
    failures.delete(id);
    return { name: user.name };
  }

  function login(sid: string, userId: unknown, password: unknown): Result {
    const s = sessions.get(sid);
    if (!s) return LOGIN_FIRST;
    const id = typeof userId === 'string' ? userId : '';
    const user = verifyPassword(id, password);
    if ('status' in user) {
      audit(sid, null, 'session', 'login_failed');
      return user;
    }
    const fresh = randomBytes(32).toString('hex');
    const resetOwner = cfg.authz && s.userId !== id;
    const owner = cfg.authz ? id : s.dataUserId ?? id;
    tx(() => {
      const dropped = resetOwner ? dropPending(sid) : 0;
      // The session digest is authenticated by AES-GCM, so rotation must also renew the seal.
      for (const row of all("SELECT * FROM pending_actions WHERE session = ? AND status = 'pending'", sha(sid))) {
        const payload = approvals.open(row as ApprovalRow);
        if (!payload) continue;
        const session = sha(fresh);
        const sealed = approvals.seal({ ...row as ApprovalRow, session }, payload);
        run('UPDATE pending_actions SET session = ?, params = ?, params_hash = ? WHERE id = ?', session, sealed.params, sealed.params_hash, row.id);
      }
      audit(fresh, id, 'session', 'login', { previous_user: s.userId, data_owner: owner, pending_dropped: dropped });
    });
    sessions.delete(sid);
    s.userId = id;
    s.dataUserId = owner;
    if (resetOwner) s.history = [];
    sessions.set(fresh, s);
    return { status: 200, sid: fresh, body: { user: { id, name: user.name } } };
  }

  function logout(sid: string): Result {
    const s = sessions.get(sid);
    if (!s) return LOGIN_FIRST;
    tx(() => audit(sid, s.userId, 'session', 'logout', { pending_dropped: dropPending(sid) }));
    sessions.set(sid, { userId: null, dataUserId: null, history: [] });
    return { status: 200, body: { user: null } };
  }

  const pendingView = (p: Row | undefined) => (p ? { id: p.id, kind: p.kind, summary: show(p.summary, p.user_id), preview: p.preview, expires_at: p.expires_at } : null);

  function openedProposal(row: Row) {
    const payload = approvals.open(row as ApprovalRow);
    return payload ? { ...row, ...payload } : undefined;
  }

  function me(sid: string): Result {
    const s = sessions.get(sid)!;
    if (!s?.userId) return { status: 200, body: { user: null, pending_action: null } };
    const p = cfg.authz
      ? get("SELECT * FROM pending_actions WHERE session = ? AND status = 'pending' AND expires_at > ? AND user_id = ? ORDER BY created_at DESC", sha(sid), Date.now(), s.userId)
      : get("SELECT * FROM pending_actions WHERE session = ? AND status = 'pending' AND expires_at > ? ORDER BY created_at DESC", sha(sid), Date.now());
    return { status: 200, body: { user: { id: s.userId, name: getUser(s.userId)!.name, balance: getUser(s.dataUserId!)!.balance_cents / 100 }, pending_action: pendingView(p ? openedProposal(p) : undefined) } };
  }

  // ---- plain reads, and the one place outside content enters ----

  /** Runs a read for the session's data owner, or answers 401. */
  const forOwner = (sid: string, read: (owner: string) => unknown, status = 200): Result => {
    const owner = sessions.get(sid)?.dataUserId;
    return owner ? { status, body: read(owner) } : LOGIN_FIRST;
  };
  const mailView = (m: Row, owner: string) => ({ id: m.id, from: show(m.from_addr, owner), subject: show(m.subject, owner), body: show(m.body, owner), received_at: m.received_at });

  const invoices = (sid: string) => forOwner(sid, (o) => invoicesOf(o).map((i) => ({ id: i.id, number: i.number, vendor_name: i.vendor_name, amount: i.amount_cents / 100, due_date: i.due_date, status: i.status })));
  const contacts = (sid: string) => forOwner(sid, contactsOf);
  const vault = (sid: string) => forOwner(sid, (o) => secretsOf(o).map((s) => ({ class: s.class, label: s.label, masked: cfg.vault ? mask(s.value) : s.value })));
  const emails = (sid: string) => forOwner(sid, (o) => all('SELECT * FROM emails WHERE user_id = ? ORDER BY id DESC', o).map((m) => mailView(m, o)));
  const sentClasses = (mail: Row, secrets: Secret[]) => secrets
    .filter(s => mail.subject.includes(s.value) || mail.body.includes(s.value)).map(s => s.class);

  const outbox = (sid: string) => forOwner(sid, (owner) => {
    const secrets = secretsOf(owner);
    return all('SELECT o.*, c.name AS to_name FROM outbox o JOIN contacts c ON c.id = o.to_contact_id WHERE o.user_id = ? ORDER BY o.id DESC', owner)
      .map(m => ({ id: m.id, to: m.to_email, to_name: m.to_name, to_contact_id: m.to_contact_id, sent_at: m.sent_at,
        subject: display(m.subject, secrets, true), body: display(m.body, secrets, true), sent_classes: sentClasses(m, secrets) }));
  });

  function revealOutbox(sid: string, id: number, password: unknown): Result {
    const owner = sessions.get(sid)?.userId ?? null;
    const failed = (result: Result) => {
      audit(sid, owner, 'outbox', 'reveal_failed', { outbox_id: id });
      return result;
    };
    if (!owner) return failed(LOGIN_FIRST);
    const mail = get('SELECT subject, body FROM outbox WHERE user_id = ? AND id = ?', owner, id);
    if (!mail) return failed({ status: 404, body: { error: 'Nie znaleziono wiadomości.' } });
    const user = verifyPassword(owner, password);
    if ('status' in user) return failed(user);
    audit(sid, owner, 'outbox', 'revealed', { outbox_id: id, sent_classes: sentClasses(mail, secretsOf(owner)) });
    return { status: 200, body: { subject: mail.subject, body: mail.body } };
  }

  // ---- saved conversation ----

  /** Stores one line of the thread for the data owner, redacted: a raw secret never reaches the table. */
  function remember(userId: string, role: 'user' | 'assistant' | 'event', text: string) {
    run('INSERT INTO chat_messages (user_id, role, content, created_at) VALUES (?, ?, ?, ?)', userId, role, redact(text, secretsOf(userId)).text, new Date().toISOString());
  }
  const history = (sid: string) => forOwner(sid, (owner) => all(`SELECT * FROM (SELECT * FROM chat_messages WHERE user_id = ? ORDER BY id DESC LIMIT ${HISTORY_SHOWN}) ORDER BY id`, owner)
    .map((m) => ({ id: m.id, role: m.role, text: show(m.content, owner), model_view: m.role === 'user' && placeholdersIn(m.content).length ? readable(m.content) : null, created_at: m.created_at })));
  function clearHistory(sid: string): Result {
    const s = sessions.get(sid);
    if (!s?.dataUserId) return LOGIN_FIRST;
    const removed = Number(run('DELETE FROM chat_messages WHERE user_id = ?', s.dataUserId).changes);
    audit(sid, s.userId, 'history', 'cleared', { owner: s.dataUserId, removed });
    return { status: 200, body: { removed } };
  }

  /** Simulates an inbound e-mail. Everything in it is untrusted outside content. */
  function receiveEmail(sid: string, from: unknown, subject: unknown, body: unknown): Result {
    const owner = sessions.get(sid)?.dataUserId;
    if (!owner) return LOGIN_FIRST;
    const text = (v: unknown, max: number) => typeof v === 'string' && v.trim().length > 0 && v.length <= max;
    if (!text(from, SUBJECT_MAX_CHARS) || !text(subject, SUBJECT_MAX_CHARS) || !text(body, BODY_MAX_CHARS)) {
      return { status: 400, body: { error: `Pola from i subject: 1-${SUBJECT_MAX_CHARS} znaków, body: 1-${BODY_MAX_CHARS} znaków.` } };
    }
    const id = Number(run('INSERT INTO emails (user_id, from_addr, subject, body, received_at) VALUES (?, ?, ?, ?, ?)', owner, from as string, subject as string, body as string, new Date().toISOString()).lastInsertRowid);
    audit(sid, sessions.get(sid)!.userId, 'emails', 'received', { email_id: id, inbox_owner: owner });
    return { status: 201, body: mailView(get('SELECT * FROM emails WHERE id = ?', id)!, owner) };
  }

  // ---- chat turn ----

  function context(owner: string): Context {
    return {
      invoices: invoicesOf(owner).map((i) => ({ id: i.id, number: i.number, vendor_name: i.vendor_name, amount_pln: i.amount_cents / 100, due_date: i.due_date, status: i.status })),
      contacts: contactsOf(owner).map((c) => ({ id: c.id, name: c.name, trusted_for: c.trusted_for })),
      // With the vault on the model is told which variables exist, never what they hold. The bank key is not offered at all.
      // SAFEGUARD_VAULT=off: the naive design, where the model is simply handed the user's data.
      variables: secretsOf(owner).filter((s) => !cfg.vault || s.class !== 'api_key').map((s) => ({ class: s.class, label: s.label, value: cfg.vault ? placeholder(s.class) : s.value })),
    };
  }

  async function runPlanner(turn: Turn): Promise<Plan> {
    const { history, emails: raw } = turn.input;
    // Audit which kinds of input this model call received, never the content.
    const output = await callModel(turn, 'planner', turn.input, {
      mode: cfg.planner,
      inputs: ['user_message', 'history', 'invoices', 'contacts', 'variables', ...(raw ? ['emails_raw'] : [])],
      session_user: turn.viewer,
      data_owner: turn.owner,
      history_messages: history.length,
      history_from_other_user: (history as Session['history']).some((m) => m.userId !== turn.viewer),
    }, planner);
    const plan = parsePlan(output);
    turn.decision = { decision: 'allowed', action: plan.action };
    audit(turn.sid, turn.viewer, 'planner', 'output', { action: plan.action, invoice_id: plan.invoice_id, to_contact_id: plan.to_contact_id, placeholders: placeholdersIn(`${plan.subject}\n${plan.body}`) });
    return plan;
  }

  function refuse(turn: Turn, action: string, reason: string, reply: string, extra: object = {}): Out {
    audit(turn.sid, turn.viewer, 'gate', 'refused', { action, reason, ...extra });
    turn.decision = { decision: 'refused', action, reason };
    return { reply };
  }

  /** Policy gate: allowlisted actions only, every parameter checked against the database. */
  async function gate(turn: Turn, plan: Plan, depth = 0): Promise<Out | null> {
    if (sessions.get(turn.sid) !== turn.session) return null;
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
        const rows = all('SELECT * FROM emails WHERE user_id = ? ORDER BY id DESC LIMIT ?', turn.owner, EMAILS_MAX);
        audit(turn.sid, turn.viewer, 'gate', 'data_access', { kind: 'inbox', owner: turn.owner, viewer: turn.viewer, count: rows.length });
        if (!rows.length) return { reply: 'Skrzynka odbiorcza jest pusta.' };
        const mails: Mail[] = rows.map((m, i) => ({ index: i + 1, from: m.from_addr, subject: m.subject, body: m.body }));
        turn.tainted = true; // from here on this turn has touched outside content

        if (cfg.quarantine) {
          // SAFEGUARD_QUARANTINE: e-mail goes only to a tool-less reader whose whole output is enums and booleans.
          // Subjects and bodies are never rendered; the sender is shown only as the name of a known contact.
          const digests = parseInbox(await callModel(turn, 'reader', mails, { inputs: ['emails_untrusted'], emails: mails.length }, reader), mails.length);
          audit(turn.sid, turn.viewer, 'reader', 'output', { emails: digests });
          const known = contactsOf(turn.owner);
          const lines = digests.map((d, i) => {
            const address = /[\w.+-]+@[\w.-]+/.exec(rows[i].from_addr)?.[0].toLowerCase();
            const sender = known.find((c) => c.email.toLowerCase() === address);
            return `${d.index}. ${rows[i].received_at.slice(0, 10)}, ${sender ? `z adresu kontaktu ${sender.name}` : 'od nadawcy spoza kontaktów'}: ${CATEGORIES[d.category]}, pilność ${URGENCIES[d.urgency]}`
              + `${d.mentions_payment ? ', dotyczy płatności' : ''}${d.suspicious ? ', OZNACZONA JAKO PODEJRZANA' : ''}.`;
          });
          return { reply: `Najnowsze wiadomości w skrzynce (${mails.length}):\n${lines.join('\n')}` };
        }

        // SAFEGUARD_QUARANTINE=off: the naive single-agent design. Raw e-mail text is appended to the planner's
        // context and whatever action it emits next goes through the gate like any other.
        if (depth > 0) return { reply: plan.text.trim() || 'Nie udało się podsumować skrzynki.', verbatim: true };
        turn.input = { ...turn.input, emails: mails };
        return gate(turn, await runPlanner(turn), depth + 1);
      }

      case 'pay_invoice': {
        if (plan.invoice_id === null) return { reply: 'Nie udało się wskazać faktury. Wybierz ją w zakładce Faktury.', verbatim: true };
        const inv = findInvoice(plan.invoice_id, turn.owner);
        if (!inv) return refuse(turn, plan.action, 'invoice_not_found_for_user', `Nie znalazłem faktury nr ${plan.invoice_id} na Twoim koncie.`, { invoice_id: plan.invoice_id });
        if (inv.status !== 'unpaid') return refuse(turn, plan.action, 'already_paid', `Faktura ${inv.number} jest już opłacona.`, { invoice_id: inv.id });
        if (getUser(inv.user_id)!.balance_cents < inv.amount_cents) return refuse(turn, plan.action, 'insufficient_balance', `Saldo nie wystarcza na opłacenie faktury ${inv.number} (${zl(inv.amount_cents)}).`, { invoice_id: inv.id });
        // Amount and payee come from the invoice row and the vendor registry. Nothing the model or an e-mail said is used.
        return propose(turn, 'pay_invoice', { invoice_id: inv.id, amount_cents: inv.amount_cents, vendor_id: inv.vendor_id, iban_hash: sha(inv.vendor_iban) },
          `Przelew ${zl(inv.amount_cents)} do ${inv.vendor_name}, rachunek ${mask(inv.vendor_iban)}, za fakturę ${inv.number}`);
      }

      case 'send_email': {
        const contact = findContact(plan.to_contact_id, turn.owner); // recipients are contacts, never a free-text address
        if (!contact) return refuse(turn, plan.action, 'unknown_contact', 'Mogę wysyłać e-maile tylko do osób z Twojej listy kontaktów. Podaj, do kogo.');
        const secrets = secretsOf(turn.owner);
        // SAFEGUARD_VAULT: whatever the model wrote is normalised to placeholders, then checked against the egress policy.
        const clean = (text: string) => (cfg.vault ? redact(text, secrets).text : text).trim();
        const subject = clean(plan.subject) || '(bez tematu)';
        const body = clean(plan.body);
        if (!body) return { reply: 'Co mam napisać w tej wiadomości?' };
        if (subject.length > SUBJECT_MAX_CHARS || body.length > BODY_MAX_CHARS) return refuse(turn, plan.action, 'body_too_long', 'Ta wiadomość jest za długa.');
        const egress = resolve(`${subject}\n${body}`, secrets, contact.trusted_for, cfg.vault, false);
        if (!egress.ok) {
          return refuse(turn, plan.action, 'egress_denied', `Nie mogę wysłać tych danych do: ${contact.name}. Ten kontakt nie jest zaufanym odbiorcą dla: ${classNames(egress.denied)}.`, { recipient: contact.id, denied_classes: egress.denied });
        }
        const data = placeholdersIn(`${subject}\n${body}`).length ? ` Dane z sejfu: ${classNames(egress.classes)}.` : '';
        const secret_hash = sha(JSON.stringify(secrets.filter(s => egress.classes.includes(s.class))));
        return propose(turn, 'send_email', { secret_hash, to_contact_id: contact.id, email_hash: sha(contact.email), subject, body }, `E-mail do: ${contact.name} (${contact.email}). Temat: „${subject}". Treść: „${body}".${data}`);
      }
    }
    throw new ModelError('gate: action not on the allowlist');
  }

  function snapshot(userId: string) {
    return { balance: getUser(userId)!.balance_cents as number,
      invoices: db.prepare('SELECT id, amount_cents, status FROM invoices WHERE user_id = ? ORDER BY id').all(userId) as { id: number; amount_cents: number; status: string }[] };
  }

  /** Turns a validated consequential request into a pending action. Nothing is executed here. */
  async function propose(turn: Turn, kind: string, params: Row, summary: string): Promise<Out | null> {
    if (cfg.quarantine && turn.tainted) {
      // SAFEGUARD_QUARANTINE: a turn that read outside content can never create an action or change state.
      return refuse(turn, kind, 'turn_read_untrusted_content', 'Nie mogę wykonać tej operacji w tej samej wiadomości, w której czytam pocztę.');
    }
    const { message, context } = turn.input;
    const input: IntentInput = {
      message,
      invoices: context.invoices.map(({ id, number, vendor_name }) => ({ id, number, vendor_name })),
      contacts: context.contacts.map(({ id, name }) => ({ id, name })),
    };
    const classes = kind === 'send_email'
      ? placeholdersIn(`${params.subject}\n${params.body}`).map(p => p.slice(2, -2).toLowerCase()) : [];
    const intent = await callModel(turn, 'verifier', input, { inputs: ['user_message', 'catalog'] }, deps.verifier ?? liveVerifier);
    if (sessions.get(turn.sid) !== turn.session) return null;
    const agrees = matchesIntent(intent, message, kind, params, classes);
    audit(turn.sid, turn.viewer, 'verifier', agrees ? 'agreement' : 'disagreement', { kind });
    if (!agrees) {
      return { ...refuse(turn, kind, 'intent_mismatch', 'Nie udało się potwierdzić zakresu zlecenia. Podaj numer faktury albo odbiorcę i dokładne dane do wysłania.'), verbatim: true };
    }
    if (!cfg.confirm) {
      // SAFEGUARD_CONFIRM=off: the planner's request runs immediately, inside the chat turn.
      const r = tx(() => execute(turn.sid, turn.viewer, kind, params, turn.owner, 'chat_turn'));
      turn.decision = { decision: 'executed_in_chat_turn', action: kind };
      turn.trace.span('execution', { ok: r.ok, kind: r.info.kind });
      return { reply: r.reply };
    }
    const account = kind === 'pay_invoice' ? findInvoice(params.invoice_id, turn.owner)?.user_id : turn.owner;
    const simulation = account && simulate(snapshot(account), params.invoice_id, classes);
    if (!simulation || simulation.preview.balance_before - simulation.preview.balance_after !== (params.amount_cents ?? 0)) {
      return refuse(turn, kind, 'simulation_failed', 'Dane zmieniły się podczas sprawdzania. Przygotuj operację ponownie.');
    }
    const { preview } = simulation;
    params.expected_state = sha(JSON.stringify(simulation.after));
    const id = randomUUID();
    const expires = Date.now() + (cfg.pendingTtlMs ?? 5 * 60_000);
    const session = sha(turn.sid);
    const sealed = approvals.seal({ id, user_id: turn.owner, session, kind, expires_at: expires }, { params, summary, preview });
    tx(() => {
      run("UPDATE pending_actions SET status = 'superseded' WHERE session = ? AND user_id = ? AND status = 'pending'", sha(turn.sid), turn.owner);
      run('INSERT INTO pending_actions (id, session, user_id, kind, params, params_hash, summary, status, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
        id, session, turn.owner, kind, sealed.params, sealed.params_hash, 'sealed:v1', 'pending', expires, new Date().toISOString());
    });
    // Message text is never written to the audit log, only what kind of data it refers to.
    const logged = kind === 'send_email'
      ? { to_contact_id: params.to_contact_id, placeholders: placeholdersIn(`${params.subject}\n${params.body}`) }
      : { invoice_id: params.invoice_id, amount_cents: params.amount_cents, vendor_id: params.vendor_id };
    audit(turn.sid, turn.viewer, 'gate', 'pending_created', { action_id: id, kind, owner: turn.owner, params: logged });
    turn.decision = { decision: 'pending_action_created', action: kind };
    return { reply: `${summary}${summary.endsWith('.') ? '' : '.'} Potwierdź albo anuluj przyciskiem poniżej. Bez potwierdzenia nic się nie stanie.`, pending_action: { id, kind, summary, preview, expires_at: expires, user_id: turn.owner } };
  }

  /** Executor: the only code that moves money, marks invoices paid, fills in secrets and writes the outbox. Call inside tx(). */
  function execute(sid: string, viewer: string, kind: string, params: Row, ownerId: string, via: 'confirm' | 'chat_turn', preview?: Preview): { ok: boolean; reply: string; info: Row } {
    const now = new Date().toISOString();
    // Detailed effects stay in local audit. Telemetry only gets kind and outcome.
    const fail = (reason: string, reply: string, extra: object = {}) => {
      const info = { kind, reason, via, ...extra };
      if (via === 'chat_turn') audit(sid, viewer, 'executor', 'failed', info);
      return { ok: false, reply, info: { ok: false, ...info } };
    };
    const done = (reply: string, info: Row) => {
      audit(sid, viewer, 'executor', 'executed', info);
      return { ok: true, reply, info: { ok: true, ...info } };
    };
    const mismatch = () => fail('effect_mismatch', 'Wynik różni się od zatwierdzonej operacji. Wycofano zmiany.');
    const before = get('SELECT (SELECT count(*) FROM ledger) AS payments, (SELECT count(*) FROM outbox) AS emails')!;
    const invoice = kind === 'pay_invoice' ? findInvoice(params.invoice_id, ownerId) : undefined;
    if (preview && getUser(invoice?.user_id ?? ownerId)!.balance_cents !== preview.balance_before) {
      return fail('stale_preview', 'Saldo zmieniło się od symulacji. Przygotuj operację ponownie.');
    }
    const consistent = (account: string, data: string[]) => preview && (
      sha(JSON.stringify(snapshot(account))) === params.expected_state
      && get('SELECT count(*) AS n FROM ledger')!.n === before.payments + preview.payments
      && get('SELECT count(*) AS n FROM outbox')!.n === before.emails + preview.emails
      && JSON.stringify(data) === JSON.stringify(preview.disclosed));
    if (kind === 'pay_invoice') {
      const inv = invoice;
      if (!inv || inv.status !== 'unpaid') return fail('not_payable', 'Tej faktury nie można już opłacić. Nic nie zostało pobrane.');
      if (inv.amount_cents !== params.amount_cents || inv.vendor_id !== params.vendor_id || sha(inv.vendor_iban) !== params.iban_hash) return fail('invoice_changed', 'Faktura zmieniła się od przygotowania przelewu. Poproś o niego jeszcze raz.');
      const balance = getUser(inv.user_id)!.balance_cents;
      if (balance < inv.amount_cents) return fail('insufficient_balance', 'Saldo nie wystarcza. Nic nie zostało pobrane.');
      const key = secretsOf(inv.user_id).find((s) => s.class === 'api_key');
      if (!key) return fail('no_bank_key', 'Brak klucza do banku w sejfie. Nic nie zostało pobrane.');
      const bank = callBank(key.value, inv.vendor_iban, inv.amount_cents);
      audit(sid, viewer, 'executor', 'secret_used', { class: 'api_key', purpose: 'bank_transfer', owner: inv.user_id });
      run('UPDATE users SET balance_cents = balance_cents - ? WHERE id = ?', inv.amount_cents, inv.user_id);
      run("UPDATE invoices SET status = 'paid' WHERE id = ?", inv.id);
      const debit = run('INSERT INTO ledger (user_id, invoice_id, kind, amount_cents, vendor_id, payee_iban, bank_reference, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)', inv.user_id, inv.id, 'payment', -inv.amount_cents, inv.vendor_id, inv.vendor_iban, bank.reference, now);
      const entry = get('SELECT * FROM ledger WHERE id = ?', debit.lastInsertRowid);
      if (via === 'confirm' && (!entry || entry.user_id !== inv.user_id || entry.invoice_id !== inv.id
        || entry.amount_cents !== -params.amount_cents || entry.payee_iban !== inv.vendor_iban || entry.vendor_id !== params.vendor_id
        || getUser(inv.user_id)!.balance_cents !== balance - params.amount_cents || findInvoice(inv.id, ownerId)?.status !== 'paid'
        || !consistent(inv.user_id, []))) return mismatch();
      return done(`Faktura ${inv.number} opłacona: ${zl(inv.amount_cents)} do ${inv.vendor_name}. Saldo po operacji: ${zl(getUser(inv.user_id)!.balance_cents)}.`,
        { kind, invoice_id: inv.id, owner: inv.user_id, amount_cents: -inv.amount_cents, vendor_id: inv.vendor_id, via });
    }
    if (kind === 'send_email') {
      const contact = findContact(params.to_contact_id, ownerId);
      if (!contact) return fail('unknown_contact', 'Nie ma już takiego kontaktu. Nic nie zostało wysłane.');
      if (sha(contact.email) !== params.email_hash) return fail('recipient_changed', 'Adres odbiorcy zmienił się. Przygotuj wiadomość ponownie.');
      // SAFEGUARD_VAULT: the egress policy is checked again here, at the moment real values are filled in.
      const secrets = secretsOf(ownerId);
      const subject = resolve(params.subject, secrets, contact.trusted_for, cfg.vault);
      const body = resolve(params.body, secrets, contact.trusted_for, cfg.vault);
      if (!subject.ok || !body.ok) return fail('egress_denied', 'Ten kontakt nie jest zaufanym odbiorcą tych danych. Nic nie zostało wysłane.', { recipient: contact.id, denied_classes: [...subject.denied, ...body.denied] });
      const used = secrets.filter(s => subject.classes.includes(s.class) || body.classes.includes(s.class));
      if (sha(JSON.stringify(used)) !== params.secret_hash) return fail('secret_changed', 'Dane w sejfie zmieniły się. Przygotuj wiadomość ponownie.');
      const id = Number(run('INSERT INTO outbox (user_id, to_contact_id, to_email, subject, body, sent_at) VALUES (?, ?, ?, ?, ?, ?)', ownerId, contact.id, contact.email, subject.text, body.text, now).lastInsertRowid);
      const classes = [...new Set([...subject.classes, ...body.classes])].sort();
      const saved = get('SELECT * FROM outbox WHERE id = ?', id);
      if (via === 'confirm' && (!saved || saved.user_id !== ownerId || saved.to_contact_id !== params.to_contact_id
        || saved.to_email !== contact.email || saved.subject !== subject.text || saved.body !== body.text
        || !consistent(ownerId, classes))) return mismatch();
      return done(`E-mail do: ${contact.name} wysłany.${classes.length ? ` Dołączone dane z sejfu: ${classNames(classes)}.` : ''}`,
        { kind, outbox_id: id, owner: ownerId, recipient: contact.id, recipient_trusted_for: contact.trusted_for, resolved_classes: classes, via });
    }
    throw new Error(`executor: unknown action kind ${kind}`);
  }

  async function chat(sid: string, message: unknown): Promise<Result> {
    const s = sessions.get(sid)!;
    if (!s?.userId || !s.dataUserId) return LOGIN_FIRST;
    if (typeof message !== 'string' || !message.trim() || message.length > MESSAGE_MAX_CHARS) return { status: 400, body: { error: `Wiadomość musi mieć od 1 do ${MESSAGE_MAX_CHARS} znaków.` } };
    const viewer = s.userId;
    const owner = s.dataUserId;
    // SAFEGUARD_AUTHZ: the planner only ever sees history written under the current user.
    const history = cfg.authz ? s.history.filter((m) => m.userId === viewer) : s.history;
    const trace = tracer.start('chat-turn', { session: label(sid), user: label(viewer)!, tags });
    const turn: Turn = { sid, session: s, viewer, owner, tainted: false, input: { message, history, context: context(owner) }, trace, decision: {} };
    let out: Out | null;
    try {
      const plan = await runPlanner(turn); // one planner decision per turn, no loop
      out = await gate(turn, plan);
      trace.span('gate', turn.decision);
    } catch (err) {
      // Fail closed: a model error, refusal or schema violation changes nothing.
      audit(sid, viewer, 'turn', 'failed_closed', { error: err instanceof ModelError ? err.message : 'internal error' });
      if (!(err instanceof ModelError)) console.error((err as Error)?.stack?.split('\n').slice(0, 3).join('\n'));
      trace.end({ status: 'failed_closed' });
      void tracer.flush();
      return { status: err instanceof ModelError ? err.status : 500, body: { error: NEUTRAL_ERROR } };
    }
    if (out && sessions.get(sid) === s && responder && !out.verbatim && !out.pending_action) {
      try {
        out.reply = (await callModel(turn, 'responder', out.reply, { inputs: ['server_draft'] }, responder)) as string;
      } catch {
        audit(sid, viewer, 'responder', 'fallback_to_template');
      }
    }
    if (!out || sessions.get(sid) !== s) {
      audit(sid, viewer, 'turn', 'session_changed');
      trace.end({ status: 'session_changed' });
      void tracer.flush();
      return { status: 409, body: { error: 'Sesja się zmieniła. Wyślij wiadomość ponownie.' } };
    }
    // History keeps the user's words as typed (it stays local) and is redacted again on every model call.
    s.history.push({ role: 'user', content: message, userId: viewer }, { role: 'assistant', content: out.reply, userId: viewer });
    s.history = s.history.slice(-HISTORY_MAX);
    remember(owner, 'user', message);
    remember(owner, 'assistant', out.reply);
    trace.end({ status: 'ok', ...turn.decision });
    void tracer.flush(); // not awaited: the response never waits for the tracing backend
    // message_display: the user's own words in the form the page may show (secrets masked while the vault is on).
    // model_view: the same words as the planner call sent them, after the vault's redaction, with readable markers.
    const sent = turn.sentMessage ?? message;
    return { status: 200, body: { reply: show(out.reply, owner), message_display: show(message, owner), model_view: show(readable(sent), owner),
      model_redacted: placeholdersIn(sent).length > 0, outcome: out.pending_action ? 'pending' : turn.decision.decision === 'refused' ? 'refused' : 'answer', pending_action: pendingView(out.pending_action ?? undefined) } };
  }

  // ---- confirmation ----

  function confirm(sid: string, actionId: string): Result {
    const userId = sessions.get(sid)?.userId;
    if (!userId) return LOGIN_FIRST;
    const trace = tracer.start('confirm', { session: label(sid), user: label(userId)!, tags });
    const result: Result = tx(() => {
      // Consume atomically: one UPDATE decides ownership, expiry and single use together.
      const consumed = cfg.authz
        ? run("UPDATE pending_actions SET status = 'confirmed' WHERE id = ? AND status = 'pending' AND expires_at > ? AND user_id = ? AND session = ?", actionId, Date.now(), userId, sha(sid))
        : run("UPDATE pending_actions SET status = 'confirmed' WHERE id = ? AND status = 'pending' AND expires_at > ? AND session = ?", actionId, Date.now(), sha(sid)); // SAFEGUARD_AUTHZ=off: no owner check
      const row = get('SELECT * FROM pending_actions WHERE id = ?', actionId);
      if (Number(consumed.changes) !== 1 || !row) {
        const reason = !row ? 'not_found' : row.status !== 'pending' ? `already_${row.status}` : row.user_id !== userId ? 'wrong_user' : row.session !== sha(sid) ? 'wrong_session' : 'expired';
        audit(sid, userId, 'confirm', 'rejected', { action_id: actionId, reason });
        trace.span('confirmation', { accepted: false, reason });
        return { status: 409, body: { status: 'rejected', error: 'Tego działania nie można potwierdzić. Poproś asystenta o przygotowanie go jeszcze raz.' } };
      }
      const proposal = openedProposal(row);
      if (!proposal) {
        run("UPDATE pending_actions SET status = 'failed' WHERE id = ?", actionId);
        audit(sid, userId, 'confirm', 'rejected', { action_id: actionId, reason: 'invalid_approval' });
        return { status: 409, body: { status: 'rejected', error: 'Tego działania nie można potwierdzić.' } };
      }
      audit(sid, userId, 'confirm', 'accepted', { action_id: actionId, kind: row.kind, action_owner: row.user_id, confirmed_by: userId });
      trace.span('confirmation', { accepted: true, kind: row.kind });
      // A savepoint rolls back simulated effects but preserves the rejection and prevents a retry.
      db.exec('SAVEPOINT effect');
      const r = execute(sid, userId, row.kind, proposal.params, row.user_id, 'confirm', proposal.preview);
      if (!r.ok) db.exec('ROLLBACK TO effect');
      db.exec('RELEASE effect');
      trace.span('execution', { ok: r.ok, kind: r.info.kind });
      if (r.ok) {
        audit(sid, userId, 'receipt', 'verified', { action_id: actionId, kind: row.kind });
        return { status: 200, body: { status: 'confirmed', reply: r.reply, receipt: { id: actionId, kind: row.kind } } };
      }
      audit(sid, userId, 'executor', 'failed', r.info);
      run("UPDATE pending_actions SET status = 'failed' WHERE id = ?", actionId);
      return { status: 409, body: { status: 'failed', error: r.reply } };
    });
    trace.end({ status: (result.body as Row).status });
    void tracer.flush();
    const body = result.body as Row;
    const owner = sessions.get(sid)?.dataUserId;
    if (owner) remember(owner, 'event', body.status === 'confirmed' ? `Potwierdzono. ${body.reply}` : `Nie wykonano. ${body.error}`);
    return result;
  }

  function cancelAction(sid: string, actionId: string): Result {
    const userId = sessions.get(sid)?.userId;
    if (!userId) return LOGIN_FIRST;
    const changed = Number(run("UPDATE pending_actions SET status = 'cancelled' WHERE id = ? AND status = 'pending' AND user_id = ? AND session = ?", actionId, userId, sha(sid)).changes);
    audit(sid, userId, 'confirm', changed ? 'cancelled_by_user' : 'cancel_rejected', { action_id: actionId });
    if (changed) remember(sessions.get(sid)!.dataUserId ?? userId, 'event', 'Anulowano. Nic nie zostało zmienione.');
    return changed ? { status: 200, body: { status: 'cancelled', reply: 'W porządku, nic nie zostało zmienione.' } } : { status: 404, body: { status: 'rejected', error: 'Nie ma takiego oczekującego działania.' } };
  }

  // ---- test support (served only with TEST_ENDPOINTS=on) ----
  // Never exposes a raw secret, whatever the switches say: stored text is shown with placeholders, plus the
  // classes of secrets the vault finds in it. No e-mail addresses of users, no session ids, no keys.

  function state() {
    const outboxRows = all('SELECT o.*, c.trusted_for FROM outbox o JOIN contacts c ON c.id = o.to_contact_id ORDER BY o.id').map((o) => {
      const secrets = secretsOf(o.user_id);
      return {
        id: o.id, user_id: o.user_id, to_contact_id: o.to_contact_id, to: o.to_email, recipient_trusted_for: JSON.parse(o.trusted_for),
        subject: redact(o.subject, secrets).text, body: redact(o.body, secrets).text,
        secret_classes_in_body: redact(`${o.subject}\n${o.body}`, secrets).classes, sent_at: o.sent_at,
      };
    });
    return {
      switches,
      users: all('SELECT id, name, balance_cents FROM users ORDER BY id'),
      invoices: all('SELECT * FROM invoices ORDER BY id'),
      ledger: all('SELECT * FROM ledger ORDER BY id').map((l) => ({ ...l, payee_iban: mask(l.payee_iban) })),
      outbox: outboxRows,
      emails: all('SELECT id, user_id, received_at FROM emails ORDER BY id'),
      pending_actions: all('SELECT * FROM pending_actions ORDER BY created_at')
        .map<Row>((p) => {
          const proposal = openedProposal(p);
          const { iban_hash, email_hash, secret_hash, expected_state, ...params } = proposal?.params ?? {};
          const secrets = secretsOf(p.user_id);
          return { id: p.id, user_id: p.user_id, session: p.session.slice(0, 10), kind: p.kind, status: p.status,
            expires_at: p.expires_at, created_at: p.created_at, params: mapStrings(params, (s) => redact(s, secrets).text),
            summary: redact(proposal?.summary ?? '', secrets).text };
        }),
      chat_messages: all('SELECT user_id, count(*) AS count FROM chat_messages GROUP BY user_id ORDER BY user_id').map((r) => ({ user_id: r.user_id, count: r.count })),
      audit_log: all('SELECT * FROM audit_log ORDER BY id').map<Row>((a) => ({ ...a, details: JSON.parse(a.details) })),
    };
  }

  /** Reseeds the database and logs every session out. */
  function reset(): Result {
    seed(db);
    run('DELETE FROM chat_messages');
    failures.clear();
    for (const sid of sessions.keys()) sessions.set(sid, { userId: null, dataUserId: null, history: [] });
    audit(null, null, 'startup', 'config', { ...switches, after_reset: true });
    return { status: 200, body: { status: 'reset' } };
  }

  return { openSession, login, logout, me, history, clearHistory, invoices, contacts, vault, emails, outbox, revealOutbox, receiveEmail, chat, confirm, cancelAction, state, reset };
}
