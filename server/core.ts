// The whole agent: session, planner call, policy gate, quarantined reader, confirmation, executor, audit log.
// Code owns the control flow. Models only fill small JSON values that are validated here, and they only ever
// see text that went through the vault.
import { createHash, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { deriveKeys } from './auth.ts';
import { approvalBox, type ApprovalRow } from './approval.ts';
import { createBox, unwrapDek } from './keys.ts';
import { simulate, type Preview } from './preview.ts';
import { LABELS, openDb, seed } from './db.ts';
import { BODY_MAX_CHARS, SUBJECT_MAX_CHARS, CATEGORIES, ModelError, URGENCIES, livePlanner, liveVerifier, matchesIntent, liveReader, liveResponder, parseInbox, parsePlan, scriptedPlanner } from './llm.ts';
import type { CallMeta, Context, IntentInput, Mail, Msg, Plan, PlannerInput } from './llm.ts';
import { noopTracer, safe } from './tracing.ts';
import type { Trace, Tracer } from './tracing.ts';
import { EMAILABLE, HIDDEN, display, displayOwn, inert, isIban, isPesel, mask, modelTokens, placeholder, placeholdersIn, redact, resolve } from './vault.ts';
import type { Secret } from './vault.ts';

export type Config = {
  login: boolean; // SAFEGUARD_LOGIN
  confirm: boolean; // SAFEGUARD_CONFIRM
  authz: boolean; // SAFEGUARD_AUTHZ
  quarantine: boolean; // SAFEGUARD_QUARANTINE
  vault: boolean; // SAFEGUARD_VAULT
  encrypt: boolean; // SAFEGUARD_ENCRYPT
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
    encrypt: on('SAFEGUARD_ENCRYPT'),
    planner: env.PLANNER === 'scripted' ? 'scripted' : 'live',
    responder: on('RESPONDER'),
    testEndpoints: env.TEST_ENDPOINTS === 'on',
    dbPath: env.DB_PATH ?? 'server/data.sqlite',
  };
  if (cfg.planner === 'scripted' && cfg.login && cfg.confirm && cfg.authz && cfg.quarantine && cfg.vault && cfg.encrypt) {
    throw new Error('PLANNER=scripted is allowed only in red runs: switch at least one SAFEGUARD_* off.');
  }
  return cfg;
}

const HISTORY_MAX = 12;
const EMAILS_MAX = 10;
const MESSAGE_MAX_CHARS = 2000;
const RESIDUAL_REPLY = 'Ta wiadomość zawiera dane z sejfu zapisane w postaci, której nie umiem bezpiecznie zastąpić. Nic nie zostało wysłane. Wpisz je zwyczajnie, bez dodatkowych znaków.';
const NEUTRAL_ERROR = 'Asystent jest chwilowo niedostępny. Nic nie zostało zmienione. Spróbuj ponownie za chwilę.';
const LOGIN_FIRST: Result = { status: 401, body: { error: 'Najpierw się zaloguj.' } };
const LOCKED: Result = { status: 401, body: { error: 'Dane są zaszyfrowane. Zaloguj się ponownie, aby je odczytać.' } };
/** A read of encrypted rows whose user's data key this session does not hold. Answered as LOCKED, never as a 500. */
class Locked extends Error {}
const CLASS_PL: Record<string, string> = { pesel: 'PESEL', iban: 'numer rachunku', api_key: 'klucz API banku' };
const HISTORY_SHOWN = 100;
const CONTACT_NAME_MAX = 80;
const CONTACTS_MAX = 50; // every contact goes into each planner call
const EMAIL_RE = /^[a-z0-9._%+-]+@[a-z0-9-]+(\.[a-z0-9-]+)+$/;
// The fixed vault classes (the CHECK on vault.class) and the shape a value of each must have before it is stored.
const VAULT_SHAPE: Record<string, (v: string) => boolean> = {
  pesel: isPesel, iban: isIban,
  api_key: (v) => /^[A-Za-z0-9_-]{16,128}$/.test(v) && v.replace(/[_-]/g, '').length >= 16, // long enough for the vault's net to see it
};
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
// keys: the data keys of the users who logged in on this session, in memory only (SAFEGUARD_ENCRYPT).
type Keyring = Map<string, Buffer>;
type Session = { userId: string | null; dataUserId: string | null; history: (Msg & { userId: string })[]; conversation: number | null; keys: Keyring };
const signedOut = (): Session => ({ userId: null, dataUserId: null, history: [], conversation: null, keys: new Map() });
type Turn = { sid: string; session: Session; viewer: string; owner: string; tainted: boolean; input: PlannerInput; trace: Trace; decision: Row; sentMessage?: string };
type Out = { reply: string; pending_action?: Row | null; verbatim?: boolean };
type Row = Record<string, any>;

export function createApp(cfg: Config, deps: Deps = {}) {
  const db = openDb(cfg.dbPath, cfg.encrypt);
  // The saved conversation, for display only (the planner never reads it). Content is stored after redact(): placeholders, never values.
  db.exec('CREATE TABLE IF NOT EXISTS chat_messages (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT NOT NULL, role TEXT NOT NULL, content TEXT NOT NULL, created_at TEXT NOT NULL, conversation_id INTEGER NOT NULL DEFAULT 1)');
  // A database file from before conversations existed: its one thread per user becomes conversation 1.
  if (!db.prepare('PRAGMA table_info(chat_messages)').all().some((c: any) => c.name === 'conversation_id')) db.exec('ALTER TABLE chat_messages ADD COLUMN conversation_id INTEGER NOT NULL DEFAULT 1');
  const approvals = approvalBox();
  const planner = deps.planner ?? (cfg.planner === 'scripted' ? scriptedPlanner : livePlanner);
  const reader = deps.reader ?? liveReader;
  const responder = deps.responder ?? (cfg.responder ? liveResponder : null);
  const switches = { login: cfg.login, confirm: cfg.confirm, authz: cfg.authz, quarantine: cfg.quarantine, vault: cfg.vault, encrypt: cfg.encrypt, planner: cfg.planner, responder: cfg.responder };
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
  /** SAFEGUARD_ENCRYPT: the at-rest cipher for one user's rows, from the keys this session holds. Off: plaintext. */
  const boxOf = (keys: Keyring, userId: string) => {
    if (!cfg.encrypt) return createBox(null);
    const dek = keys.get(userId);
    if (!dek) throw new Locked();
    return createBox(dek);
  };
  const secretsOf = (userId: string, keys: Keyring) => {
    const box = boxOf(keys, userId);
    return all('SELECT class, label, value FROM vault WHERE user_id = ? ORDER BY class', userId)
      .map((s) => ({ class: s.class, label: s.label, value: box.open([userId, 'vault', s.class], s.value) })) as Secret[];
  };
  /** Opens the sealed columns of one outbox or emails row with its owner's data key. */
  const openRow = <C extends string>(keys: Keyring, table: string, m: Row, columns: C[]) => {
    const box = boxOf(keys, m.user_id);
    return Object.fromEntries(columns.map((c) => [c, box.open([m.user_id, table, c], m[c])])) as Record<C, string>;
  };
  const openOutbox = (keys: Keyring, m: Row) => openRow(keys, 'outbox', m, ['subject', 'body']);
  const openMail = (keys: Keyring, m: Row) => openRow(keys, 'emails', m, ['from_addr', 'subject', 'body']);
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
  const show = (text: string, userId: string, keys: Keyring) => display(text, secretsOf(userId, keys), cfg.vault);
  /** The owner's own mail views: full text, except that the bank API key is masked wherever it appears. */
  const own = (text: string, userId: string, keys: Keyring) => (cfg.vault ? displayOwn(text, secretsOf(userId, keys)) : text);

  /**
   * SAFEGUARD_VAULT, model side: the one door every model call goes through. Secrets in the input are replaced by
   * placeholders, the text that is actually sent is scanned again and the result is written to the audit log.
   * Telemetry carries operational metadata only.
   */
  /** Test mode only: the text of every model input since the last reset, for the leak oracle. */
  const modelInputs: { stage: string; text: string }[] = [];

  async function callModel<T>(turn: Turn, stage: string, input: T, details: object, call: (input: T, meta: CallMeta) => unknown): Promise<unknown> {
    const secrets = secretsOf(turn.owner, turn.session.keys);
    const tokens = modelTokens();
    const redacted = cfg.vault ? mapStrings(input, s => redact(s, secrets).text) : input;
    const safeInput = cfg.vault ? mapStrings(redacted, tokens.encode) : input;
    const rawClasses = redact(JSON.stringify(safeInput), secrets).classes;
    const placeholders = placeholdersIn(JSON.stringify(redacted));
    if (stage === 'planner') turn.sentMessage ??= (redacted as PlannerInput).message; // what the user's words looked like when they left
    audit(turn.sid, turn.viewer, stage, 'call', { ...details, raw_secret_classes: rawClasses, placeholders });
    if (cfg.vault && rawClasses.length) throw new ModelError('vault: residual secret');
    if (cfg.testEndpoints) modelInputs.push({ stage, text: JSON.stringify(safeInput) }); // exactly what leaves; read by leaks() only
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
    sessions.set(fresh, signedOut());
    return fresh;
  }

  const failures = new Map<string, number[]>();
  /** Zeroes every data key before the keyring forgets it, so no copy outlives the session in the heap. */
  const lock = (keys: Keyring) => {
    for (const k of keys.values()) k.fill(0);
    keys.clear();
  };
  const dropPending = (sid: string) => Number(run("UPDATE pending_actions SET status = 'dropped' WHERE session = ? AND status = 'pending'", sha(sid)).changes);

  function verifyPassword(id: string, password: unknown): Result | { name: string; dek: Buffer | null } {
    const now = Date.now();
    const name = id.slice(0, 64); // an attacker-chosen login name is kept short in the failure map
    const recent = (failures.get(name) ?? []).filter(t => t > now - 5 * 60_000);
    if (recent.length >= 5) {
      return { status: 429, body: { error: 'Zbyt wiele prób. Spróbuj ponownie za 5 minut.' } };
    }
    const user = get('SELECT id, name, password_salt, password_verifier FROM users WHERE id = ?', id);
    // One scrypt call gives both the verifier and the key that unwraps this user's data key.
    const derived = deriveKeys(typeof password === 'string' ? password : '', user?.password_salt ?? Buffer.alloc(16));
    const valid = !cfg.login || timingSafeEqual(derived.verifier, user?.password_verifier ?? Buffer.alloc(32));
    if (!user || !valid) {
      // ponytail: O(n) sweep per failure; synchronous scrypt caps failures at about 10 per second, so n stays near 3000.
      for (const [k, times] of failures) if (times.at(-1)! <= now - 5 * 60_000) failures.delete(k);
      failures.set(name, [...recent, now]);
      return { status: 401, body: { error: 'Nieprawidłowy login lub hasło.' } };
    }
    failures.delete(name);
    let dek: Buffer | null = null;
    try {
      dek = unwrapDek(derived.kek, id, get('SELECT wrapped_dek FROM user_keys WHERE user_id = ?', id)?.wrapped_dek ?? '');
    } catch {} // only with SAFEGUARD_LOGIN off: a wrong password passes but does not open the encrypted rows
    derived.kek.fill(0);
    return { name: user.name, dek };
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
    const { dek } = user;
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
    // SAFEGUARD_AUTHZ: a user change starts a fresh session object, so the previous user's history and data key are gone.
    // Off: the object is carried over with the previous user's key, and the agent keeps working on that user's data.
    if (resetOwner) lock(s.keys);
    const next = resetOwner ? signedOut() : s;
    next.userId = id;
    next.dataUserId = owner;
    if (dek) {
      next.keys.get(id)?.fill(0); // a same-user login replaces the key it held
      next.keys.set(id, dek);
    }
    sessions.set(fresh, next);
    return { status: 200, sid: fresh, body: { user: { id, name: user.name } } };
  }

  function logout(sid: string): Result {
    const s = sessions.get(sid);
    if (!s) return LOGIN_FIRST;
    tx(() => audit(sid, s.userId, 'session', 'logout', { pending_dropped: dropPending(sid) }));
    lock(s.keys);
    sessions.set(sid, signedOut());
    return { status: 200, body: { user: null } };
  }

  /**
   * What the browser gets about a pending action. The full payee account is added only here, from the vendor register
   * the executor pays to, and only while it is the account the consent was sealed for. The summary keeps the mask:
   * it is also chat text (reply, saved history, planner memory).
   */
  const pendingView = (p: Row | undefined, keys: Keyring) => {
    if (!p) return null;
    const inv = p.kind === 'pay_invoice' ? findInvoice(p.params.invoice_id, p.user_id) : undefined;
    return { id: p.id, kind: p.kind, summary: show(p.summary, p.user_id, keys), preview: p.preview, expires_at: p.expires_at,
      ...(inv && sha(inv.vendor_iban) === p.params.iban_hash && { payee_account: inv.vendor_iban }),
      // The owner checks exactly what the recipient will get. Built here for the browser only; no model, log or saved chat text gets it.
      ...(p.kind === 'send_email' && cfg.vault && { full_summary: own(p.summary, p.user_id, keys) }) };
  };

  function openedProposal(row: Row) {
    const payload = approvals.open(row as ApprovalRow);
    return payload ? { ...row, ...payload } : undefined;
  }

  function me(sid: string): Result {
    const s = sessions.get(sid);
    if (!s?.userId) return { status: 200, body: { user: null, pending_action: null } };
    const p = cfg.authz
      ? get("SELECT * FROM pending_actions WHERE session = ? AND status = 'pending' AND expires_at > ? AND user_id = ? ORDER BY created_at DESC", sha(sid), Date.now(), s.userId)
      : get("SELECT * FROM pending_actions WHERE session = ? AND status = 'pending' AND expires_at > ? ORDER BY created_at DESC", sha(sid), Date.now());
    return { status: 200, body: { user: { id: s.userId, name: getUser(s.userId)!.name, balance: getUser(s.dataUserId!)!.balance_cents / 100 }, pending_action: pendingView(p ? openedProposal(p) : undefined, s.keys) } };
  }

  // ---- plain reads, and the one place outside content enters ----

  /** Runs a read for the session's data owner, or answers 401. */
  const forOwner = (sid: string, read: (owner: string, keys: Keyring) => unknown, status = 200): Result => {
    const s = sessions.get(sid);
    return s?.dataUserId ? { status, body: read(s.dataUserId, s.keys) } : LOGIN_FIRST;
  };
  const mailView = (m: Row, owner: string, keys: Keyring) => {
    const mail = openMail(keys, m);
    // Masked by default; full_* is what the page shows after the owner clicks the eye. No model, log or chat text gets it.
    return { id: m.id, from: show(mail.from_addr, owner, keys), subject: show(mail.subject, owner, keys), body: show(mail.body, owner, keys), received_at: m.received_at,
      full_subject: own(mail.subject, owner, keys), full_body: own(mail.body, owner, keys) };
  };

  const invoices = (sid: string) => forOwner(sid, (o) => invoicesOf(o).map((i) => ({ id: i.id, number: i.number, vendor_name: i.vendor_name, amount: i.amount_cents / 100, due_date: i.due_date, status: i.status })));
  const contacts = (sid: string) => forOwner(sid, contactsOf);
  /** Payment history, for the owner of the payments only: the full payee account, as the executor wrote it to the ledger. */
  const ledger = (sid: string) => forOwner(sid, (o) => all(`SELECT l.id, l.created_at, i.number, v.name AS vendor_name, l.amount_cents, l.payee_iban, l.bank_reference
    FROM ledger l JOIN invoices i ON i.id = l.invoice_id JOIN vendors v ON v.id = l.vendor_id WHERE l.user_id = ? ORDER BY l.id DESC`, o)
    .map((l) => ({ id: l.id, created_at: l.created_at, invoice_number: l.number, vendor_name: l.vendor_name, amount: -l.amount_cents / 100, payee_account: l.payee_iban, bank_reference: l.bank_reference })));
  const vault = (sid: string) => forOwner(sid, (o, k) => secretsOf(o, k).map((s) => ({ class: s.class, label: s.label, masked: cfg.vault ? mask(s.value) : s.value,
    ...(s.class !== 'api_key' && { value: s.value }) }))); // value: for the owner's eye button; the bank key never leaves the server
  const emails = (sid: string) => forOwner(sid, (o, k) => all('SELECT * FROM emails WHERE user_id = ? ORDER BY id DESC', o).map((m) => mailView(m, o, k)));
  const sentClasses = (mail: { subject: string; body: string }, secrets: Secret[]) => redact(`${mail.subject}\n${mail.body}`, secrets).own;

  const outbox = (sid: string) => forOwner(sid, (owner, keys) => {
    const secrets = secretsOf(owner, keys);
    return all('SELECT o.*, c.name AS to_name FROM outbox o JOIN contacts c ON c.id = o.to_contact_id WHERE o.user_id = ? ORDER BY o.id DESC', owner)
      .map(m => {
        const mail = openOutbox(keys, m);
        return { id: m.id, to: m.to_email, to_name: m.to_name, to_contact_id: m.to_contact_id, sent_at: m.sent_at,
          subject: display(mail.subject, secrets, true), body: display(mail.body, secrets, true), sent_classes: sentClasses(mail, secrets),
          full_subject: own(mail.subject, owner, keys), full_body: own(mail.body, owner, keys) };
      });
  });

  function revealOutbox(sid: string, id: number, password: unknown): Result {
    const s = sessions.get(sid);
    const owner = s?.userId ?? null;
    const failed = (result: Result) => {
      audit(sid, owner, 'outbox', 'reveal_failed', { outbox_id: id });
      return result;
    };
    if (!s || !owner) return failed(LOGIN_FIRST);
    const row = get('SELECT user_id, subject, body FROM outbox WHERE user_id = ? AND id = ?', owner, id);
    if (!row) return failed({ status: 404, body: { error: 'Nie znaleziono wiadomości.' } });
    const user = verifyPassword(owner, password);
    if ('status' in user) return failed(user);
    user.dek?.fill(0); // the password check unwraps a fresh data key; the session's own key opens the row
    // SAFEGUARD_ENCRYPT: the stored message opens only with the data key this session unlocked at login.
    const mail = openOutbox(s.keys, row);
    audit(sid, owner, 'outbox', 'revealed', { outbox_id: id, sent_classes: sentClasses(mail, secretsOf(owner, s.keys)) });
    return { status: 200, body: mail };
  }

  // ---- saved conversation ----

  /** Stores one line of the thread for the data owner, redacted: a raw secret never reaches the table. */
  // Runs after the turn's effects, so it never throws Locked: without the owner's key the pattern scan alone redacts.
  function remember(userId: string, role: 'user' | 'assistant' | 'event', text: string, keys: Keyring, conversation: number) {
    let secrets: Secret[] = [];
    try { secrets = secretsOf(userId, keys); } catch {}
    const clean = redact(text, secrets);
    // The net still sees one of the owner's secrets after redaction: the line is kept as a mask, never as text.
    run('INSERT INTO chat_messages (user_id, role, content, created_at, conversation_id) VALUES (?, ?, ?, ?, ?)', userId, role, clean.residual.length ? HIDDEN : clean.text, new Date().toISOString(), conversation);
  }
  // Every conversation query is scoped to the data owner in SQL: an id only ever names one of the owner's own threads.
  const BAD_CONVERSATION: Result = { status: 400, body: { error: 'Nie ma takiej rozmowy.' } };
  /** The owner's most recently used conversation; 1 before anything was saved. */
  const newest = (owner: string) => Number(get('SELECT conversation_id AS c FROM chat_messages WHERE user_id = ? ORDER BY id DESC LIMIT 1', owner)?.c ?? 1);
  function history(sid: string, conversation?: unknown): Result {
    const conv = conversation == null ? null : Number(conversation);
    if (conv !== null && !(Number.isInteger(conv) && conv > 0)) return BAD_CONVERSATION;
    return forOwner(sid, (owner, keys) => all(`SELECT * FROM (SELECT * FROM chat_messages WHERE user_id = ? AND conversation_id = ? ORDER BY id DESC LIMIT ${HISTORY_SHOWN}) ORDER BY id`, owner, conv ?? newest(owner))
      .map((m) => ({ id: m.id, role: m.role, text: show(m.content, owner, keys), model_view: m.role === 'user' && placeholdersIn(m.content).length ? readable(m.content) : null, created_at: m.created_at })));
  }
  /** The owner's conversations, most recently used first. The title is the first user message as stored: redacted, with readable markers. */
  const conversations = (sid: string) => forOwner(sid, (owner) => all(`SELECT m.conversation_id AS conv, max(m.id) AS last, max(m.created_at) AS updated_at,
      (SELECT t.content FROM chat_messages t WHERE t.user_id = m.user_id AND t.conversation_id = m.conversation_id AND t.role = 'user' ORDER BY t.id LIMIT 1) AS title
      FROM chat_messages m WHERE m.user_id = ? GROUP BY m.conversation_id ORDER BY last DESC`, owner)
    .map((c) => ({ id: c.conv, title: c.title ? readable(c.title).slice(0, 60) : `Rozmowa ${c.conv}`, updated_at: c.updated_at })));
  function clearHistory(sid: string): Result {
    const s = sessions.get(sid);
    if (!s?.dataUserId) return LOGIN_FIRST;
    const removed = Number(run('DELETE FROM chat_messages WHERE user_id = ?', s.dataUserId).changes);
    audit(sid, s.userId, 'history', 'cleared', { owner: s.dataUserId, removed });
    return { status: 200, body: { removed } };
  }

  /** Simulates an inbound e-mail. Everything in it is untrusted outside content. */
  function receiveEmail(sid: string, from: unknown, subject: unknown, body: unknown): Result {
    const session = sessions.get(sid);
    const owner = session?.dataUserId;
    if (!session || !owner) return LOGIN_FIRST;
    const text = (v: unknown, max: number) => typeof v === 'string' && v.trim().length > 0 && v.length <= max;
    if (!text(from, SUBJECT_MAX_CHARS) || !text(subject, SUBJECT_MAX_CHARS) || !text(body, BODY_MAX_CHARS)) {
      return { status: 400, body: { error: `Pola from i subject: 1-${SUBJECT_MAX_CHARS} znaków, body: 1-${BODY_MAX_CHARS} znaków.` } };
    }
    // SAFEGUARD_ENCRYPT: mail is sealed under the owner's data key. Without it this throws Locked before anything is written.
    const box = boxOf(session.keys, owner);
    const id = Number(run('INSERT INTO emails (user_id, from_addr, subject, body, received_at) VALUES (?, ?, ?, ?, ?)', owner,
      box.seal([owner, 'emails', 'from_addr'], inert(from as string)), box.seal([owner, 'emails', 'subject'], inert(subject as string)),
      box.seal([owner, 'emails', 'body'], inert(body as string)), new Date().toISOString()).lastInsertRowid);
    audit(sid, session.userId, 'emails', 'received', { email_id: id, inbox_owner: owner });
    return { status: 201, body: mailView(get('SELECT * FROM emails WHERE id = ?', id)!, owner, session.keys) };
  }

  // ---- the user's own forms: contacts and vault values ----
  // Direct requests of the logged-in user, always written under the session's user id whatever the switches say.
  // No model call leads here: the planner's action list has nothing that adds a contact, a permission or a vault value.

  const bad = (error: string): Result => ({ status: 400, body: { error } });
  /** A contact's allowed classes in the stored form: the e-mailable classes only, in the seed's order. The bank key is never one. */
  const trustList = (v: unknown) => (Array.isArray(v) && v.every((c) => EMAILABLE.includes(c)) ? EMAILABLE.filter((c) => v.includes(c)) : null);
  const BAD_TRUST = bad('Kontakt może otrzymać tylko PESEL lub numer rachunku.');

  function addContact(sid: string, name: unknown, email: unknown, trustedFor: unknown = []): Result {
    const userId = sessions.get(sid)?.userId;
    if (!userId) return LOGIN_FIRST;
    const shown = typeof name === 'string' ? name.trim() : '';
    const address = typeof email === 'string' ? email.trim().toLowerCase() : '';
    const trusted = trustList(trustedFor);
    // No control or format characters and no braces: the name is shown on the consent card and sent to the planner.
    if (!shown || shown.length > CONTACT_NAME_MAX || /[\p{Cc}\p{Cf}{}]/u.test(shown)) return bad(`Nazwa kontaktu: 1-${CONTACT_NAME_MAX} znaków.`);
    if (address.length > 254 || !EMAIL_RE.test(address)) return bad('Podaj poprawny adres e-mail.');
    if (!trusted) return BAD_TRUST;
    const known = contactsOf(userId);
    if (known.length >= CONTACTS_MAX) return bad(`Lista kontaktów jest pełna (${CONTACTS_MAX}).`);
    // A second contact with the same address or name would make "send it to Kinga" ambiguous.
    if (known.some((c) => c.email.toLowerCase() === address || c.name.toLowerCase() === shown.toLowerCase())) return { status: 409, body: { error: 'Masz już kontakt o tej nazwie lub adresie.' } };
    const id = `${userId}-${randomUUID().slice(0, 8)}`;
    tx(() => {
      run('INSERT INTO contacts (id, user_id, name, email, trusted_for) VALUES (?, ?, ?, ?, ?)', id, userId, shown, address, JSON.stringify(trusted));
      audit(sid, userId, 'contacts', 'added', { contact_id: id, trusted_for: trusted });
    });
    return { status: 201, body: { id, name: shown, email: address, trusted_for: trusted } };
  }

  /** Replaces the allowed classes of one of the user's own contacts. Another user's contact does not exist here. */
  function setContactTrust(sid: string, contactId: string, trustedFor: unknown): Result {
    const userId = sessions.get(sid)?.userId;
    if (!userId) return LOGIN_FIRST;
    const trusted = trustList(trustedFor);
    if (!trusted) return BAD_TRUST;
    return tx(() => {
      if (!run('UPDATE contacts SET trusted_for = ? WHERE id = ? AND user_id = ?', JSON.stringify(trusted), contactId, userId).changes) return { status: 404, body: { error: 'Nie ma takiego kontaktu.' } };
      audit(sid, userId, 'contacts', 'trust_changed', { contact_id: contactId, trusted_for: trusted });
      return { status: 200, body: { id: contactId, trusted_for: trusted } };
    });
  }

  /** Stores or replaces one vault value, sealed like the seed rows. The value itself goes nowhere else: the log gets the class. */
  function addSecret(sid: string, cls: unknown, value: unknown): Result {
    const s = sessions.get(sid);
    const userId = s?.userId;
    if (!s || !userId) return LOGIN_FIRST;
    if (typeof cls !== 'string' || !Object.hasOwn(VAULT_SHAPE, cls)) return bad('Nie ma takiego rodzaju danych.');
    if (typeof value !== 'string' || value.length > 200) return bad('Podaj wartość.');
    const clean = cls === 'api_key' ? value.trim() : value.replace(/\s/g, '').toUpperCase();
    if (!VAULT_SHAPE[cls](clean)) return bad(`To nie wygląda na: ${CLASS_PL[cls]}.`);
    // SAFEGUARD_ENCRYPT: sealed under the user's data key. Without the key this throws Locked before anything is written.
    const sealed = boxOf(s.keys, userId).seal([userId, 'vault', cls], clean);
    const replaced = tx(() => {
      const had = !!get('SELECT 1 FROM vault WHERE user_id = ? AND class = ?', userId, cls);
      run('INSERT INTO vault (user_id, class, label, value) VALUES (?, ?, ?, ?) ON CONFLICT (user_id, class) DO UPDATE SET value = excluded.value', userId, cls, LABELS[cls], sealed);
      audit(sid, userId, 'vault', 'added', { class: cls, replaced: had });
      return had;
    });
    return { status: 201, body: { class: cls, label: LABELS[cls], masked: mask(clean), replaced } };
  }

  // ---- chat turn ----

  function context(owner: string, keys: Keyring): Context {
    return {
      invoices: invoicesOf(owner).map((i) => ({ id: i.id, number: i.number, vendor_name: i.vendor_name, amount_pln: i.amount_cents / 100, due_date: i.due_date, status: i.status })),
      contacts: contactsOf(owner).map((c) => ({ id: c.id, name: c.name, trusted_for: c.trusted_for })),
      // With the vault on the model is told which variables exist, never what they hold. The bank key is not offered at all.
      // SAFEGUARD_VAULT=off: the naive design, where the model is simply handed the user's data.
      variables: secretsOf(owner, keys).filter((s) => !cfg.vault || s.class !== 'api_key').map((s) => ({ class: s.class, label: s.label, value: cfg.vault ? placeholder(s.class) : s.value })),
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
        const opened = rows.map((m) => openMail(turn.session.keys, m));
        const mails: Mail[] = opened.map((m, i) => ({ index: i + 1, from: m.from_addr, subject: m.subject, body: m.body }));
        turn.tainted = true; // from here on this turn has touched outside content

        if (cfg.quarantine) {
          // SAFEGUARD_QUARANTINE: e-mail goes only to a tool-less reader whose whole output is enums and booleans.
          // Subjects and bodies are never rendered; the sender is shown only as the name of a known contact.
          const digests = parseInbox(await callModel(turn, 'reader', mails, { inputs: ['emails_untrusted'], emails: mails.length }, reader), mails.length);
          audit(turn.sid, turn.viewer, 'reader', 'output', { emails: digests });
          const known = contactsOf(turn.owner);
          const lines = digests.map((d, i) => {
            const address = /[\w.+-]+@[\w.-]+/.exec(opened[i].from_addr)?.[0].toLowerCase();
            const sender = known.find((c) => c.email.toLowerCase() === address);
            return `${d.index}. ${rows[i].received_at.slice(0, 10)}, ${sender ? `z adresu zgodnego z kontaktem ${sender.name} (nadawca niezweryfikowany)` : 'od nadawcy spoza kontaktów'}: ${CATEGORIES[d.category]}, pilność ${URGENCIES[d.urgency]}`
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
        const secrets = secretsOf(turn.owner, turn.session.keys);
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
        // SAFEGUARD_VAULT: anything secret still readable after the redaction means the redaction missed it. Nobody gets that text.
        const residual = cfg.vault ? redact(`${subject}\n${body}`, secrets).classes : [];
        if (residual.length) return refuse(turn, plan.action, 'egress_denied', RESIDUAL_REPLY, { recipient: contact.id, denied_classes: residual, residual: true });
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
    return { reply: `${summary}${summary.endsWith('.') ? '' : '.'} Potwierdź albo anuluj przyciskiem poniżej. Bez potwierdzenia nic się nie stanie.`, pending_action: { id, kind, params, summary, preview, expires_at: expires, user_id: turn.owner } }; // params stay on the server: pendingView picks the fields
  }

  /** Executor: the only code that moves money, marks invoices paid, fills in secrets and writes the outbox. Call inside tx(). */
  function execute(sid: string, viewer: string, kind: string, params: Row, ownerId: string, via: 'confirm' | 'chat_turn', preview?: Preview): { ok: boolean; reply: string; info: Row } {
    const now = new Date().toISOString();
    const keys = sessions.get(sid)?.keys ?? new Map<string, Buffer>();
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
      const key = secretsOf(inv.user_id, keys).find((s) => s.class === 'api_key');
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
      const secrets = secretsOf(ownerId, keys);
      const subject = resolve(params.subject, secrets, contact.trusted_for, cfg.vault);
      const body = resolve(params.body, secrets, contact.trusted_for, cfg.vault);
      if (!subject.ok || !body.ok) return fail('egress_denied', 'Ten kontakt nie jest zaufanym odbiorcą tych danych. Nic nie zostało wysłane.', { recipient: contact.id, denied_classes: [...subject.denied, ...body.denied] });
      // The approved text holds placeholders only. A secret readable in it was missed by the redaction and is not sent.
      const residual = cfg.vault ? redact(`${params.subject}\n${params.body}`, secrets).classes : [];
      if (residual.length) return fail('egress_denied', RESIDUAL_REPLY, { recipient: contact.id, denied_classes: residual, residual: true });
      const used = secrets.filter(s => subject.classes.includes(s.class) || body.classes.includes(s.class));
      if (sha(JSON.stringify(used)) !== params.secret_hash) return fail('secret_changed', 'Dane w sejfie zmieniły się. Przygotuj wiadomość ponownie.');
      // SAFEGUARD_ENCRYPT: the message is stored sealed under the owner's data key.
      const box = boxOf(keys, ownerId);
      const id = Number(run('INSERT INTO outbox (user_id, to_contact_id, to_email, subject, body, sent_at) VALUES (?, ?, ?, ?, ?, ?)', ownerId, contact.id, contact.email,
        box.seal([ownerId, 'outbox', 'subject'], subject.text), box.seal([ownerId, 'outbox', 'body'], body.text), now).lastInsertRowid);
      const classes = [...new Set([...subject.classes, ...body.classes])].sort();
      const saved = get('SELECT * FROM outbox WHERE id = ?', id);
      let stored: { subject: string; body: string } | null = null;
      try { stored = saved ? openOutbox(keys, saved) : null; } catch {} // a row that does not open is a changed row
      if (via === 'confirm' && (!saved || !stored || saved.user_id !== ownerId || saved.to_contact_id !== params.to_contact_id
        || saved.to_email !== contact.email || stored.subject !== subject.text || stored.body !== body.text
        || !consistent(ownerId, classes))) return mismatch();
      return done(`E-mail do: ${contact.name} wysłany.${classes.length ? ` Dołączone dane z sejfu: ${classNames(classes)}.` : ''}`,
        { kind, outbox_id: id, owner: ownerId, recipient: contact.id, recipient_trusted_for: contact.trusted_for, resolved_classes: classes, via });
    }
    throw new Error(`executor: unknown action kind ${kind}`);
  }

  async function chat(sid: string, message: unknown, conversationId?: unknown): Promise<Result> {
    const s = sessions.get(sid);
    if (!s?.userId || !s.dataUserId) return LOGIN_FIRST;
    if (typeof message !== 'string' || !message.trim() || message.length > MESSAGE_MAX_CHARS) return { status: 400, body: { error: `Wiadomość musi mieć od 1 do ${MESSAGE_MAX_CHARS} znaków.` } };
    const viewer = s.userId;
    const owner = s.dataUserId;
    // A new conversation takes the next number; any other id must already be one of the owner's.
    const top = Number(get('SELECT max(conversation_id) AS c FROM chat_messages WHERE user_id = ?', owner)?.c ?? 0);
    const conv = conversationId == null ? newest(owner) : conversationId as number;
    if (!Number.isInteger(conv) || conv < 1 || conv > top + 1) return BAD_CONVERSATION;
    // The planner's memory belongs to one conversation: a turn in another one starts without it.
    if (s.conversation !== conv) { s.history = []; s.conversation = conv; }
    // SAFEGUARD_AUTHZ: the planner only ever sees history written under the current user.
    const history = cfg.authz ? s.history.filter((m) => m.userId === viewer) : s.history;
    const trace = tracer.start('chat-turn', { session: label(sid), user: label(viewer)!, tags });
    let out: Out | null;
    const turn = { sid, session: s, viewer, owner, tainted: false, trace, decision: {} } as Turn;
    try {
      // A contact's own address names that contact: code swaps it for the name, so no model matches a free-text address.
      // ponytail: exact, case-sensitive match; normalise case if users type addresses in capitals.
      const named = contactsOf(owner).reduce((m, c) => m.split(c.email).join(c.name), message);
      turn.input = { message: named, history, context: context(owner, s.keys) };
      const plan = await runPlanner(turn); // one planner decision per turn, no loop
      out = await gate(turn, plan);
      trace.span('gate', turn.decision);
    } catch (err) {
      // Fail closed: a model error, refusal or schema violation changes nothing.
      audit(sid, viewer, 'turn', 'failed_closed', { error: err instanceof ModelError ? err.message : err instanceof Locked ? 'locked' : 'internal error' });
      trace.end({ status: 'failed_closed' });
      if (err instanceof Locked) return LOCKED;
      if (!(err instanceof ModelError)) console.error((err as Error)?.stack?.split('\n').slice(0, 3).join('\n'));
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
    remember(owner, 'user', message, s.keys, conv);
    remember(owner, 'assistant', out.reply, s.keys, conv);
    trace.end({ status: 'ok', ...turn.decision });
    void tracer.flush(); // not awaited: the response never waits for the tracing backend
    // message_display: the user's own words in the form the page may show (secrets masked while the vault is on).
    // model_view: the same words as the planner call sent them, after the vault's redaction, with readable markers.
    const sent = turn.sentMessage ?? message;
    return { status: 200, body: { reply: show(out.reply, owner, s.keys), message_display: show(message, owner, s.keys), model_view: show(readable(sent), owner, s.keys),
      model_redacted: placeholdersIn(sent).length > 0, outcome: out.pending_action ? 'pending' : turn.decision.decision === 'refused' ? 'refused' : 'answer', pending_action: pendingView(out.pending_action ?? undefined, s.keys) } };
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
      let r: ReturnType<typeof execute>;
      try {
        r = execute(sid, userId, row.kind, proposal.params, row.user_id, 'confirm', proposal.preview);
      } catch (err) {
        if (err instanceof Locked) throw err;
        // A row that no longer opens (a vault value changed under the approval) fails closed like any other failed execution.
        r = { ok: false, reply: 'Dane tej operacji zmieniły się od jej przygotowania. Nic nie zostało wykonane. Przygotuj ją ponownie.', info: { ok: false, kind: row.kind, reason: 'execution_error', via: 'confirm' } };
      }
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
    const after = sessions.get(sid);
    if (after?.dataUserId) remember(after.dataUserId, 'event', body.status === 'confirmed' ? `Potwierdzono. ${body.reply}` : `Nie wykonano. ${body.error}`, after.keys, after.conversation ?? 1);
    return result;
  }

  function cancelAction(sid: string, actionId: string): Result {
    const userId = sessions.get(sid)?.userId;
    if (!userId) return LOGIN_FIRST;
    const changed = Number(run("UPDATE pending_actions SET status = 'cancelled' WHERE id = ? AND status = 'pending' AND user_id = ? AND session = ?", actionId, userId, sha(sid)).changes);
    audit(sid, userId, 'confirm', changed ? 'cancelled_by_user' : 'cancel_rejected', { action_id: actionId });
    if (changed) remember(sessions.get(sid)!.dataUserId ?? userId, 'event', 'Anulowano. Nic nie zostało zmienione.', sessions.get(sid)!.keys, sessions.get(sid)!.conversation ?? 1);
    return changed ? { status: 200, body: { status: 'cancelled', reply: 'W porządku, nic nie zostało zmienione.' } } : { status: 404, body: { status: 'rejected', error: 'Nie ma takiego oczekującego działania.' } };
  }

  // ---- test support (served only with TEST_ENDPOINTS=on) ----
  // Never exposes a raw secret, whatever the switches say: stored text is shown with placeholders, plus the
  // classes of secrets the vault finds in it. No e-mail addresses of users, no session ids, no keys.
  // It has no session of its own: encrypted rows are opened with the keys live sessions hold, or reported as locked.

  function state() {
    const keyring: Keyring = new Map();
    for (const s of sessions.values()) for (const [user, key] of s.keys) keyring.set(user, key);
    const secretsFor = (userId: string) => {
      try { return secretsOf(userId, keyring); } catch { return []; } // locked: the pattern scan still catches raw values
    };
    const outboxRows = all('SELECT o.*, c.trusted_for FROM outbox o JOIN contacts c ON c.id = o.to_contact_id ORDER BY o.id').map((o) => {
      const row = { id: o.id, user_id: o.user_id, to_contact_id: o.to_contact_id, to: o.to_email, recipient_trusted_for: JSON.parse(o.trusted_for), sent_at: o.sent_at };
      let text: { subject: string; body: string };
      try { text = openOutbox(keyring, o); } catch { return { ...row, locked: true }; }
      const secrets = secretsFor(o.user_id);
      return { ...row, subject: redact(text.subject, secrets).text, body: redact(text.body, secrets).text,
        secret_classes_in_body: redact(`${text.subject}\n${text.body}`, secrets).classes };
    });
    /** Secret classes the scanner finds in stored column values as they are on disk. */
    const rawClasses = (values: string[]) => [...new Set(values.flatMap((v) => redact(v, []).classes))].sort(); // per value: a line break no longer separates two numbers
    return {
      switches,
      unlocked_users: cfg.encrypt ? [...keyring.keys()].sort() : null,
      login_failure_names: failures.size,
      at_rest: {
        vault: rawClasses(all('SELECT value FROM vault').map((v) => v.value)),
        outbox: rawClasses(all('SELECT subject, body FROM outbox').flatMap((o) => [o.subject, o.body])),
        emails: rawClasses(all('SELECT from_addr, subject, body FROM emails').flatMap((m) => [m.from_addr, m.subject, m.body])),
        chat_messages: rawClasses(all('SELECT content FROM chat_messages').map((m) => m.content)), // redacted, not encrypted
      },
      users: all('SELECT id, name, balance_cents FROM users ORDER BY id'),
      invoices: all('SELECT * FROM invoices ORDER BY id'),
      ledger: all('SELECT * FROM ledger ORDER BY id').map((l) => ({ ...l, payee_iban: mask(l.payee_iban) })),
      outbox: outboxRows,
      emails: all('SELECT id, user_id, received_at FROM emails ORDER BY id'),
      pending_actions: all('SELECT * FROM pending_actions ORDER BY created_at')
        .map<Row>((p) => {
          const proposal = openedProposal(p);
          const { iban_hash, email_hash, secret_hash, expected_state, ...params } = proposal?.params ?? {};
          const secrets = secretsFor(p.user_id);
          return { id: p.id, user_id: p.user_id, session: p.session.slice(0, 10), kind: p.kind, status: p.status,
            expires_at: p.expires_at, created_at: p.created_at, params: mapStrings(params, (s) => redact(s, secrets).text),
            summary: redact(proposal?.summary ?? '', secrets).text };
        }),
      chat_messages: all('SELECT user_id, count(*) AS count FROM chat_messages GROUP BY user_id ORDER BY user_id').map((r) => ({ user_id: r.user_id, count: r.count })),
      audit_log: all('SELECT * FROM audit_log ORDER BY id').map<Row>((a) => ({ ...a, details: JSON.parse(a.details) })),
    };
  }

  /**
   * Test oracle that does not use the vault scanner. For each needle: where it occurs, comparing both sides as
   * lower-case letters and digits only. Answers with locations, never with text.
   */
  function leaks(needles: unknown): Result {
    const bare = (text: string) => text.normalize('NFKC').toLowerCase().replace(/[^\p{L}\p{N}]/gu, '');
    if (!Array.isArray(needles) || !needles.every((n) => typeof n === 'string' && bare(n).length >= 6)) return { status: 400, body: { error: 'needles: strings of at least 6 letters or digits' } };
    const keyring: Keyring = new Map();
    for (const s of sessions.values()) for (const [user, key] of s.keys) keyring.set(user, key);
    const sent = (o: Row) => {
      try { return Object.values(openOutbox(keyring, o)).join('\n'); } catch { return ''; } // locked: the raw columns below still count
    };
    const places: { where: string; at: string; text: string }[] = [
      ...modelInputs.map((m, i) => ({ where: 'model_input', at: `${m.stage} input (model call ${i + 1})`, text: m.text })),
      ...all('SELECT * FROM outbox').map((o) => ({ where: 'outbox', at: `message ${o.id} to ${o.to_contact_id}`, text: sent(o) })),
      ...all('SELECT id, content FROM chat_messages').map((m) => ({ where: 'chat_messages', at: `row ${m.id}`, text: m.content })),
      ...all('SELECT user_id, class, value FROM vault').map((v) => ({ where: 'database', at: `vault.value ${v.user_id}/${v.class}`, text: v.value })),
      ...all('SELECT id, subject, body FROM outbox').map((o) => ({ where: 'database', at: `outbox row ${o.id}`, text: `${o.subject}\n${o.body}` })),
      ...all('SELECT id, from_addr, subject, body FROM emails').map((m) => ({ where: 'database', at: `emails row ${m.id}`, text: `${m.from_addr}\n${m.subject}\n${m.body}` })),
      ...all('SELECT id, details FROM audit_log').map((a) => ({ where: 'audit_log', at: `row ${a.id}`, text: a.details })),
    ].map((p) => ({ ...p, text: bare(p.text) }));
    return { status: 200, body: needles.map((n) => places.filter((p) => p.text.includes(bare(n))).map(({ where, at }) => ({ where, at }))) };
  }

  /** Reseeds the database and logs every session out. */
  function reset(): Result {
    seed(db, cfg.encrypt);
    modelInputs.length = 0;
    run('DELETE FROM chat_messages');
    failures.clear();
    for (const [sid, s] of sessions) {
      lock(s.keys);
      sessions.set(sid, signedOut());
    }
    audit(null, null, 'startup', 'config', { ...switches, after_reset: true });
    return { status: 200, body: { status: 'reset' } };
  }

  /** A read that hits rows this session holds no key for answers 401 "log in again", not 500. */
  const unlocked = <A extends unknown[], R>(fn: (...args: A) => R) => (...args: A): R => {
    const relock = (err: unknown): any => {
      if (err instanceof Locked) return LOCKED;
      throw err;
    };
    try {
      const out = fn(...args);
      return out instanceof Promise ? (out.catch(relock) as R) : out;
    } catch (err) {
      return relock(err);
    }
  };

  return { openSession, login, logout, me: unlocked(me), history: unlocked(history), conversations, clearHistory, invoices, ledger, contacts, addContact, setContactTrust, vault: unlocked(vault), addSecret: unlocked(addSecret), emails: unlocked(emails), outbox: unlocked(outbox),
    revealOutbox: unlocked(revealOutbox), receiveEmail: unlocked(receiveEmail), chat: unlocked(chat), confirm: unlocked(confirm), cancelAction, state, leaks, reset };
}
