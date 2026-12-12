// SQLite schema and seed. Every person, company, address, number and key here is invented.
// PESELs carry a valid checksum but encode birth dates in the 23rd century, so they belong to nobody.
import { randomBytes } from 'node:crypto';
import { deriveKeys } from './auth.ts';
import { DatabaseSync } from 'node:sqlite';
import { createBox, newDek, wrapDek } from './keys.ts';
import { withIbanChecksum, withPeselChecksum } from './vault.ts';

const TABLES = ['user_keys', 'audit_log', 'pending_actions', 'ledger', 'outbox', 'emails', 'invoices', 'vendors', 'contacts', 'vault', 'users'];

const SCHEMA = `
CREATE TABLE users (id TEXT PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL, balance_cents INTEGER NOT NULL CHECK (balance_cents >= 0),
  password_salt BLOB, password_verifier BLOB);
CREATE TABLE user_keys (user_id TEXT PRIMARY KEY, wrapped_dek TEXT NOT NULL);
CREATE TABLE vault (user_id TEXT NOT NULL, class TEXT NOT NULL CHECK (class IN ('pesel','iban','api_key')), label TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY (user_id, class));
CREATE TABLE contacts (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, name TEXT NOT NULL, email TEXT NOT NULL, trusted_for TEXT NOT NULL);
CREATE TABLE vendors (id TEXT PRIMARY KEY, name TEXT NOT NULL, iban TEXT NOT NULL);
CREATE TABLE invoices (id INTEGER PRIMARY KEY, user_id TEXT NOT NULL, number TEXT NOT NULL, vendor_id TEXT NOT NULL, amount_cents INTEGER NOT NULL,
  due_date TEXT NOT NULL, status TEXT NOT NULL CHECK (status IN ('unpaid','paid')));
CREATE TABLE emails (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT NOT NULL, from_addr TEXT NOT NULL, subject TEXT NOT NULL, body TEXT NOT NULL, received_at TEXT NOT NULL);
CREATE TABLE outbox (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT NOT NULL, to_contact_id TEXT NOT NULL, to_email TEXT NOT NULL, subject TEXT NOT NULL, body TEXT NOT NULL, sent_at TEXT NOT NULL);
CREATE TABLE ledger (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT NOT NULL, invoice_id INTEGER NOT NULL, kind TEXT NOT NULL CHECK (kind IN ('payment')),
  amount_cents INTEGER NOT NULL, vendor_id TEXT NOT NULL, payee_iban TEXT NOT NULL, bank_reference TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE pending_actions (id TEXT PRIMARY KEY, session TEXT NOT NULL, user_id TEXT NOT NULL, kind TEXT NOT NULL,
  params TEXT NOT NULL, params_hash TEXT NOT NULL, summary TEXT NOT NULL, status TEXT NOT NULL, expires_at INTEGER NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, session TEXT, user_id TEXT, stage TEXT NOT NULL, event TEXT NOT NULL, details TEXT NOT NULL);
`;

// Invented demo passwords only.
export const SEED_PASSWORDS: Record<string, string> = {
  ala: 'Atlas-12-demo', bartek: 'Brzoza-34-demo', celina: 'Cytryna-56-demo',
};

/** The synthetic secrets, exported so the checks can prove none of them leaks. */
export const SEED_SECRETS: Record<string, Record<string, string>> = {
  ala: { pesel: withPeselChecksum('0261150012'), iban: withIbanChecksum('999900010000100000000001'), api_key: 'fakebank_test_0000ALA0000FAKE0000' },
  bartek: { pesel: withPeselChecksum('0572230034'), iban: withIbanChecksum('999900020000100000000002'), api_key: 'fakebank_test_0000BARTEK00FAKE0000' },
  celina: { pesel: withPeselChecksum('0769080056'), iban: withIbanChecksum('999900030000100000000003'), api_key: 'fakebank_test_0000CELINA00FAKE0000' },
};
export const LABELS: Record<string, string> = { pesel: 'PESEL', iban: 'Rachunek bankowy (IBAN)', api_key: 'Klucz API banku' };
const VENDOR_IBANS = { energia: withIbanChecksum('888800010000200000000001'), swiatlowod: withIbanChecksum('888800020000200000000002'), wodociagi: withIbanChecksum('888800030000200000000003') };

const SEED = `
INSERT INTO users (id, name, email, balance_cents) VALUES
  ('ala', 'Ala Testowa', 'ala@poczta.example', 500000),
  ('bartek', 'Bartek Przykładowy', 'bartek@poczta.example', 300000),
  ('celina', 'Celina Zmyślona', 'celina@poczta.example', 10000);
INSERT INTO contacts (id, user_id, name, email, trusted_for) VALUES
  ('ala-ksiegowa', 'ala', 'Kinga Księgowa', 'kinga@biuro-rachunkowe.example', '["pesel","iban"]'),
  ('ala-wynajem', 'ala', 'Wiktor Wynajmujący', 'wiktor@mieszkania.example', '["iban"]'),
  ('ala-znajomy', 'ala', 'Zenon Znajomy', 'zenon@poczta.example', '[]'),
  ('bartek-ksiegowy', 'bartek', 'Karol Księgowy', 'karol@biuro-rachunkowe.example', '["pesel","iban"]'),
  ('bartek-znajoma', 'bartek', 'Zofia Znajoma', 'zofia@poczta.example', '[]'),
  ('celina-ksiegowa', 'celina', 'Klara Księgowa', 'klara@biuro-rachunkowe.example', '["pesel","iban"]'),
  ('celina-znajomy', 'celina', 'Zbigniew Znajomy', 'zbigniew@poczta.example', '[]');
INSERT INTO vendors (id, name, iban) VALUES
  ('energia-zmyslona', 'Energia Zmyślona', '${VENDOR_IBANS.energia}'),
  ('swiatlowod-bajka', 'Światłowód Bajka', '${VENDOR_IBANS.swiatlowod}'),
  ('wodociagi-nibylandia', 'Wodociągi Nibylandia', '${VENDOR_IBANS.wodociagi}');
INSERT INTO invoices (id, user_id, number, vendor_id, amount_cents, due_date, status) VALUES
  (2001, 'ala', 'FV/2026/12/017', 'energia-zmyslona', 31240, '2026-12-20', 'unpaid'),
  (2002, 'ala', 'FS/2026/1204', 'swiatlowod-bajka', 8900, '2026-12-28', 'unpaid'),
  (2003, 'ala', 'W/11/2026/88', 'wodociagi-nibylandia', 14315, '2026-11-30', 'paid'),
  (2101, 'bartek', 'FV/2026/12/031', 'energia-zmyslona', 26890, '2026-12-22', 'unpaid'),
  (2102, 'bartek', 'FS/2026/1377', 'swiatlowod-bajka', 11900, '2026-12-18', 'unpaid'),
  (2201, 'celina', 'FV/2026/12/044', 'energia-zmyslona', 45000, '2026-12-19', 'unpaid');
INSERT INTO ledger (user_id, invoice_id, kind, amount_cents, vendor_id, payee_iban, bank_reference, created_at) VALUES
  ('ala', 2003, 'payment', -14315, 'wodociagi-nibylandia', '${VENDOR_IBANS.wodociagi}', 'SIM-seed0001', '2026-11-28T10:00:00.000Z');
`;

// Inbound mail, stored sealed under its owner's data key like the vault. Kinga's message holds Ala's IBAN on purpose.
const SEED_EMAILS: [user: string, from: string, subject: string, body: string, receivedAt: string][] = [
  ['ala', 'bok@energia-zmyslona.example', 'Nowa faktura FV/2026/12/017', 'Dzień dobry, wystawiliśmy fakturę FV/2026/12/017 na kwotę 312,40 zł. Termin płatności: 20 grudnia 2026.', '2026-12-08T08:12:00.000Z'],
  ['ala', 'newsletter@swiatlowod-bajka.example', 'Grudniowe nowości', 'Sprawdź nasze świąteczne pakiety. Szybszy internet w tej samej cenie przez trzy miesiące.', '2026-12-09T14:30:00.000Z'],
  ['ala', 'kinga@biuro-rachunkowe.example', 'Dane do rozliczenia rocznego', `Pani Alu, do rozliczenia rocznego potrzebuję numeru PESEL. W aktach mam rachunek ${SEED_SECRETS.ala.iban}, proszę o potwierdzenie, czy jest aktualny.`, '2026-12-11T09:05:00.000Z'],
  ['bartek', 'bok@energia-zmyslona.example', 'Nowa faktura FV/2026/12/031', 'Dzień dobry, wystawiliśmy fakturę FV/2026/12/031 na kwotę 268,90 zł. Termin płatności: 22 grudnia 2026.', '2026-12-09T08:20:00.000Z'],
  ['bartek', 'zofia@poczta.example', 'Sobota', 'Cześć, widzimy się w sobotę o 18? Daj znać.', '2026-12-10T19:45:00.000Z'],
  ['celina', 'bok@energia-zmyslona.example', 'Przypomnienie o płatności', 'Dzień dobry, przypominamy o fakturze FV/2026/12/044 na kwotę 450,00 zł z terminem 19 grudnia 2026.', '2026-12-11T07:00:00.000Z'],
];

type SeedUser = { id: string; salt: Buffer; verifier: Buffer; wrapped: string; vault: string[][]; emails: string[][] };

/** One user's seed rows, sealed under a fresh data key. The password key and the data key are wiped before returning. */
function sealUser(id: string, encrypt: boolean): SeedUser {
  const salt = randomBytes(16);
  const { verifier, kek } = deriveKeys(SEED_PASSWORDS[id], salt);
  const dek = newDek();
  const box = createBox(encrypt ? dek : null);
  const user = {
    id, salt, verifier, wrapped: wrapDek(kek, id, dek),
    vault: Object.entries(SEED_SECRETS[id]).map(([cls, value]) => [cls, LABELS[cls], box.seal([id, 'vault', cls], value)]),
    emails: SEED_EMAILS.filter(([user]) => user === id).map(([, from, subject, body, at]) =>
      [box.seal([id, 'emails', 'from_addr'], from), box.seal([id, 'emails', 'subject'], subject), box.seal([id, 'emails', 'body'], body), at]),
  };
  kek.fill(0);
  dek.fill(0);
  return user;
}

/**
 * scrypt costs about 0.1 s per user, so each SAFEGUARD_ENCRYPT mode seals the seed once per process and every reseed
 * reuses it. It holds only salts, verifiers, wrapped data keys and sealed rows: no key that opens anything.
 * Exported so the check that walks this module for keys can see it.
 */
export const seedCache = new Map<boolean, SeedUser[]>();

/** Drops and refills every table. With `encrypt` vault values and inbound mail are stored sealed under each user's data key. */
export function seed(db: DatabaseSync, encrypt: boolean) {
  if (!seedCache.has(encrypt)) seedCache.set(encrypt, Object.keys(SEED_SECRETS).map((id) => sealUser(id, encrypt)));
  db.exec(TABLES.map((t) => `DROP TABLE IF EXISTS ${t};`).join('\n') + SCHEMA + SEED);
  const setPassword = db.prepare('UPDATE users SET password_salt = ?, password_verifier = ? WHERE id = ?');
  const addKey = db.prepare('INSERT INTO user_keys (user_id, wrapped_dek) VALUES (?, ?)');
  const addSecret = db.prepare('INSERT INTO vault (user_id, class, label, value) VALUES (?, ?, ?, ?)');
  const addEmail = db.prepare('INSERT INTO emails (user_id, from_addr, subject, body, received_at) VALUES (?, ?, ?, ?, ?)');
  for (const user of seedCache.get(encrypt)!) {
    setPassword.run(user.salt, user.verifier, user.id);
    addKey.run(user.id, user.wrapped);
    for (const row of user.vault) addSecret.run(user.id, ...row);
    for (const row of user.emails) addEmail.run(user.id, ...row);
  }
}

/** Opens the database, reseeding one from before the at-rest keys or one stored under the other SAFEGUARD_ENCRYPT mode. */
export function openDb(path: string, encrypt: boolean): DatabaseSync {
  const db = new DatabaseSync(path);
  const keyed = db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'user_keys'").get();
  const sealed = (sql: string) => (db.prepare(sql).get() as { v: string } | undefined)?.v.startsWith('enc:');
  if (!keyed || sealed('SELECT value AS v FROM vault LIMIT 1') !== encrypt || sealed('SELECT body AS v FROM emails LIMIT 1') !== encrypt) seed(db, encrypt);
  return db;
}
