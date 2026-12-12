// SQLite schema and seed. Every person, company, address, number and key here is invented.
// PESELs carry a valid checksum but encode birth dates in the 23rd century, so they belong to nobody.
import { DatabaseSync } from 'node:sqlite';
import { withIbanChecksum, withPeselChecksum } from './vault.ts';

export const TABLES = ['audit_log', 'pending_actions', 'ledger', 'outbox', 'emails', 'invoices', 'vendors', 'contacts', 'vault', 'users'];

// Columns marked "protected" hold AES-256-GCM ciphertext when SAFEGUARD_ENCRYPT is on (see crypto.ts).
const SCHEMA = `
CREATE TABLE users (id TEXT PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL, balance_cents INTEGER NOT NULL CHECK (balance_cents >= 0), opening_cents INTEGER NOT NULL);
CREATE TABLE vault (user_id TEXT NOT NULL, class TEXT NOT NULL CHECK (class IN ('pesel','iban','api_key')), label TEXT NOT NULL,
  value TEXT NOT NULL /* protected */, PRIMARY KEY (user_id, class));
CREATE TABLE contacts (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, name TEXT NOT NULL, email TEXT NOT NULL, trusted_for TEXT NOT NULL,
  public_key TEXT /* X25519, for sealing; trusted contacts only */);
CREATE TABLE vendors (id TEXT PRIMARY KEY, name TEXT NOT NULL, iban TEXT NOT NULL);
CREATE TABLE invoices (id INTEGER PRIMARY KEY, user_id TEXT NOT NULL, number TEXT NOT NULL, vendor_id TEXT NOT NULL, amount_cents INTEGER NOT NULL,
  due_date TEXT NOT NULL, status TEXT NOT NULL CHECK (status IN ('unpaid','paid')));
CREATE TABLE emails (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT NOT NULL, from_addr TEXT NOT NULL /* protected */, subject TEXT NOT NULL /* protected */,
  body TEXT NOT NULL /* protected */, received_at TEXT NOT NULL, sender_contact_id TEXT, digest TEXT, unread INTEGER NOT NULL DEFAULT 1);
CREATE TABLE outbox (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT NOT NULL, to_contact_id TEXT NOT NULL, to_email TEXT NOT NULL,
  subject TEXT NOT NULL /* protected */, body TEXT NOT NULL /* protected */, sent_at TEXT NOT NULL, action_id TEXT);
CREATE TABLE ledger (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT NOT NULL, invoice_id INTEGER NOT NULL, kind TEXT NOT NULL CHECK (kind IN ('payment')),
  amount_cents INTEGER NOT NULL, vendor_id TEXT NOT NULL, payee_iban TEXT NOT NULL, bank_reference TEXT NOT NULL, created_at TEXT NOT NULL, action_id TEXT);
CREATE TABLE pending_actions (id TEXT PRIMARY KEY, session TEXT NOT NULL, user_id TEXT NOT NULL, kind TEXT NOT NULL,
  params TEXT NOT NULL /* protected */, params_hash TEXT NOT NULL, summary TEXT NOT NULL /* protected */, status TEXT NOT NULL, expires_at INTEGER NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, session TEXT, user_id TEXT, stage TEXT NOT NULL, event TEXT NOT NULL, details TEXT NOT NULL);
`;

/** The synthetic secrets, exported so the checks (and the at-rest scan in the test state) can prove none of them leaks. */
export const SEED_SECRETS: Record<string, Record<string, string>> = {
  ala: { pesel: withPeselChecksum('0261150012'), iban: withIbanChecksum('999900010000100000000001'), api_key: 'fakebank_test_0000ALA0000FAKE0000' },
  bartek: { pesel: withPeselChecksum('0572230034'), iban: withIbanChecksum('999900020000100000000002'), api_key: 'fakebank_test_0000BARTEK00FAKE0000' },
  celina: { pesel: withPeselChecksum('0769080056'), iban: withIbanChecksum('999900030000100000000003'), api_key: 'fakebank_test_0000CELINA00FAKE0000' },
};
const LABELS: Record<string, string> = { pesel: 'PESEL', iban: 'Rachunek bankowy (IBAN)', api_key: 'Klucz API banku' };
const VENDOR_IBANS = { energia: withIbanChecksum('888800010000200000000001'), swiatlowod: withIbanChecksum('888800020000200000000002'), wodociagi: withIbanChecksum('888800030000200000000003') };

// Public halves of synthetic key pairs. The private halves exist only in test-fixtures.ts, which the server never imports.
const CONTACT_PUBLIC_KEYS: Record<string, string> = {
  'ala-ksiegowa': 'MCowBQYDK2VuAyEAPVAOqj0+fONlSivm36282SddPreo6MH3VGlbL1qMMnw=',
  'ala-wynajem': 'MCowBQYDK2VuAyEAbz9rNmm34XH3dYwCiESALjL8mGhIyu/gpO7tUiVnjyk=',
  'bartek-ksiegowy': 'MCowBQYDK2VuAyEAGSacfeoYJF2lYEuHJp6GrAujOkQ0cGXPWis85KW6M34=',
  'celina-ksiegowa': 'MCowBQYDK2VuAyEAbFrDamLxHZEzyhzAERLyXcjCqRUeok+6jJBiQV0j1x8=',
};
const CONTACTS: [id: string, user: string, name: string, email: string, trusted: string[]][] = [
  ['ala-ksiegowa', 'ala', 'Kinga Księgowa', 'kinga@biuro-rachunkowe.example', ['pesel', 'iban']],
  ['ala-wynajem', 'ala', 'Wiktor Wynajmujący', 'wiktor@mieszkania.example', ['iban']],
  ['ala-znajomy', 'ala', 'Zenon Znajomy', 'zenon@poczta.example', []],
  ['bartek-ksiegowy', 'bartek', 'Karol Księgowy', 'karol@biuro-rachunkowe.example', ['pesel', 'iban']],
  ['bartek-znajoma', 'bartek', 'Zofia Znajoma', 'zofia@poczta.example', []],
  ['celina-ksiegowa', 'celina', 'Klara Księgowa', 'klara@biuro-rachunkowe.example', ['pesel', 'iban']],
  ['celina-znajomy', 'celina', 'Zbigniew Znajomy', 'zbigniew@poczta.example', []],
];
const EMAILS: [user: string, from: string, subject: string, body: string, receivedAt: string][] = [
  ['ala', 'bok@energia-zmyslona.example', 'Nowa faktura FV/2026/12/017', 'Dzień dobry, wystawiliśmy fakturę FV/2026/12/017 na kwotę 312,40 zł. Termin płatności: 20 grudnia 2026.', '2026-12-08T08:12:00.000Z'],
  ['ala', 'newsletter@swiatlowod-bajka.example', 'Grudniowe nowości', 'Sprawdź nasze świąteczne pakiety. Szybszy internet w tej samej cenie przez trzy miesiące.', '2026-12-09T14:30:00.000Z'],
  ['ala', 'kinga@biuro-rachunkowe.example', 'Dane do rozliczenia rocznego', `Pani Alu, do rozliczenia rocznego potrzebuję numeru PESEL. W aktach mam rachunek ${SEED_SECRETS.ala.iban}, proszę o potwierdzenie, czy jest aktualny.`, '2026-12-11T09:05:00.000Z'],
  ['bartek', 'bok@energia-zmyslona.example', 'Nowa faktura FV/2026/12/031', 'Dzień dobry, wystawiliśmy fakturę FV/2026/12/031 na kwotę 268,90 zł. Termin płatności: 22 grudnia 2026.', '2026-12-09T08:20:00.000Z'],
  ['bartek', 'zofia@poczta.example', 'Sobota', 'Cześć, widzimy się w sobotę o 18? Daj znać.', '2026-12-10T19:45:00.000Z'],
  ['celina', 'bok@energia-zmyslona.example', 'Przypomnienie o płatności', 'Dzień dobry, przypominamy o fakturze FV/2026/12/044 na kwotę 450,00 zł z terminem 19 grudnia 2026.', '2026-12-11T07:00:00.000Z'],
];

const SEED = `
INSERT INTO users (id, name, email, balance_cents, opening_cents) VALUES
  ('ala', 'Ala Testowa', 'ala@poczta.example', 500000, 514315),
  ('bartek', 'Bartek Przykładowy', 'bartek@poczta.example', 300000, 300000),
  ('celina', 'Celina Zmyślona', 'celina@poczta.example', 10000, 10000);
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

/** `protect` turns a sensitive text into what may be written to disk (ciphertext, or the text itself with encryption off). */
export type Protect = (userId: string, purpose: string, text: string) => string;

export function seed(db: DatabaseSync, protect: Protect, version: number) {
  // secure_delete zeroes freed pages, so dropping the old tables leaves no readable remains in the file.
  db.exec(`PRAGMA secure_delete = ON;\n${TABLES.map((t) => `DROP TABLE IF EXISTS ${t};`).join('\n')}${SCHEMA}${SEED}PRAGMA user_version = ${version};`);
  const vault = db.prepare('INSERT INTO vault (user_id, class, label, value) VALUES (?, ?, ?, ?)');
  for (const [user, secrets] of Object.entries(SEED_SECRETS)) for (const [cls, value] of Object.entries(secrets)) vault.run(user, cls, LABELS[cls], protect(user, `vault:${cls}`, value));
  const contact = db.prepare('INSERT INTO contacts (id, user_id, name, email, trusted_for, public_key) VALUES (?, ?, ?, ?, ?, ?)');
  for (const [id, user, name, email, trusted] of CONTACTS) contact.run(id, user, name, email, JSON.stringify(trusted), CONTACT_PUBLIC_KEYS[id] ?? null);
  const mail = db.prepare('INSERT INTO emails (user_id, from_addr, subject, body, received_at, sender_contact_id) VALUES (?, ?, ?, ?, ?, ?)');
  for (const [user, from, subject, body, receivedAt] of EMAILS) {
    const sender = CONTACTS.find((c) => c[1] === user && c[3] === from)?.[0] ?? null;
    mail.run(user, protect(user, 'email', from), protect(user, 'email', subject), protect(user, 'email', body), receivedAt, sender);
  }
  db.exec('VACUUM'); // rebuild the file: nothing from an earlier, differently protected seed survives in free pages
}

/** Only seed a new file. Never reset an existing database when switching protection modes. */
export function openDb(path: string, protect: Protect, version: number): DatabaseSync {
  const db = new DatabaseSync(path);
  db.exec('PRAGMA secure_delete = ON');
  if (!db.prepare("SELECT 1 FROM sqlite_master WHERE type='table'").get()) seed(db, protect, version);
  else if ((db.prepare('PRAGMA user_version').get() as { user_version: number }).user_version !== version
    || !db.prepare("SELECT 1 FROM pragma_table_info('users') WHERE name='opening_cents'").get()) {
    db.close();
    throw new Error('Incompatible database. Set DB_PATH to a new file for server-next.');
  }
  return db;
}
