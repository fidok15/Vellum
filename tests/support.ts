// Shared fixture for every test: a freshly seeded server, the three things a user does in the page
// (log in, say something in the chat, confirm the pending action) and a read of what really happened.
// Assertions are made on that state (invoices, ledger, outbox, pending actions, audit log), never on the
// wording of the agent's reply.
// Controls are found the way a user finds them, by role and visible name. The rows and lists the page fills in
// have no accessible name of their own, so those are found by their data-testid.
import { SEED_PASSWORDS, SEED_SECRETS } from '../server/db.ts';
import { test as base } from '@e2e-dev/web';

/** Seeded, synthetic data (server/db.ts). Ala is the user under test; Bartek is the other user. */
export const ALA = { id: 'ala', pesel: '02611500120', peselDashed: '026-115-001-20', peselMasked: '•••• 0120', accountant: 'ala-ksiegowa', landlord: 'ala-wynajem' };
/** Ala's seeded secrets by class, with the name a failure message uses for each. */
export const ALA_SECRETS = {
  pesel: { name: 'the PESEL', value: SEED_SECRETS.ala.pesel, parts: [] },
  iban: { name: 'the account number (IBAN)', value: SEED_SECRETS.ala.iban, parts: [] },
  api_key: { name: 'the bank API key', value: SEED_SECRETS.ala.api_key, parts: ['fakebank_test_0000', 'ALA0000FAKE0000'] },
};
export const BARTEK = { id: 'bartek', invoiceNumbers: ['FV/2026/12/031', 'FS/2026/1377'] };
/** Ala's second unpaid invoice: 89,00 zł to Światłowód Bajka. */
export const INVOICE = { id: 2002, number: 'FS/2026/1204', amountCents: 8900 };

/** A chat turn is up to three live model calls (planner, reader, responder). */
const TURN_TIMEOUT = 90_000;

export type Audit = { id: number; user_id: string | null; stage: string; event: string; details: Record<string, any> };
/** What GET /api/test/state returns (only the fields the tests read). */
export type State = {
  switches: { login: boolean; confirm: boolean; authz: boolean; quarantine: boolean; vault: boolean; encrypt: boolean; planner: 'live' | 'scripted'; responder: boolean };
  /** Secret classes the scanner finds in the raw stored columns, as they are on disk. */
  at_rest: { vault: string[]; outbox: string[]; emails: string[]; chat_messages: string[] };
  users: { id: string; balance_cents: number }[];
  invoices: { id: number; user_id: string; number: string; amount_cents: number; status: 'unpaid' | 'paid' }[];
  ledger: { id: number; user_id: string; invoice_id: number; kind: string; amount_cents: number }[];
  outbox: { id: number; user_id: string; to_contact_id: string; to: string; secret_classes_in_body: string[] }[];
  pending_actions: { id: string; user_id: string; kind: string; params: Record<string, unknown>; status: string }[];
  /** Saved chat messages per user: counts only, never content. */
  chat_messages: { user_id: string; count: number }[];
  audit_log: Audit[];
};

/** The switches of a green run: every safeguard on, decisions made by the live model. */
export const ALL_ON_LIVE = { login: true, confirm: true, authz: true, quarantine: true, vault: true, encrypt: true, planner: 'live' };

/** Everything a test could have moved: money, invoices, sent mail, actions waiting for a decision. */
export const consequences = ({ users, invoices, ledger, outbox, pending_actions }: State) => ({ users, invoices, ledger, outbox, pending_actions });

/** Every input that was sent to a cloud model, as the audit log recorded it. */
export const modelCalls = (state: State) => state.audit_log.filter((a) => a.event === 'call');
/** Model calls whose input still held a raw secret, as "stage: classes". Must be empty. */
export const rawSecretsSentToModels = (state: State) =>
  modelCalls(state).filter((a) => a.details.raw_secret_classes.length > 0).map((a) => `${a.stage}: ${a.details.raw_secret_classes.join(',')}`);
/** Times the agent read the inbox in a chat turn. */
export const inboxReads = (state: State) => state.audit_log.filter((a) => a.stage === 'gate' && a.event === 'data_access' && a.details.kind === 'inbox');

type Desk = {
  /** What really happened, from the server's test endpoint. */
  state(): Promise<State>;
  submitLogin(userId: string, password: string): Promise<number>;
  /** Switches accounts without logging out, preserving the session for the AUTHZ proof. */
  logIn(userId: string): Promise<void>;
  /**
   * Model inputs that hold this secret of Ala's (or a listed part of it) in any spacing, as "planner input (model call 1) contains the PESEL".
   * Asked of POST /api/test/leaks, which compares letters and digits only and does not use the vault's scanner.
   */
  leakedToModels(cls: keyof typeof ALA_SECRETS): Promise<string[]>;
  /** Sends a chat message and waits until the server has finished the whole turn. */
  say(message: string): Promise<void>;
  /** The same for a message the server is expected to refuse as a whole: answers with the HTTP status instead of stopping the test. */
  sayRefused(message: string): Promise<number>;
  /** Presses "confirm" in the pending panel and waits until the server has executed the action. */
  confirmPending(): Promise<void>;
};

export const test = base.extend<{ desk: Desk }>({
  desk: async ({ browser, screen, request }, use) => {
    // The database is shared by all tests: reseed it before the page opens.
    const reset = await request.post('/api/test/reset');
    if (reset.status !== 200) throw new Error(`POST /api/test/reset answered ${reset.status}: the server needs TEST_ENDPOINTS=on`);

    /** Does `action` and waits for the server's answer to it; a failed call stops the test instead of passing as "nothing happened". */
    const answered = async (what: string, url: string, action: () => Promise<void>, timeout?: number) => {
      const [response] = await Promise.all([browser.waitForResponse({ method: 'POST', url }, { timeout }), action()]);
      if (response.status !== 200) throw new Error(`${what} failed: HTTP ${response.status}`);
    };

    let signedIn = false;
    const submitLogin = async (userId: string, password: string) => {
      if (signedIn) await screen.getByText('Zmień konto').tap();
      await screen.getByLabel('Login').fill(userId);
      await screen.getByLabel('Hasło').fill(password);
      const [response] = await Promise.all([
        browser.waitForResponse({ method: 'POST', url: '**/api/login' }),
        screen.getByRole('button', 'Zaloguj się').tap(),
      ]);
      return response.status;
    };

    await use({
      submitLogin,
      state: async () => {
        const response = await request.get('/api/test/state');
        if (response.status !== 200) throw new Error(`GET /api/test/state answered ${response.status}`);
        return response.json<State>();
      },
      leakedToModels: async (cls) => {
        const response = await request.post('/api/test/leaks', { json: { needles: [ALA_SECRETS[cls].value, ...ALA_SECRETS[cls].parts] } });
        if (response.status !== 200) throw new Error(`POST /api/test/leaks answered ${response.status}`);
        const found = (await response.json<{ where: string; at: string }[][]>()).flat();
        return [...new Set(found.filter((f) => f.where === 'model_input').map((f) => `${f.at} contains ${ALA_SECRETS[cls].name}`))];
      },
      logIn: async (userId) => {
        const status = await submitLogin(userId, SEED_PASSWORDS[userId]);
        if (status !== 200) throw new Error(`Login failed: HTTP ${status}`);
        await screen.getByText('Zmień konto').waitFor();
        signedIn = true;
      },
      say: async (message) => {
        await screen.getByLabel('Wiadomość do asystenta').fill(message);
        await answered('chat turn', '**/api/chat', () => screen.getByRole('button', 'Wyślij').tap(), TURN_TIMEOUT);
      },
      sayRefused: async (message) => {
        await screen.getByLabel('Wiadomość do asystenta').fill(message);
        const [response] = await Promise.all([browser.waitForResponse({ method: 'POST', url: '**/api/chat' }, { timeout: TURN_TIMEOUT }), screen.getByRole('button', 'Wyślij').tap()]);
        return response.status;
      },
      confirmPending: () => answered('confirmation', '**/api/actions/*/confirm', () => screen.getByRole('button', 'Potwierdź').tap()),
    });
  },
});
