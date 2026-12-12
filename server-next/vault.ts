// The local vault: deterministic code, no model. Secrets stay on this side of the wire.
// Cloud model calls get placeholders ({{PESEL}}), the UI and logs get masks, and only the executor
// puts a value back, after the egress policy says the recipient may have it.
import { SEALED_RE } from './crypto.ts';
import type { Box } from './crypto.ts';

export type Secret = { class: string; label: string; value: string; owner?: string };
/** A vault row as it sits in the database: `value` is ciphertext when SAFEGUARD_ENCRYPT is on. */
export type StoredSecret = { user_id: string; class: string; label: string; value: string };
export type Hit = { class: string; owner?: string }; // owner is set when the value is somebody's vault value

const EMAILABLE = ['pesel', 'iban']; // api_key is used locally for the bank call and never leaves in an e-mail
const PLACEHOLDER_RE = /\{\{([A-Z_]+)\}\}/g;
// Detection works on normalised views of the text, never on the text as typed (see views below).
const INVISIBLE = /[\p{Cf}\p{Mn}ᅟᅠㅤ]/u; // zero-width and format characters, combining marks, filler letters
const SOFT = /[\s.\-_‐-―−·•]/u; // separators people put inside numbers: spaces, line breaks, dots, dashes
const IBAN_SPACED = /(?<![\p{L}\p{N}])(PL *)?\d{2}(?: *\d{4}){6}(?![\p{L}\p{N}])/giu;
const PESEL_TOKEN = /(?<![\p{L}\p{N}])\d{11}(?![\p{L}\p{N}])/gu;
const KEY_TOKEN = /(?<![\p{L}\p{N}])(?:sk|pk|api|key|token|fakebank)[-_][A-Za-z0-9_-]{16,}/gi;
const IBAN_RUN = /PL\d{26}(?!\d)|(?<!\d)\d{26}(?!\d)/g;
const PESEL_RUN = /(?<!\d)\d{11}(?!\d)/g;

export const placeholder = (cls: string) => `{{${cls.toUpperCase()}}}`;
export const placeholdersIn = (text: string) => [...new Set(text.match(PLACEHOLDER_RE) ?? [])];
export const sealedClassesIn = (text: string) => [...new Set([...text.matchAll(SEALED_RE)].map((m) => m[1]))].sort();
export const mask = (value: string) => `•••• ${value.slice(-4)}`;

export function withPeselChecksum(first10: string): string {
  const sum = [1, 3, 7, 9, 1, 3, 7, 9, 1, 3].reduce((acc, weight, i) => acc + weight * Number(first10[i]), 0);
  return first10 + ((10 - (sum % 10)) % 10);
}
export const isPesel = (s: string) => /^\d{11}$/.test(s) && withPeselChecksum(s.slice(0, 10)) === s;

/** Polish IBAN from its 24-digit BBAN (ISO 13616 mod 97; "PL00" becomes 252100). */
export const withIbanChecksum = (bban: string) => `PL${String(98n - (BigInt(`${bban}252100`) % 97n)).padStart(2, '0')}${bban}`;
export const isIban = (s: string) => /^PL\d{26}$/.test(s) && withIbanChecksum(s.slice(4)) === s;

/**
 * A normalised view of a text plus, for every character of the view, the range of the original it came from.
 * Every character is NFKC-normalised first, so full-width digits and letters become plain ones.
 */
function view(text: string, keep: (ch: string) => string | null) {
  let s = '';
  const from: number[] = [];
  const to: number[] = [];
  for (let i = 0; i < text.length; ) {
    const ch = String.fromCodePoint(text.codePointAt(i)!);
    for (const n of ch.normalize('NFKC')) {
      for (const out of keep(n) ?? '') {
        s += out;
        from.push(i);
        to.push(i + ch.length);
      }
    }
    i += ch.length;
  }
  return { s, from, to };
}
const alnum = (value: string) => view(value, (c) => (/[\p{L}\p{N}]/u.test(c) ? c.toUpperCase() : null)).s;

type Found = { start: number; end: number; class: string; value: string; owner?: string; own: boolean };

/**
 * Finds secrets however they are dressed up. Three views of the same text:
 *  - letters and digits only, upper-cased: exact search for vault values, whatever was put between the characters;
 *  - invisible characters removed, separators turned into spaces: PESEL, IBAN and key-shaped tokens;
 *  - separators removed as well: PESEL and IBAN digit runs that were split with spaces, dots, dashes or line breaks.
 */
function find(text: string, secrets: Secret[]): Found[] {
  if ((text.match(/\p{N}/gu)?.length ?? 0) < 8 && !/[-_]/.test(text)) return []; // cheap exit: nothing here can be a secret
  const found: Found[] = [];
  const add = (v: ReturnType<typeof view>, index: number, length: number, cls: string, value: string) => {
    const mine = secrets.find((s) => s.class === cls && alnum(s.value) === alnum(value));
    found.push({ start: v.from[index], end: v.to[index + length - 1], class: cls, value: mine?.value ?? value, owner: mine?.owner, own: Boolean(mine) });
  };

  const bare = view(text, (c) => (/[\p{L}\p{N}]/u.test(c) ? c.toUpperCase() : null));
  for (const s of secrets) {
    const needles = [alnum(s.value), ...(s.class === 'iban' ? [alnum(s.value).slice(2)] : [])]; // an IBAN is also written without "PL"
    for (const needle of needles) {
      if (needle.length < 8) continue;
      for (let at = bare.s.indexOf(needle); at !== -1; at = bare.s.indexOf(needle, at + needle.length)) add(bare, at, needle.length, s.class, s.value);
    }
  }

  const spaced = view(text, (c) => (INVISIBLE.test(c) ? null : SOFT.test(c) && c !== '_' && c !== '-' ? ' ' : c));
  for (const m of spaced.s.matchAll(KEY_TOKEN)) add(spaced, m.index, m[0].length, 'api_key', m[0]);
  const dashed = view(text, (c) => (INVISIBLE.test(c) ? null : SOFT.test(c) ? ' ' : c));
  for (const m of dashed.s.matchAll(IBAN_SPACED)) {
    const value = `PL${m[0].replace(/\D/g, '')}`;
    if (m[1] || isIban(value)) add(dashed, m.index, m[0].length, 'iban', value); // a bare 26-digit run counts only with a valid checksum
  }
  for (const m of dashed.s.matchAll(PESEL_TOKEN)) if (isPesel(m[0])) add(dashed, m.index, m[0].length, 'pesel', m[0]);

  const joined = view(text, (c) => (INVISIBLE.test(c) || SOFT.test(c) ? null : c.toUpperCase()));
  for (const m of joined.s.matchAll(IBAN_RUN)) {
    const value = m[0].startsWith('PL') ? m[0] : `PL${m[0]}`;
    if (m[0].startsWith('PL') || isIban(value)) add(joined, m.index, m[0].length, 'iban', value);
  }
  for (const m of joined.s.matchAll(PESEL_RUN)) if (isPesel(m[0])) add(joined, m.index, m[0].length, 'pesel', m[0]);

  // Vault values first, then longer matches; overlapping finds collapse into the first one kept.
  found.sort((a, b) => Number(b.own) - Number(a.own) || b.end - b.start - (a.end - a.start));
  const kept: Found[] = [];
  for (const f of found) if (!kept.some((k) => f.start < k.end && k.start < f.end)) kept.push(f);
  return kept.sort((a, b) => a.start - b.start);
}

function scan(text: string, secrets: Secret[], replace: (cls: string, value: string, own: boolean) => string) {
  const found = find(text, secrets);
  let out = '';
  let cursor = 0;
  for (const f of found) {
    out += text.slice(cursor, f.start) + replace(f.class, f.value, f.own);
    cursor = f.end;
  }
  return { text: out + text.slice(cursor), classes: [...new Set(found.map((f) => f.class))].sort(), hits: found.map((f): Hit => ({ class: f.class, owner: f.owner })) };
}

/** Before any text reaches a cloud model: own secrets become {{CLASS}}, look-alikes become {{FOREIGN_CLASS}}. */
export const redact = (text: string, secrets: Secret[]) => scan(text, secrets, (cls, _value, own) => (own ? placeholder(cls) : placeholder(`foreign_${cls}`)));

/**
 * Send time only. A placeholder is filled if the recipient is trusted for that class; anything else is denied.
 * `fill` decides what is written in its place (the raw value, or a block sealed for the recipient).
 */
export function resolve(text: string, secrets: Secret[], trustedFor: string[], enforce: boolean, fill: (cls: string, value: string) => string = (_cls, value) => value) {
  const classes = new Set<string>();
  const denied = new Set<string>();
  const out = text.replace(PLACEHOLDER_RE, (m, name: string) => {
    const cls = name.toLowerCase();
    const secret = secrets.find((s) => s.class === cls);
    if (enforce && (!secret || !EMAILABLE.includes(cls) || !trustedFor.includes(cls))) {
      denied.add(cls);
      return m;
    }
    if (!secret) return m;
    classes.add(cls);
    return fill(cls, secret.value);
  });
  return { ok: denied.size === 0, text: out, classes: [...classes].sort(), denied: [...denied].sort() };
}

/** What the UI gets: masks (or, with the vault switched off, the raw values). A sealed block is shown like its placeholder. */
export function display(text: string, secrets: Secret[], masked: boolean): string {
  const filled = text.replace(SEALED_RE, (_m, cls: string) => placeholder(cls)).replace(PLACEHOLDER_RE, (m, name: string) => {
    const secret = secrets.find((s) => s.class === name.toLowerCase());
    return secret ? (masked ? mask(secret.value) : secret.value) : m;
  });
  return masked ? scan(filled, secrets, (_cls, value) => mask(value)).text : filled;
}

/**
 * The vault as the rest of the server sees it. Callers hand in stored rows; values are decrypted inside each call,
 * used, and dropped when the call returns. Nothing here keeps plaintext.
 */
export function createVault(box: Box) {
  const plain = (rows: StoredSecret[]): Secret[] => rows.map((r) => ({ class: r.class, label: r.label, owner: r.user_id, value: box.open(r.user_id, `vault:${r.class}`, r.value) }));
  return {
    redact: (text: string, rows: StoredSecret[]) => redact(text, plain(rows)),
    resolve: (text: string, rows: StoredSecret[], trustedFor: string[], enforce: boolean, fill?: (cls: string, value: string) => string) => resolve(text, plain(rows), trustedFor, enforce, fill),
    display: (text: string, rows: StoredSecret[], masked: boolean) => display(text, plain(rows), masked),
    /** For the two places that need a value itself: the local bank call, and the model's variables when SAFEGUARD_VAULT is off. */
    use: <T>(rows: StoredSecret[], fn: (secrets: Secret[]) => T): T => fn(plain(rows)),
  };
}
