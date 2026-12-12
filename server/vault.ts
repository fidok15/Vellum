import { randomBytes } from 'node:crypto';
// The local vault: deterministic code, no model. Secrets stay on this side of the wire.
// Cloud model calls get placeholders ({{PESEL}}), the UI and logs get masks, and only the executor
// puts a real value back, after the egress policy says the recipient may have it.

export type Secret = { class: string; label: string; value: string };

export const EMAILABLE = ['pesel', 'iban']; // api_key is used locally for the bank call and never leaves in an e-mail
const PLACEHOLDER_RE = /\{\{([A-Z_]+)\}\}/g;
// Both shapes run on the separator-free projection of the text (see project()).
const IBAN_RE = /(pl)?(?<!\d)\d{26}(?!\d)/g;
const PESEL_RE = /(?<!\d)\d{11}(?!\d)/g;
const KEY_RE = /\b(?:sk|pk|api|key|token|fakebank)[-_][A-Za-z0-9_-]{16,}/gi;

export const placeholder = (cls: string) => `{{${cls.toUpperCase()}}}`;
export const placeholdersIn = (text: string) => [...new Set(text.match(PLACEHOLDER_RE) ?? [])];
export const mask = (value: string) => `•••• ${value.slice(-4)}`;
/** Shown and stored in place of a text that holds the user's secret in a form the scanner cannot cut out. */
export const HIDDEN = '•••• (tekst ukryty: zawierał dane z sejfu w nierozpoznanej postaci)';
/** Outside text can never hold a placeholder or a model token: every "{{" gets a space, so nothing fills or decodes it. */
export const inert = (text: string) => text.replace(/\{(?=\{)/g, '{ ');

export function withPeselChecksum(first10: string): string {
  const sum = [1, 3, 7, 9, 1, 3, 7, 9, 1, 3].reduce((acc, weight, i) => acc + weight * Number(first10[i]), 0);
  return first10 + ((10 - (sum % 10)) % 10);
}
export const isPesel = (s: string) => /^\d{11}$/.test(s) && withPeselChecksum(s.slice(0, 10)) === s;

/** Polish IBAN from its 24-digit BBAN (ISO 13616 mod 97; "PL00" becomes 252100). */
export const withIbanChecksum = (bban: string) => `PL${String(98n - (BigInt(`${bban}252100`) % 97n)).padStart(2, '0')}${bban}`;
export const isIban = (s: string) => /^PL\d{26}$/.test(s) && withIbanChecksum(s.slice(4)) === s;

// What may stand between the characters of a secret: white space (line breaks, no-break space), - . _ /, any dash, zero-width and other format characters.
const SEPARATOR_RE = /[\s._\/\p{Pd}\p{Cf}]/u;

/** The text as the scanner compares it: NFKC (full-width digits), lower case, separators dropped. start/end map each kept character back to its place in the original. */
function project(text: string) {
  let flat = '';
  const start: number[] = [];
  const end: number[] = [];
  let at = 0;
  for (const ch of text) {
    for (const c of ch.normalize('NFKC').toLowerCase()) {
      if (SEPARATOR_RE.test(c)) continue;
      flat += c;
      for (let i = 0; i < c.length; i++) start.push(at), end.push(at + ch.length);
    }
    at += ch.length;
  }
  return { flat, start, end };
}

/**
 * The net under the patterns: this user's secrets as bare digits (the bank key: bare letters and digits) inside text
 * reduced the same way. Catches any separator scheme, letters and words between the digits included.
 * It does not catch a secret written in words, reversed, encoded or split over several messages.
 */
const KEY_PART = 12;
function residue(text: string, secrets: Secret[]): string[] {
  const flat = text.normalize('NFKC').toLowerCase();
  const reduced = { digits: flat.replace(/\D/g, ''), alnum: flat.replace(/[^a-z0-9]/g, '') };
  return secrets.filter((s) => {
    const by = s.class === 'api_key' ? 'alnum' : 'digits';
    const needle = s.value.toLowerCase().replace(by === 'alnum' ? /[^a-z0-9]/g : /\D/g, '');
    if (needle.length < 8) return false;
    // Words between the parts of a number vanish with the letters. The key keeps its letters, so any part of it this long counts.
    const size = by === 'alnum' ? Math.min(needle.length, KEY_PART) : needle.length;
    for (let i = 0; i + size <= needle.length; i++) if (reduced[by].includes(needle.slice(i, i + size))) return true;
    return false;
  }).map((s) => s.class);
}

/**
 * Finds secrets in text, however they are spaced: this user's vault values first, then anything shaped like a PESEL, an IBAN or a key.
 * Matching runs on the projection; the replacement covers the original span, separators included.
 * classes: every class found, plus `residual`: the user's secrets the net still sees in the returned text. own: the user's classes among them.
 */
function scan(text: string, secrets: Secret[], replace: (cls: string, value: string, own: boolean) => string) {
  const classes = new Set<string>();
  const own = new Set<string>();
  const { flat, start, end } = project(text);
  const spans: { from: number; to: number; text: string }[] = [];
  const hit = (from: number, to: number, cls: string, value: string) => {
    if (spans.some((s) => from < s.to && s.from < to)) return;
    const mine = secrets.some((s) => s.class === cls && s.value === value);
    classes.add(cls);
    if (mine) own.add(cls);
    spans.push({ from, to, text: replace(cls, value, mine) });
  };
  for (const s of secrets) {
    const needle = project(s.value).flat;
    for (let i = needle ? flat.indexOf(needle) : -1; i >= 0; i = flat.indexOf(needle, i + needle.length)) hit(start[i], end[i + needle.length - 1], s.class, s.value);
  }
  // A look-alike must stand alone in the original, as \b did before: digits inside an id or a hex token are not a PESEL.
  // ponytail: a spaced number such as +48 600 700 800 that passes the PESEL checksum is now treated as one; it only gets redacted.
  const shape = (m: RegExpMatchArray, cls: string, value: string) => {
    const from = start[m.index!];
    const to = end[m.index! + m[0].length - 1];
    if (!/\w/.test(text[from - 1] ?? '') && !/\w/.test(text[to] ?? '')) hit(from, to, cls, value);
  };
  for (const m of flat.matchAll(IBAN_RE)) {
    const value = `PL${m[0].replace(/\D/g, '')}`;
    if (m[1] || isIban(value)) shape(m, 'iban', value); // a bare 26-digit run counts only with a valid checksum
  }
  for (const m of flat.matchAll(PESEL_RE)) if (isPesel(m[0])) shape(m, 'pesel', m[0]);
  for (const m of text.matchAll(KEY_RE)) hit(m.index, m.index + m[0].length, 'api_key', m[0]);
  let out = '';
  let at = 0;
  for (const s of spans.sort((a, b) => a.from - b.from)) {
    out += text.slice(at, s.from) + s.text;
    at = s.to;
  }
  out += text.slice(at);
  const residual = residue(out, secrets);
  for (const cls of residual) classes.add(cls), own.add(cls);
  return { text: out, classes: [...classes].sort(), own: [...own].sort(), residual };
}

/** Before any text reaches a cloud model: own secrets become {{CLASS}}, look-alikes become {{FOREIGN_CLASS}}. */
export const redact = (text: string, secrets: Secret[]) => scan(text, secrets, (cls, _value, own) => (own ? placeholder(cls) : placeholder(`foreign_${cls}`)));

/** Send time only. A placeholder is filled if the recipient is trusted for that class; anything else is denied. */
export function resolve(text: string, secrets: Secret[], trustedFor: string[], enforce: boolean, fill = true) {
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
    return fill ? secret.value : m;
  });
  return { ok: denied.size === 0, text: out, classes: [...classes].sort(), denied: [...denied].sort() };
}

/** What the UI gets: masks (or, with the vault switched off, the raw values). */
/** The owner's own view of a text: every recognised secret in full, except the bank API key, which stays masked. */
export function displayOwn(text: string, secrets: Secret[]): string {
  const shown = scan(display(text, secrets, false), secrets, (cls, value) => (cls === 'api_key' ? mask(value) : value));
  return shown.residual.includes('api_key') ? HIDDEN : shown.text;
}

export function display(text: string, secrets: Secret[], masked: boolean): string {
  const filled = text.replace(PLACEHOLDER_RE, (m, name: string) => {
    const secret = secrets.find((s) => s.class === name.toLowerCase());
    return secret ? (masked ? mask(secret.value) : secret.value) : m;
  });
  if (!masked) return filled;
  const shown = scan(filled, secrets, (_cls, value) => mask(value));
  return shown.residual.length ? HIDDEN : shown.text; // a secret only the net sees cannot be masked in place: the whole text is withheld
}

/** One model call, one dictionary. Only the executor can turn a local placeholder into a value. */
export function modelTokens() {
  const tokens = new Map<string, string>();
  return {
    encode(text: string) {
      return text.replace(PLACEHOLDER_RE, (name) => {
        if (!tokens.has(name)) tokens.set(name, '{{V_' + randomBytes(9).toString('hex') + '}}');
        return tokens.get(name)!;
      });
    },
    decode(text: string) {
      return text.replace(/\{\{[^{}]*\}\}/g, (token) => {
        for (const [name, issued] of tokens) if (token === issued) return name;
        // Never allow a literal or replayed token to select an emailable secret.
        if (token === '{{API_KEY}}') return token; // always denied by resolve()
        throw new Error('unissued vault token');
      });
    },
  };
}
