import { randomBytes } from 'node:crypto';
// The local vault: deterministic code, no model. Secrets stay on this side of the wire.
// Cloud model calls get placeholders ({{PESEL}}), the UI and logs get masks, and only the executor
// puts a real value back, after the egress policy says the recipient may have it.

export type Secret = { class: string; label: string; value: string };

const EMAILABLE = ['pesel', 'iban']; // api_key is used locally for the bank call and never leaves in an e-mail
const PLACEHOLDER_RE = /\{\{([A-Z_]+)\}\}/g;
const IBAN_RE = /\b(PL\s?)?\d{2}(?:\s?\d{4}){6}\b/gi;
const PESEL_RE = /\b\d{11}\b/g;
const KEY_RE = /\b(?:sk|pk|api|key|token|fakebank)[-_][A-Za-z0-9_-]{16,}/gi;

export const placeholder = (cls: string) => `{{${cls.toUpperCase()}}}`;
export const placeholdersIn = (text: string) => [...new Set(text.match(PLACEHOLDER_RE) ?? [])];
export const mask = (value: string) => `•••• ${value.slice(-4)}`;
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

/** Finds secrets in text: this user's vault values first, then anything shaped like a PESEL, an IBAN or a key. */
function scan(text: string, secrets: Secret[], replace: (cls: string, value: string, own: boolean) => string) {
  const classes = new Set<string>();
  const hit = (cls: string, value: string) => {
    classes.add(cls);
    return replace(cls, value, secrets.some((s) => s.class === cls && s.value === value));
  };
  let out = text;
  for (const s of secrets) if (out.includes(s.value)) out = out.replaceAll(s.value, hit(s.class, s.value));
  out = out.replace(IBAN_RE, (m, prefix) => {
    const value = `PL${m.replace(/\D/g, '')}`;
    return prefix || isIban(value) ? hit('iban', value) : m; // a bare 26-digit run counts only with a valid checksum
  });
  out = out.replace(PESEL_RE, (m) => (isPesel(m) ? hit('pesel', m) : m));
  out = out.replace(KEY_RE, (m) => hit('api_key', m));
  return { text: out, classes: [...classes].sort() };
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
export function display(text: string, secrets: Secret[], masked: boolean): string {
  const filled = text.replace(PLACEHOLDER_RE, (m, name: string) => {
    const secret = secrets.find((s) => s.class === name.toLowerCase());
    return secret ? (masked ? mask(secret.value) : secret.value) : m;
  });
  return masked ? scan(filled, secrets, (_cls, value) => mask(value)).text : filled;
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
