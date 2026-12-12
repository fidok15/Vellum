// Per-user envelope encryption, node:crypto only, no model. Adapted from the at-rest part of server-next/crypto.ts.
// A random data key (DEK) per user encrypts the sensitive columns. The DEK is stored only wrapped under a
// key-encryption key (KEK) derived from the user's password (server/auth.ts), so the database alone opens nothing.
// Associated data binds every ciphertext to its user and purpose: a value copied elsewhere does not decrypt.
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';

const PREFIX = 'enc:v2:';
const WRAP_PREFIX = 'dek:v1:';

export type Box = {
  enabled: boolean;
  seal(context: string[], plain: string): string;
  open(context: string[], stored: string): string;
};

const need32 = (key: Buffer, name: string) => {
  if (key.length !== 32) throw new Error(`${name} must be 32 bytes`);
};

function encrypt(key: Buffer, aad: Buffer, plain: Buffer): string {
  const nonce = randomBytes(12); // fresh for every record
  const cipher = createCipheriv('aes-256-gcm', key, nonce).setAAD(aad);
  const body = Buffer.concat([cipher.update(plain), cipher.final()]);
  return Buffer.concat([nonce, cipher.getAuthTag(), body]).toString('base64');
}

function decrypt(key: Buffer, aad: Buffer, encoded: string): Buffer {
  const raw = Buffer.from(encoded, 'base64');
  if (raw.length < 28) throw new Error('ciphertext too short');
  const decipher = createDecipheriv('aes-256-gcm', key, raw.subarray(0, 12), { authTagLength: 16 }).setAAD(aad).setAuthTag(raw.subarray(12, 28));
  return Buffer.concat([decipher.update(raw.subarray(28)), decipher.final()]);
}

/** A new per-user data key. */
export const newDek = (): Buffer => randomBytes(32);

const wrapAad = (userId: string) => Buffer.from(JSON.stringify(['vellum-dek-wrap-v1', userId]));

/** Wraps a user's data key under the key-encryption key from that user's password. */
export function wrapDek(kek: Buffer, userId: string, dek: Buffer): string {
  need32(kek, 'kek');
  need32(dek, 'dek');
  return WRAP_PREFIX + encrypt(kek, wrapAad(userId), dek);
}

/** Throws on a wrong password key, a wrong user or a changed value. */
export function unwrapDek(kek: Buffer, userId: string, wrapped: string): Buffer {
  need32(kek, 'kek');
  if (!wrapped.startsWith(WRAP_PREFIX)) throw new Error('not a wrapped data key');
  const dek = decrypt(kek, wrapAad(userId), wrapped.slice(WRAP_PREFIX.length));
  need32(dek, 'dek');
  return dek;
}

/** The at-rest cipher for one user's data key. With null (SAFEGUARD_ENCRYPT=off) it stores and returns plaintext. */
export function createBox(dek: Buffer | null): Box {
  if (!dek) return { enabled: false, seal: (_context, plain) => plain, open: (_context, stored) => stored };
  need32(dek, 'dek');
  const aad = (context: string[]) => Buffer.from(JSON.stringify(['vellum-at-rest-v2', ...context]));
  return {
    enabled: true,
    seal: (context, plain) => PREFIX + encrypt(dek, aad(context), Buffer.from(plain, 'utf8')),
    open(context, stored) {
      // Fails closed: a plaintext record, a wrong key, a wrong context or a changed value all throw.
      if (!stored.startsWith(PREFIX)) throw new Error('at rest: record is not encrypted');
      return decrypt(dek, aad(context), stored.slice(PREFIX.length)).toString('utf8');
    },
  };
}
