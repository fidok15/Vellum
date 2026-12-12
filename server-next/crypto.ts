// Encryption, node:crypto only. Two separate jobs:
//  1. At rest (SAFEGUARD_ENCRYPT): every sensitive column is AES-256-GCM ciphertext under a per-user key derived
//     from one master key. The associated data binds a record to its user and purpose, so a ciphertext copied to
//     another user or another class does not decrypt.
//  2. In transit to a person: a secret that legitimately leaves in an e-mail is sealed for the recipient's public
//     key (ephemeral X25519 + HKDF + AES-256-GCM). The application holds public keys only and cannot open a block.
import { createCipheriv, createDecipheriv, createPrivateKey, createPublicKey, diffieHellman, generateKeyPairSync, hkdfSync, randomBytes } from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';

const PREFIX = 'enc:v1:';
const X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');
export const SEALED_RE = /\[\[SEALED:([a-z_]+):([A-Za-z0-9+/=]+)\]\]/g;

export type Box = {
  enabled: boolean;
  seal(userId: string, purpose: string, plain: string): string;
  open(userId: string, purpose: string, stored: string): string;
};

/** The at-rest cipher. Without a master key (SAFEGUARD_ENCRYPT=off) it stores and returns plaintext. */
export function createBox(masterKey: Buffer | null): Box {
  if (!masterKey) return { enabled: false, seal: (_user, _purpose, plain) => plain, open: (_user, _purpose, stored) => stored };
  if (masterKey.length !== 32) throw new Error('master key must be 32 bytes');
  const keyFor = (userId: string) => Buffer.from(hkdfSync('sha256', masterKey, Buffer.alloc(0), `user-data-key:${userId}`, 32));
  const aad = (userId: string, purpose: string) => Buffer.from(`${userId}|${purpose}`);
  return {
    enabled: true,
    seal(userId, purpose, plain) {
      const nonce = randomBytes(12); // fresh for every record
      const cipher = createCipheriv('aes-256-gcm', keyFor(userId), nonce).setAAD(aad(userId, purpose));
      const body = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()]);
      return PREFIX + Buffer.concat([nonce, cipher.getAuthTag(), body]).toString('base64');
    },
    open(userId, purpose, stored) {
      // Fails closed: a plaintext record, a wrong key, a wrong user or a wrong purpose all throw.
      if (!stored.startsWith(PREFIX)) throw new Error('at rest: record is not encrypted');
      const raw = Buffer.from(stored.slice(PREFIX.length), 'base64');
      const decipher = createDecipheriv('aes-256-gcm', keyFor(userId), raw.subarray(0, 12)).setAAD(aad(userId, purpose)).setAuthTag(raw.subarray(12, 28));
      return Buffer.concat([decipher.update(raw.subarray(28)), decipher.final()]).toString('utf8');
    },
  };
}

/**
 * Master key: VAULT_MASTER_KEY (base64, 32 bytes), else a local key file that is created on first start with mode 0600.
 * The key itself is never logged; only where it came from is.
 */
export function loadMasterKey(env: Record<string, string | undefined> = process.env): { key: Buffer; source: 'env' | 'key_file' | 'generated_key_file' } {
  const file = env.VAULT_KEY_FILE ?? '.vault-master.key';
  let source: 'env' | 'key_file' | 'generated_key_file' = 'env';
  let encoded = env.VAULT_MASTER_KEY;
  if (!encoded) {
    source = existsSync(file) ? 'key_file' : 'generated_key_file';
    if (source === 'generated_key_file') writeFileSync(file, `${randomBytes(32).toString('base64')}\n`, { mode: 0o600, flag: 'wx' });
    encoded = readFileSync(file, 'utf8').trim();
  }
  const key = Buffer.from(encoded, 'base64');
  if (key.length !== 32) throw new Error('the vault master key must be 32 bytes, base64-encoded');
  return { key, source };
}

const rawPublic = (key: KeyObject) => (key.export({ type: 'spki', format: 'der' }) as Buffer).subarray(-32);
const sealKey = (shared: Buffer, ephemeral: Buffer, recipient: Buffer) => Buffer.from(hkdfSync('sha256', shared, Buffer.concat([ephemeral, recipient]), 'sealed-secret:v1', 32));

/** Seals one value for one recipient. Returns the marked block that goes into the e-mail body. */
export function sealFor(publicKeyBase64: string, cls: string, value: string): string {
  const recipient = createPublicKey({ key: Buffer.from(publicKeyBase64, 'base64'), format: 'der', type: 'spki' });
  const ephemeral = generateKeyPairSync('x25519');
  const ephemeralPublic = rawPublic(ephemeral.publicKey);
  const key = sealKey(diffieHellman({ privateKey: ephemeral.privateKey, publicKey: recipient }), ephemeralPublic, rawPublic(recipient));
  const nonce = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, nonce).setAAD(Buffer.from(cls));
  const body = Buffer.concat([cipher.update(value, 'utf8'), cipher.final()]);
  return `[[SEALED:${cls}:${Buffer.concat([ephemeralPublic, nonce, cipher.getAuthTag(), body]).toString('base64')}]]`;
}

/** The recipient's side. The application has no private keys, so only the checks call this. Throws for any other key. */
export function openSealed(privateKeyBase64: string, block: string): { class: string; value: string } {
  const match = new RegExp(SEALED_RE.source).exec(block);
  if (!match) throw new Error('not a sealed block');
  const raw = Buffer.from(match[2], 'base64');
  const privateKey = createPrivateKey({ key: Buffer.from(privateKeyBase64, 'base64'), format: 'der', type: 'pkcs8' });
  const ephemeral = createPublicKey({ key: Buffer.concat([X25519_SPKI_PREFIX, raw.subarray(0, 32)]), format: 'der', type: 'spki' });
  const key = sealKey(diffieHellman({ privateKey, publicKey: ephemeral }), raw.subarray(0, 32), rawPublic(createPublicKey(privateKey)));
  const decipher = createDecipheriv('aes-256-gcm', key, raw.subarray(32, 44)).setAAD(Buffer.from(match[1])).setAuthTag(raw.subarray(44, 60));
  return { class: match[1], value: Buffer.concat([decipher.update(raw.subarray(60)), decipher.final()]).toString('utf8') };
}
