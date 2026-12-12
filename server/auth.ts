import { scryptSync } from 'node:crypto';

export function deriveKeys(password: string, salt: Buffer): { verifier: Buffer; kek: Buffer } {
  const keys = scryptSync(password, salt, 64, { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
  return { verifier: keys.subarray(0, 32), kek: keys.subarray(32) };
}
