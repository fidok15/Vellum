import type { Preview } from './preview.ts';
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';

type Binding = { id: string; user_id: string; session: string; kind: string; expires_at: number };
export type ApprovalRow = Binding & { params: string; params_hash: string; summary: string };
type Payload = { params: Record<string, unknown>; preview: Preview; summary: string };
const aad = (r: Binding) => Buffer.from(JSON.stringify(['approval-v1', r.id, r.user_id, r.session, r.kind, r.expires_at]));

// Same lifetime as in-memory sessions. A restart invalidates outstanding proposals.
export function approvalBox() {
  const key = randomBytes(32);
  return {
    seal(binding: Binding, payload: Payload) {
      const iv = randomBytes(12);
      const cipher = createCipheriv('aes-256-gcm', key, iv).setAAD(aad(binding));
      const data = Buffer.concat([iv, cipher.update(JSON.stringify(payload)), cipher.final()]);
      return { params: data.toString('base64'), params_hash: cipher.getAuthTag().toString('base64') };
    },
    open(row: ApprovalRow): Payload | null {
      if (row.summary !== 'sealed:v1') return null;
      try {
        const data = Buffer.from(row.params, 'base64');
        const cipher = createDecipheriv('aes-256-gcm', key, data.subarray(0, 12), { authTagLength: 16 });
        cipher.setAAD(aad(row)).setAuthTag(Buffer.from(row.params_hash, 'base64'));
        return JSON.parse(Buffer.concat([cipher.update(data.subarray(12)), cipher.final()]).toString());
      } catch {
        return null;
      }
    },
  };
}
