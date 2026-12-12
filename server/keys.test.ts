// Unit checks for server/keys.ts. Synthetic values only. Run with: npm run check
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { test } from 'node:test';
import { createBox, newDek, unwrapDek, wrapDek } from './keys.ts';

const PESEL = '90010112345';
const ALA = ['ala', 'vault', 'pesel'];

const flip = (stored: string) => {
  const [prefix, body] = [stored.slice(0, 7), Buffer.from(stored.slice(7), 'base64')];
  body[body.length - 1] ^= 1;
  return prefix + body.toString('base64');
};

test('seal/open round trip, including non-ASCII text', () => {
  const box = createBox(newDek());
  assert.equal(box.enabled, true);
  for (const plain of [PESEL, 'Zażółć gęślą jaźń 🐈', '']) {
    const stored = box.seal(['ala', 'outbox', 'body'], plain);
    assert.ok(stored.startsWith('enc:v2:'));
    assert.ok(!stored.includes(plain) || plain === '');
    assert.equal(box.open(['ala', 'outbox', 'body'], stored), plain);
  }
});

test('two seals of the same value differ', () => {
  const box = createBox(newDek());
  assert.notEqual(box.seal(ALA, PESEL), box.seal(ALA, PESEL));
});

test('a ciphertext bound to user A, its table and class does not open elsewhere', () => {
  const box = createBox(newDek());
  const stored = box.seal(ALA, PESEL);
  assert.throws(() => box.open(['bartek', 'vault', 'pesel'], stored));
  assert.throws(() => box.open(['ala', 'outbox', 'pesel'], stored));
  assert.throws(() => box.open(['ala', 'vault', 'iban'], stored));
  assert.throws(() => createBox(newDek()).open(ALA, stored), 'another user key');
});

test('a wrapped key unwraps only with its kek and for its user', () => {
  const kek = randomBytes(32);
  const dek = newDek();
  const wrapped = wrapDek(kek, 'ala', dek);
  assert.ok(wrapped.startsWith('dek:v1:'));
  assert.ok(unwrapDek(kek, 'ala', wrapped).equals(dek));
  assert.throws(() => unwrapDek(randomBytes(32), 'ala', wrapped));
  assert.throws(() => unwrapDek(kek, 'bartek', wrapped));
  assert.throws(() => unwrapDek(kek, 'ala', flip(wrapped)));
});

test('open fails closed on plaintext and on a flipped byte', () => {
  const box = createBox(newDek());
  assert.throws(() => box.open(ALA, PESEL), /not encrypted/);
  assert.throws(() => box.open(ALA, flip(box.seal(ALA, PESEL))));
});

test('the disabled box returns its input unchanged', () => {
  const box = createBox(null);
  assert.equal(box.enabled, false);
  assert.equal(box.seal(ALA, PESEL), PESEL);
  assert.equal(box.open(ALA, PESEL), PESEL);
});
