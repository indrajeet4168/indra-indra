import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { sign as serverSign, verify as serverVerify } from '../server/hmac.js';
import { sign as clientSign, verify as clientVerify } from '../client/src/hmac.js';

const testKey = crypto.randomBytes(32);

test('valid tag is accepted by both server and client hmac modules', async () => {
  const sTag = serverSign(testKey, 'C2S', 'Hello world', 1);
  const cTag = await clientSign(new Uint8Array(testKey), 'C2S', 'Hello world', 1);

  assert.equal(serverVerify(testKey, 'C2S', 'Hello world', 1, sTag), true);
  assert.equal(await clientVerify(new Uint8Array(testKey), 'C2S', 'Hello world', 1, cTag), true);
});

test('tampered message is rejected', async () => {
  const tag = serverSign(testKey, 'C2S', 'Transfer 100', 1);
  assert.equal(serverVerify(testKey, 'C2S', 'Transfer 999', 1, tag), false);
  assert.equal(await clientVerify(new Uint8Array(testKey), 'C2S', 'Transfer 999', 1, tag), false);
});

test('wrong counter in the tag is rejected', async () => {
  const tag = serverSign(testKey, 'C2S', 'Hello', 1);
  assert.equal(serverVerify(testKey, 'C2S', 'Hello', 2, tag), false);
  assert.equal(await clientVerify(new Uint8Array(testKey), 'C2S', 'Hello', 2, tag), false);
});

test('replayed counter is rejected and lastAcceptedCounter is unchanged', () => {
  let lastAccepted = 0;
  const tag1 = serverSign(testKey, 'C2S', 'First', 1);
  if (serverVerify(testKey, 'C2S', 'First', 1, tag1) && 1 > lastAccepted) {
    lastAccepted = 1;
  }
  assert.equal(lastAccepted, 1);

  // Replay counter 1
  const isReplay = !(serverVerify(testKey, 'C2S', 'First', 1, tag1) && 1 > lastAccepted);
  assert.equal(isReplay, true);
  assert.equal(lastAccepted, 1);
});

test('wrong direction (reflection attack) is rejected', async () => {
  const s2cTag = serverSign(testKey, 'S2C', 'Server reply', 1);
  assert.equal(serverVerify(testKey, 'C2S', 'Server reply', 1, s2cTag), false);
  assert.equal(await clientVerify(new Uint8Array(testKey), 'C2S', 'Server reply', 1, s2cTag), false);
});

test('server and client hmac modules produce the exact same tag for the same input', async () => {
  const sTag = serverSign(testKey, 'S2C', 'Parity check 🚀', 42);
  const cTag = await clientSign(new Uint8Array(testKey), 'S2C', 'Parity check 🚀', 42);
  assert.equal(sTag, cTag);
});
