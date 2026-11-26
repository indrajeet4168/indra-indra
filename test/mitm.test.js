import test from 'node:test';
import assert from 'node:assert/strict';
import { runMitmSimulation } from '../client/src/lib/mitm.js';

test('MITM without protection: Mallory establishes two different keys matching each honest side, and honest sides differ', async () => {
  const result = await runMitmSimulation({
    protectedMode: false,
    message: 'Meet at noon',
  });

  assert.equal(result.protectedMode, false);
  assert.equal(result.aborted, false);
  assert.equal(result.status, 'COMPROMISED');

  assert.equal(result.keys.aliceMatchesMallory, true);
  assert.equal(result.fingerprints.alice, result.fingerprints.malloryAlice);

  assert.equal(result.keys.bobMatchesMallory, true);
  assert.equal(result.fingerprints.bob, result.fingerprints.malloryBob);

  assert.equal(result.keys.aliceMatchesBob, false);
  assert.notEqual(result.fingerprints.alice, result.fingerprints.bob);

  assert.equal(result.messageFlow.intercepted, true);
  assert.equal(result.messageFlow.bobVerified, true);
});

test('MITM with pre-shared HMAC protection: tampered public value is detected and exchange is aborted', async () => {
  const result = await runMitmSimulation({
    protectedMode: true,
    message: 'Meet at noon',
  });

  assert.equal(result.protectedMode, true);
  assert.equal(result.aborted, true);
  assert.equal(result.status, 'BLOCKED');
  assert.match(result.reason, /aborted|verification failed/i);

  assert.equal(result.keys.aliceKey, null);
  assert.equal(result.keys.bobKey, null);
  assert.equal(result.keys.malloryAliceKey, null);
  assert.equal(result.keys.malloryBobKey, null);
  assert.equal(result.messageFlow.bobVerified, false);
});
