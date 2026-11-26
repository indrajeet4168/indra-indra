import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { WebSocket } from 'ws';
import { startServer } from '../server/index.js';
import {
  generatePrivate,
  computePublic,
  computeShared,
  deriveSessionKey,
} from '../client/src/dh.js';
import { sign, verify } from '../client/src/hmac.js';

function nextMessage(ws) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('Timed out waiting for WS message')), 3000);
    ws.once('message', (data) => {
      clearTimeout(timer);
      resolve(JSON.parse(data.toString('utf8')));
    });
  });
}

test('Phase 3 end-to-end attack defences against real server', async (t) => {
  const srv = await startServer(0);
  const ws = new WebSocket(`ws://localhost:${srv.port}`);

  t.after(async () => {
    ws.close();
    await srv.close();
  });

  // Handshake
  const initPkt = await nextMessage(ws);
  assert.equal(initPkt.type, 'dh-init');
  const clientPriv = generatePrivate();
  const clientPub = computePublic(clientPriv);
  ws.send(JSON.stringify({ type: 'dh-reply', publicKey: clientPub.toString(16) }));
  const ackPkt = await nextMessage(ws);
  assert.equal(ackPkt.type, 'dh-ack');

  const shared = computeShared(clientPriv, BigInt('0x' + initPkt.publicKey));
  const sessionKey = await deriveSessionKey(shared);

  const msg1 = 'Normal message 1';
  const tag1 = await sign(sessionKey, 'C2S', msg1, 1);
  const pkt1 = { type: 'chat', counter: 1, message: msg1, tag: tag1 };
  let serverReply1 = null;

  await t.test('normal message #1 is accepted and server returns verified S2C reply', async () => {
    ws.send(JSON.stringify(pkt1));
    const reply = await nextMessage(ws);
    assert.equal(reply.type, 'chat');
    assert.equal(reply.counter, 1);
    assert.equal(reply.message, `Server received: ${msg1}`);
    const ok = await verify(sessionKey, 'S2C', reply.message, reply.counter, reply.tag);
    assert.equal(ok, true);
    serverReply1 = reply;
  });

  await t.test('tamper attack is rejected with HMAC mismatch', async () => {
    const tampered = { ...pkt1, message: `${pkt1.message} [HACKED]` };
    ws.send(JSON.stringify(tampered));
    const rejectPkt = await nextMessage(ws);
    assert.equal(rejectPkt.type, 'reject');
    assert.match(rejectPkt.reason, /HMAC mismatch/i);
  });

  await t.test('replay attack is rejected with Replay detected', async () => {
    ws.send(JSON.stringify(pkt1));
    const rejectPkt = await nextMessage(ws);
    assert.equal(rejectPkt.type, 'reject');
    assert.match(rejectPkt.reason, /Replay detected/i);
  });

  await t.test('forgery attack with random 64-hex tag is rejected with HMAC mismatch', async () => {
    const forged = {
      type: 'chat',
      counter: 2,
      message: 'Forged: grant admin',
      tag: crypto.randomBytes(32).toString('hex'),
    };
    ws.send(JSON.stringify(forged));
    const rejectPkt = await nextMessage(ws);
    assert.equal(rejectPkt.type, 'reject');
    assert.match(rejectPkt.reason, /HMAC mismatch/i);
  });

  await t.test('reflection attack (resending S2C reply as C2S) is rejected with HMAC mismatch', async () => {
    const reflected = {
      type: 'chat',
      counter: serverReply1.counter,
      message: serverReply1.message,
      tag: serverReply1.tag,
    };
    ws.send(JSON.stringify(reflected));
    const rejectPkt = await nextMessage(ws);
    assert.equal(rejectPkt.type, 'reject');
    assert.match(rejectPkt.reason, /HMAC mismatch/i);
  });

  await t.test('normal message #2 after all attacks is still accepted', async () => {
    const msg2 = 'Normal message 2 after attacks';
    const tag2 = await sign(sessionKey, 'C2S', msg2, 2);
    ws.send(JSON.stringify({ type: 'chat', counter: 2, message: msg2, tag: tag2 }));
    const reply2 = await nextMessage(ws);
    assert.equal(reply2.type, 'chat');
    assert.equal(reply2.counter, 2);
    assert.equal(reply2.message, `Server received: ${msg2}`);
  });
});
