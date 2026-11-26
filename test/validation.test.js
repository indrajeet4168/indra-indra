import test from 'node:test';
import assert from 'node:assert/strict';
import { WebSocket } from 'ws';
import { startServer } from '../server/index.js';
import {
  generatePrivate,
  computePublic,
  computeShared,
  deriveSessionKey,
} from '../client/src/dh.js';
import { sign } from '../client/src/hmac.js';

function nextMessage(ws) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('Timed out waiting for WS message')), 3000);
    ws.once('message', (data) => {
      clearTimeout(timer);
      resolve(JSON.parse(data.toString('utf8')));
    });
  });
}

async function connectAndHandshake(port) {
  const ws = new WebSocket(`ws://localhost:${port}`);
  const initPkt = await nextMessage(ws);
  assert.equal(initPkt.type, 'dh-init');

  const clientPriv = generatePrivate();
  const clientPub = computePublic(clientPriv);
  ws.send(JSON.stringify({ type: 'dh-reply', publicKey: clientPub.toString(16) }));

  const ackPkt = await nextMessage(ws);
  assert.equal(ackPkt.type, 'dh-ack');

  const shared = computeShared(clientPriv, BigInt('0x' + initPkt.publicKey));
  const sessionKey = await deriveSessionKey(shared);
  return { ws, sessionKey };
}

test('Server input validation & rate limiting', async (t) => {
  const srv = await startServer(0);
  t.after(async () => {
    await srv.close();
  });

  await t.test('rejects invalid JSON with Malformed message', async () => {
    const { ws } = await connectAndHandshake(srv.port);
    ws.send('{not valid json');
    const reply = await nextMessage(ws);
    assert.equal(reply.type, 'reject');
    assert.equal(reply.reason, 'Malformed message');
    ws.close();
  });

  await t.test('rejects oversize frames (> 2 KB) without crashing', async () => {
    const { ws } = await connectAndHandshake(srv.port);
    const huge = JSON.stringify({ type: 'chat', counter: 1, message: 'A'.repeat(2500), tag: '0'.repeat(64) });
    ws.send(huge);
    const reply = await nextMessage(ws);
    assert.equal(reply.type, 'reject');
    assert.match(reply.reason, /too large/i);
    ws.close();
  });

  await t.test('rejects unknown message type', async () => {
    const { ws } = await connectAndHandshake(srv.port);
    ws.send(JSON.stringify({ type: 'ping-unknown', counter: 9 }));
    const reply = await nextMessage(ws);
    assert.equal(reply.type, 'reject');
    assert.equal(reply.reason, 'Unknown message type');
    assert.equal(reply.counter, 9);
    ws.close();
  });

  await t.test('enforces per-connection rate limit (max 20 chat msgs / 10s)', async () => {
    const { ws, sessionKey } = await connectAndHandshake(srv.port);

    for (let c = 1; c <= 20; c++) {
      const msg = `msg-${c}`;
      const tag = await sign(sessionKey, 'C2S', msg, c);
      ws.send(JSON.stringify({ type: 'chat', counter: c, message: msg, tag }));
      const reply = await nextMessage(ws);
      assert.equal(reply.type, 'chat');
      assert.equal(reply.counter, c);
    }

    const msg21 = 'msg-21';
    const tag21 = await sign(sessionKey, 'C2S', msg21, 21);
    ws.send(JSON.stringify({ type: 'chat', counter: 21, message: msg21, tag: tag21 }));
    const reject21 = await nextMessage(ws);
    assert.equal(reject21.type, 'reject');
    assert.equal(reject21.reason, 'Rate limit exceeded');
    assert.equal(reject21.counter, 21);
    ws.close();
  });
});
