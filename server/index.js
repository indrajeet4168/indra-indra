import http from 'node:http';
import { pathToFileURL } from 'node:url';
import express from 'express';
import { WebSocketServer } from 'ws';
import {
  generatePrivate,
  computePublic,
  computeShared,
  deriveSessionKey,
  getKeyFingerprint,
} from './dh.js';
import { sign, verify } from './hmac.js';

const DEFAULT_PORT = process.env.PORT !== undefined ? Number(process.env.PORT) : 5000;
const MAX_RAW_BYTES = 2048;        // 2 KB max WebSocket frame size
const MAX_MESSAGE_LENGTH = 1000;   // Max characters in a chat message
const RATE_LIMIT_MAX = 20;         // Max chat messages per window per connection
const RATE_LIMIT_WINDOW_MS = 10_000;

function sendReject(ws, reason, counter) {
  if (ws.readyState !== ws.OPEN) return;
  ws.send(
    JSON.stringify({
      type: 'reject',
      reason,
      counter: Number.isSafeInteger(counter) ? counter : 0,
    })
  );
}

/**
 * Creates the Express + WebSocket server without immediately binding a port,
 * allowing both CLI startup and automated tests on ephemeral ports.
 */
export function createServer() {
  const app = express();
  const server = http.createServer(app);
  const wss = new WebSocketServer({ server });

  // Keep all session state purely in memory (no database).
  // Maps each active WebSocket -> {
  //   clientId, serverPrivateKey, sessionKey, fingerprint, keyExchangeDone,
  //   lastAcceptedC2S, nextS2CCounter
  // }
  const sessions = new Map();
  let nextClientId = 1;

  app.get('/health', (_req, res) => {
    res.json({ status: 'ok', phase: 3, activeConnections: sessions.size });
  });

  wss.on('connection', (ws) => {
    const clientId = nextClientId++;
    console.log(`\n[WS #${clientId}] Client connected.`);

    // Step 1 (Server side): Generate an ephemeral DH private/public key pair
    // specifically for this connection (provides forward secrecy per session).
    const serverPrivateKey = generatePrivate();
    const serverPublicKey = computePublic(serverPrivateKey);
    console.log(`[DH #${clientId}] Generated server ephemeral private & public keys.`);

    const sessionState = {
      clientId,
      serverPrivateKey,
      sessionKey: null,
      fingerprint: null,
      keyExchangeDone: false,
      // Separate monotonic counters per direction:
      // - C2S: tracks highest verified client->server counter (starts at 0, expects >= 1)
      // - S2C: tracks server->client reply counter (first reply uses 1)
      lastAcceptedC2S: 0,
      nextS2CCounter: 1,
      chatTimestamps: [],
    };
    sessions.set(ws, sessionState);

    // Step 2: Send server's DH public value (hex-encoded BigInt) to the client.
    ws.send(
      JSON.stringify({
        type: 'dh-init',
        publicKey: serverPublicKey.toString(16),
      })
    );
    console.log(
      `[DH #${clientId}] Sent server public value (${serverPublicKey.toString(16).slice(0, 16)}...) to client.`
    );

    ws.on('message', (rawData) => {
      const byteLen = Buffer.isBuffer(rawData)
        ? rawData.length
        : Buffer.byteLength(String(rawData), 'utf8');

      if (byteLen > MAX_RAW_BYTES) {
        console.warn(`[WS #${clientId}] REJECTED: Frame size ${byteLen} bytes exceeds ${MAX_RAW_BYTES} bytes.`);
        sendReject(ws, 'Message too large (max 2 KB)', 0);
        return;
      }

      let packet;
      try {
        packet = JSON.parse(rawData.toString('utf8'));
      } catch {
        console.warn(`[WS #${clientId}] REJECTED: Malformed message (invalid JSON).`);
        sendReject(ws, 'Malformed message', 0);
        return;
      }

      if (!packet || typeof packet !== 'object' || Array.isArray(packet)) {
        console.warn(`[WS #${clientId}] REJECTED: Malformed message (non-object).`);
        sendReject(ws, 'Malformed message', 0);
        return;
      }

      // --- Handshake: Client sends its DH public value ---
      if (packet.type === 'dh-reply') {
        if (sessionState.keyExchangeDone) {
          console.warn(`[DH #${clientId}] Duplicate dh-reply ignored.`);
          return;
        }

        if (typeof packet.publicKey !== 'string' || !/^[0-9a-fA-F]+$/.test(packet.publicKey)) {
          console.error(`[DH #${clientId}] Invalid client public key format.`);
          ws.close(1008, 'Invalid DH public key');
          return;
        }

        try {
          const clientPublicKey = BigInt('0x' + packet.publicKey);
          console.log(
            `[DH #${clientId}] Received client public value (${packet.publicKey.slice(0, 16)}...).`
          );

          // Compute S = clientPublicKey ^ serverPrivateKey mod p
          const sharedSecret = computeShared(sessionState.serverPrivateKey, clientPublicKey);
          console.log(`[DH #${clientId}] Computed 2048-bit DH shared secret.`);

          // Derive the 256-bit symmetric session key as SHA-256(sharedSecret)
          const sessionKey = deriveSessionKey(sharedSecret);
          const fingerprint = getKeyFingerprint(sessionKey);

          // Discard ephemeral private exponent now that the session key is derived.
          sessionState.serverPrivateKey = null;
          sessionState.sessionKey = sessionKey;
          sessionState.fingerprint = fingerprint;
          sessionState.keyExchangeDone = true;

          console.log(
            `[KDF #${clientId}] Derived SHA-256 session key. Fingerprint: ${fingerprint}`
          );

          // Confirm to client that key exchange succeeded (without sending any secret!)
          ws.send(JSON.stringify({ type: 'dh-ack' }));
        } catch (err) {
          console.error(`[DH #${clientId}] Key exchange failed:`, err.message);
          ws.close(1008, 'DH key exchange failed');
        }
        return;
      }

      // --- Authenticated Chat Messages (HMAC-SHA256 + Counter) ---
      if (packet.type === 'chat') {
        const counter = packet.counter;

        // Per-connection sliding-window rate limit (max 20 chat messages / 10s)
        const now = Date.now();
        sessionState.chatTimestamps = sessionState.chatTimestamps.filter(
          (t) => now - t < RATE_LIMIT_WINDOW_MS
        );
        if (sessionState.chatTimestamps.length >= RATE_LIMIT_MAX) {
          const reason = 'Rate limit exceeded';
          console.warn(`[CHAT #${clientId}] REJECTED (counter=${counter}): ${reason}`);
          sendReject(ws, reason, counter);
          return;
        }
        sessionState.chatTimestamps.push(now);

        // Rule: Reject chat messages sent before the key exchange is done.
        if (!sessionState.keyExchangeDone) {
          const reason = 'Key exchange not completed';
          console.warn(`[CHAT #${clientId}] REJECTED (counter=${counter}): ${reason}`);
          sendReject(ws, reason, counter);
          return;
        }

        // Validate basic packet structure before cryptographic verification.
        if (
          typeof packet.message !== 'string' ||
          packet.message.length > MAX_MESSAGE_LENGTH ||
          !Number.isSafeInteger(counter) ||
          counter < 1 ||
          typeof packet.tag !== 'string'
        ) {
          const reason =
            typeof packet.message === 'string' && packet.message.length > MAX_MESSAGE_LENGTH
              ? 'Message too large (max 1000 chars)'
              : 'Malformed message';
          console.warn(`[CHAT #${clientId}] REJECTED (counter=${counter}): ${reason}`);
          sendReject(ws, reason, counter);
          return;
        }

        // Step 1 (Verify TAG FIRST, timing-safe):
        // Checking the HMAC before the counter prevents unauthenticated attackers
        // from probing counter state, and catches Tamper, Forgery, and Reflection.
        const isTagValid = verify(
          sessionState.sessionKey,
          'C2S',
          packet.message,
          counter,
          packet.tag
        );

        if (!isTagValid) {
          const reason = 'HMAC mismatch (message tampered)';
          console.warn(`[CHAT #${clientId}] REJECTED (counter=${counter}): ${reason}`);
          sendReject(ws, reason, counter);
          return;
        }

        // Step 2 (Check counter > lastAcceptedCounter for C2S):
        // Only after confirming the tag is authentic do we check for replay.
        if (counter <= sessionState.lastAcceptedC2S) {
          const reason = 'Replay detected (counter already used or too old)';
          console.warn(
            `[CHAT #${clientId}] REJECTED (counter=${counter}, lastAccepted=${sessionState.lastAcceptedC2S}): ${reason}`
          );
          sendReject(ws, reason, counter);
          return;
        }

        // Both HMAC and counter checks passed — accept message and advance C2S counter.
        sessionState.lastAcceptedC2S = counter;
        console.log(
          `[CHAT #${clientId}] ACCEPTED (counter=${counter}): "${packet.message}"`
        );

        // Build and sign S2C reply with its own independent S2C counter.
        const replyCounter = sessionState.nextS2CCounter++;
        const replyText = `Server received: ${packet.message}`;
        const replyTag = sign(sessionState.sessionKey, 'S2C', replyText, replyCounter);

        ws.send(
          JSON.stringify({
            type: 'chat',
            counter: replyCounter,
            message: replyText,
            tag: replyTag,
          })
        );
        console.log(
          `[CHAT #${clientId}] SENT S2C reply (counter=${replyCounter}): "${replyText}"`
        );
        return;
      }

      if (packet.type === 'reject') {
        console.warn(
          `[CHAT #${clientId}] Client reported rejection (counter=${packet.counter}): ${packet.reason}`
        );
        return;
      }

      console.warn(`[WS #${clientId}] Unknown message type "${String(packet.type)}" rejected.`);
      sendReject(ws, 'Unknown message type', packet.counter);
    });

    ws.on('close', () => {
      sessionState.sessionKey = null;
      sessionState.serverPrivateKey = null;
      sessionState.chatTimestamps = [];
      sessions.delete(ws);
      console.log(`[WS #${clientId}] Client disconnected (in-memory session cleared).`);
    });

    ws.on('error', (err) => {
      console.error(`[WS #${clientId}] WebSocket error:`, err.message);
    });
  });

  return { app, server, wss, sessions };
}

/**
 * Starts the HTTP + WebSocket server on the given port (defaults to process.env.PORT or 5000).
 * Passing port = 0 lets the OS assign a free ephemeral port for automated tests.
 */
export function startServer(port = DEFAULT_PORT) {
  const { app, server, wss, sessions } = createServer();

  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, () => {
      server.removeListener('error', reject);
      const address = server.address();
      const actualPort = typeof address === 'object' && address ? address.port : port;
      console.log(`Secure Chat Server (Phase 3) listening on http://localhost:${actualPort}`);
      console.log(`WebSocket endpoint ready at ws://localhost:${actualPort}`);

      const close = () =>
        new Promise((res) => {
          for (const client of wss.clients) {
            client.terminate();
          }
          wss.close(() => {
            server.close(() => res());
          });
        });

      resolve({ app, server, wss, sessions, port: actualPort, close });
    });
  });
}

// Start immediately only when invoked directly (`node index.js` / `npm run dev`).
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  startServer()
    .then(({ close }) => {
      const shutdown = async () => {
        console.log('\n[SERVER] SIGINT received — closing connections gracefully...');
        await close();
        console.log('[SERVER] Shutdown complete.');
        process.exit(0);
      };
      process.on('SIGINT', shutdown);
      process.on('SIGTERM', shutdown);
    })
    .catch((err) => {
      if (err?.code === 'EADDRINUSE') {
        console.error(
          `[SERVER ERROR] Port ${DEFAULT_PORT} is already in use. Stop the existing process or set PORT=<number>.`
        );
      } else {
        console.error('[SERVER ERROR] Failed to start:', err?.message || err);
      }
      process.exit(1);
    });
}
