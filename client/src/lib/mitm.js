/**
 * Pure-JS Man-in-the-Middle (MITM) Simulation on Diffie-Hellman (CO1 + CO2)
 * -------------------------------------------------------------------------
 * Demonstrates why unauthenticated Diffie-Hellman is vulnerable to an active
 * attacker (Mallory) and how authenticating DH public values stops it.
 *
 * Uses the real RFC 3526 2048-bit MODP BigInt functions from ../dh.js and
 * Web Crypto HMAC-SHA256 from ../hmac.js, so it runs identically in both the
 * browser UI and Node.js unit tests (node:test).
 */

import {
  generatePrivate,
  computePublic,
  computeShared,
  deriveSessionKey,
  getKeyFingerprint,
} from '../dh.js';
import { sign, verify } from '../hmac.js';

const encoder = new TextEncoder();

function shortHex(hex, n = 16) {
  if (!hex) return '—';
  return hex.length > n * 2 ? `${hex.slice(0, n)}…${hex.slice(-8)}` : hex;
}

function keysEqual(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array)) return false;
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

/**
 * Signs or verifies a DH public value using a pre-shared secret (PSK).
 * Format: `DH-PUB|${senderRole}|${pubHex}`
 */
async function signDhPublic(pskBytes, role, pubHex) {
  const cryptoKey = await globalThis.crypto.subtle.importKey(
    'raw',
    pskBytes,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await globalThis.crypto.subtle.sign(
    'HMAC',
    cryptoKey,
    encoder.encode(`DH-PUB|${role}|${pubHex}`)
  );
  return Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

async function verifyDhPublic(pskBytes, role, pubHex, tagHex) {
  if (typeof tagHex !== 'string' || !/^[0-9a-fA-F]{64}$/.test(tagHex)) {
    return false;
  }
  const cryptoKey = await globalThis.crypto.subtle.importKey(
    'raw',
    pskBytes,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['verify']
  );
  const tagBytes = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    tagBytes[i] = parseInt(tagHex.slice(i * 2, i * 2 + 2), 16);
  }
  return globalThis.crypto.subtle.verify(
    'HMAC',
    cryptoKey,
    tagBytes,
    encoder.encode(`DH-PUB|${role}|${pubHex}`)
  );
}

/**
 * Runs a full end-to-end MITM simulation between Alice, Mallory, and Bob.
 *
 * @param {object} [options]
 * @param {boolean} [options.protectedMode=false]
 *   When true, Alice and Bob authenticate their DH public values using a
 *   pre-shared secret HMAC-SHA256 tag that Mallory does not know.
 * @param {string} [options.message='Transfer $100 to Bob']
 *   Sample chat message Alice sends to Bob after the key exchange.
 */
export async function runMitmSimulation({
  protectedMode = false,
  message = 'Transfer $100 to Bob',
} = {}) {
  // Pre-shared secret known ONLY to Alice and Bob (used when protectedMode = true)
  const pskBytes = new Uint8Array(32);
  if (protectedMode) {
    globalThis.crypto.getRandomValues(pskBytes);
  }

  // 1. Alice generates her ephemeral DH keypair
  const alicePriv = generatePrivate();
  const alicePub = computePublic(alicePriv);
  const alicePubHex = alicePub.toString(16);

  // 2. Mallory generates TWO separate ephemeral DH keypairs:
  //    one to impersonate Bob to Alice, and one to impersonate Alice to Bob.
  const malloryPrivForAlice = generatePrivate();
  const malloryPubForAlice = computePublic(malloryPrivForAlice);
  const malloryPubForAliceHex = malloryPubForAlice.toString(16);

  const malloryPrivForBob = generatePrivate();
  const malloryPubForBob = computePublic(malloryPrivForBob);
  const malloryPubForBobHex = malloryPubForBob.toString(16);

  // 3. Bob generates his ephemeral DH keypair
  const bobPriv = generatePrivate();
  const bobPub = computePublic(bobPriv);
  const bobPubHex = bobPub.toString(16);

  const steps = [];

  if (protectedMode) {
    // Alice authenticates her public value with the PSK
    const aliceDhTag = await signDhPublic(pskBytes, 'ALICE', alicePubHex);

    steps.push({
      id: 1,
      from: 'Alice',
      to: 'Mallory',
      title: 'Alice sends signed DH public value',
      detail: 'Alice computes A = g^a mod P and signs it with HMAC(PSK, A). Mallory intercepts it.',
      payload: `A = ${shortHex(alicePubHex)} | tag = ${aliceDhTag.slice(0, 16)}…`,
      status: 'intercepted',
    });

    // Mallory tries to substitute her own public value M_B and either keeps Alice's tag or forges a random one
    const forgedTag = Array.from(globalThis.crypto.getRandomValues(new Uint8Array(32)))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');

    steps.push({
      id: 2,
      from: 'Mallory',
      to: 'Bob',
      title: 'Mallory swaps public key & forges tag',
      detail: 'Mallory replaces A with her own M_B = g^m2 mod P and attaches a random 64-hex tag (she lacks PSK).',
      payload: `M_B = ${shortHex(malloryPubForBobHex)} | forged = ${forgedTag.slice(0, 16)}…`,
      status: 'tampered',
    });

    // Bob verifies the HMAC tag on the received DH public value
    const tagValid = await verifyDhPublic(pskBytes, 'ALICE', malloryPubForBobHex, forgedTag);

    steps.push({
      id: 3,
      from: 'Bob',
      to: 'Alice',
      title: 'Bob verifies DH tag → MISMATCH!',
      detail: 'Bob runs HMAC(PSK, receivedPub) and rejects the forged tag. Key exchange is immediately aborted.',
      payload: 'REJECT: DH public value HMAC verification failed',
      status: 'blocked',
    });

    return {
      protectedMode: true,
      aborted: !tagValid,
      status: 'BLOCKED',
      reason: 'DH public value HMAC verification failed — MITM substitution detected and exchange aborted.',
      steps,
      keys: {
        aliceKey: null,
        bobKey: null,
        malloryAliceKey: null,
        malloryBobKey: null,
        aliceMatchesMallory: false,
        bobMatchesMallory: false,
        aliceMatchesBob: false,
      },
      fingerprints: {
        alice: 'Aborted',
        malloryAlice: 'None',
        malloryBob: 'None',
        bob: 'Aborted',
      },
      publicValues: {
        alicePub: shortHex(alicePubHex),
        bobPub: shortHex(bobPubHex),
        malloryForAlicePub: shortHex(malloryPubForAliceHex),
        malloryForBobPub: shortHex(malloryPubForBobHex),
      },
      messageFlow: {
        originalMessage: message,
        aliceTag: null,
        intercepted: false,
        reSignedMessage: null,
        malloryToBobTag: null,
        bobVerified: false,
      },
    };
  }

  // ── UNPROTECTED PLAIN DIFFIE-HELLMAN (VULNERABLE TO MITM) ──────────
  steps.push({
    id: 1,
    from: 'Alice',
    to: 'Mallory',
    title: 'Alice sends A = g^a mod P',
    detail: 'Alice intends to send her DH public key to Bob, but Mallory intercepts it on the wire.',
    payload: `A = ${shortHex(alicePubHex)}`,
    status: 'intercepted',
  });

  steps.push({
    id: 2,
    from: 'Mallory',
    to: 'Bob',
    title: 'Mallory sends M_B to Bob (as Alice)',
    detail: 'Mallory drops A and forwards her own public key M_B = g^m2 mod P pretending to be Alice.',
    payload: `M_B = ${shortHex(malloryPubForBobHex)}`,
    status: 'tampered',
  });

  steps.push({
    id: 3,
    from: 'Bob',
    to: 'Mallory',
    title: 'Bob sends B = g^b mod P',
    detail: 'Bob replies with his DH public key B, which Mallory also intercepts.',
    payload: `B = ${shortHex(bobPubHex)}`,
    status: 'intercepted',
  });

  steps.push({
    id: 4,
    from: 'Mallory',
    to: 'Alice',
    title: 'Mallory sends M_A to Alice (as Bob)',
    detail: 'Mallory drops B and forwards her public key M_A = g^m1 mod P pretending to be Bob.',
    payload: `M_A = ${shortHex(malloryPubForAliceHex)}`,
    status: 'tampered',
  });

  // Derive separate session keys:
  //   K_AM = SHA-256(g^(a * m1) mod P)  shared between Alice and Mallory
  //   K_MB = SHA-256(g^(b * m2) mod P)  shared between Mallory and Bob
  const aliceKey = await deriveSessionKey(computeShared(alicePriv, malloryPubForAlice));
  const malloryAliceKey = await deriveSessionKey(computeShared(malloryPrivForAlice, alicePub));

  const bobKey = await deriveSessionKey(computeShared(bobPriv, malloryPubForBob));
  const malloryBobKey = await deriveSessionKey(computeShared(malloryPrivForBob, bobPub));

  const [aliceFp, malloryAliceFp, malloryBobFp, bobFp] = await Promise.all([
    getKeyFingerprint(aliceKey),
    getKeyFingerprint(malloryAliceKey),
    getKeyFingerprint(malloryBobKey),
    getKeyFingerprint(bobKey),
  ]);

  steps.push({
    id: 5,
    from: 'Mallory',
    to: 'Mallory',
    title: 'Two separate session keys established',
    detail: `Alice↔Mallory share ${aliceFp}; Mallory↔Bob share ${bobFp}. Alice and Bob have DIFFERENT keys and no idea!`,
    payload: `K_AM: ${aliceFp}  ≠  K_MB: ${bobFp}`,
    status: 'compromised',
  });

  // Alice sends a signed message using K_AM
  const aliceTag = await sign(aliceKey, 'C2S', message, 1);
  const malloryVerifiedAlice = await verify(malloryAliceKey, 'C2S', message, 1, aliceTag);

  // Mallory reads, modifies, and re-signs with K_MB
  const reSignedMessage = `${message} [modified by Mallory]`;
  const malloryToBobTag = await sign(malloryBobKey, 'C2S', reSignedMessage, 1);
  const bobVerified = await verify(bobKey, 'C2S', reSignedMessage, 1, malloryToBobTag);

  steps.push({
    id: 6,
    from: 'Alice',
    to: 'Bob',
    title: 'Mallory reads, modifies & re-signs message',
    detail: `Mallory verifies Alice's tag (${malloryVerifiedAlice ? 'OK' : 'FAIL'}), alters text, re-signs with K_MB. Bob verifies tag (${bobVerified ? 'VALID!' : 'FAIL'}).`,
    payload: `"${message}" → "${reSignedMessage}"`,
    status: 'compromised',
  });

  return {
    protectedMode: false,
    aborted: false,
    status: 'COMPROMISED',
    reason: 'Plain DH has no authentication — Mallory holds separate keys with Alice and Bob and can read/modify/re-sign traffic.',
    steps,
    keys: {
      aliceKey,
      bobKey,
      malloryAliceKey,
      malloryBobKey,
      aliceMatchesMallory: keysEqual(aliceKey, malloryAliceKey),
      bobMatchesMallory: keysEqual(bobKey, malloryBobKey),
      aliceMatchesBob: keysEqual(aliceKey, bobKey),
    },
    fingerprints: {
      alice: aliceFp,
      malloryAlice: malloryAliceFp,
      malloryBob: malloryBobFp,
      bob: bobFp,
    },
    publicValues: {
      alicePub: shortHex(alicePubHex),
      bobPub: shortHex(bobPubHex),
      malloryForAlicePub: shortHex(malloryPubForAliceHex),
      malloryForBobPub: shortHex(malloryPubForBobHex),
    },
    messageFlow: {
      originalMessage: message,
      aliceTag,
      intercepted: malloryVerifiedAlice,
      reSignedMessage,
      malloryToBobTag,
      bobVerified,
    },
  };
}
