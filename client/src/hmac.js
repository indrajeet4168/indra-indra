/**
 * Client-side HMAC-SHA256 + Anti-Replay Helper (Practical 8)
 * ----------------------------------------------------------
 * Uses the browser's built-in Web Crypto API (crypto.subtle) to produce and
 * verify HMAC-SHA256 tags that are 100% identical to Node's server/hmac.js.
 *
 * Authenticated input format: `${direction}|${counter}|${message}` (UTF-8)
 * - direction: "C2S" (client -> server) or "S2C" (server -> client)
 * - counter:   strictly increasing integer starting at 1 per direction
 * - message:   chat text
 */

const VALID_DIRECTIONS = new Set(['C2S', 'S2C']);
const encoder = new TextEncoder();

/**
 * Validates inputs and encodes `${direction}|${counter}|${message}` into UTF-8 bytes.
 */
function buildHmacInputBytes(direction, message, counter) {
  if (!VALID_DIRECTIONS.has(direction)) {
    throw new RangeError('Direction must be "C2S" or "S2C"');
  }
  if (typeof message !== 'string') {
    throw new TypeError('Message must be a string');
  }
  if (!Number.isSafeInteger(counter) || counter < 0) {
    throw new RangeError('Counter must be a non-negative safe integer');
  }
  return encoder.encode(`${direction}|${counter}|${message}`);
}

/**
 * Imports the raw 32-byte Diffie-Hellman session key into a Web Crypto HMAC key.
 */
async function importHmacKey(rawKeyBytes, usages) {
  if (!(rawKeyBytes instanceof Uint8Array)) {
    throw new TypeError('Key must be a Uint8Array');
  }
  return globalThis.crypto.subtle.importKey(
    'raw',
    rawKeyBytes,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    usages
  );
}

/**
 * Converts an ArrayBuffer/Uint8Array into a lowercase hex string.
 */
function bytesToHex(buffer) {
  return Array.from(new Uint8Array(buffer))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Converts a 64-char hex string into a Uint8Array.
 */
function hexToBytes(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

/**
 * Computes HMAC-SHA256(sessionKey, `${direction}|${counter}|${message}`)
 * and returns a lowercase 64-character hex tag.
 */
export async function sign(key, direction, message, counter) {
  const cryptoKey = await importHmacKey(key, ['sign']);
  const inputBytes = buildHmacInputBytes(direction, message, counter);
  const signature = await globalThis.crypto.subtle.sign('HMAC', cryptoKey, inputBytes);
  return bytesToHex(signature);
}

/**
 * Verifies an incoming HMAC-SHA256 hex tag in constant time using
 * Web Crypto's crypto.subtle.verify().
 */
export async function verify(key, direction, message, counter, tag) {
  if (typeof tag !== 'string' || !/^[0-9a-fA-F]{64}$/.test(tag)) {
    return false;
  }
  const cryptoKey = await importHmacKey(key, ['verify']);
  const inputBytes = buildHmacInputBytes(direction, message, counter);
  const tagBytes = hexToBytes(tag);
  return globalThis.crypto.subtle.verify('HMAC', cryptoKey, tagBytes, inputBytes);
}
