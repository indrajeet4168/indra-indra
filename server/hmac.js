import crypto from 'node:crypto';

/**
 * HMAC-SHA256 Message Authentication + Direction + Anti-Replay Counter (Practical 8)
 * ----------------------------------------------------------------------------------
 * Protects every chat message once the Diffie-Hellman session key is established:
 *
 * 1. Integrity & Authenticity (HMAC-SHA256):
 *    Only the client and server hold the shared 256-bit session key. Any attacker
 *    who changes even 1 character of the message, counter, or direction will fail
 *    HMAC verification.
 *
 * 2. Direction Binding ("C2S" or "S2C"):
 *    Including the direction stops Reflection Attacks, where an attacker takes a
 *    valid message sent by the client ("C2S") and bounces it back to the client
 *    pretending it came from the server ("S2C").
 *
 * 3. Replay Protection (Counter):
 *    Each direction maintains a strictly increasing counter (1, 2, 3...).
 *    If an attacker captures a valid packet and re-sends it later, the receiver
 *    sees counter <= lastAcceptedCounter and rejects it as a replay.
 */

const VALID_DIRECTIONS = new Set(['C2S', 'S2C']);

/**
 * Formats the exact authenticated input string: `${direction}|${counter}|${message}`
 * Both server (Node crypto) and client (Web Crypto) encode this exact UTF-8 string.
 */
function buildHmacInput(direction, message, counter) {
  if (!VALID_DIRECTIONS.has(direction)) {
    throw new RangeError('Direction must be "C2S" or "S2C"');
  }
  if (typeof message !== 'string') {
    throw new TypeError('Message must be a string');
  }
  if (!Number.isSafeInteger(counter) || counter < 0) {
    throw new RangeError('Counter must be a non-negative safe integer');
  }
  return `${direction}|${counter}|${message}`;
}

/**
 * Computes an HMAC-SHA256 tag (lowercase 64-character hex string) over
 * `${direction}|${counter}|${message}` using the shared session key.
 */
export function sign(key, direction, message, counter) {
  if (!Buffer.isBuffer(key) && !(key instanceof Uint8Array)) {
    throw new TypeError('Key must be a Buffer or Uint8Array');
  }
  const input = buildHmacInput(direction, message, counter);
  return crypto.createHmac('sha256', key).update(input, 'utf8').digest('hex');
}

/**
 * Verifies an incoming HMAC-SHA256 tag using constant-time comparison.
 *
 * Why crypto.timingSafeEqual?
 * Standard `===` stops at the first mismatching byte. An attacker could measure
 * microsecond timing differences to guess a valid tag byte-by-byte.
 * timingSafeEqual always inspects every byte in constant time.
 */
export function verify(key, direction, message, counter, tag) {
  if (!Buffer.isBuffer(key) && !(key instanceof Uint8Array)) {
    throw new TypeError('Key must be a Buffer or Uint8Array');
  }
  if (typeof tag !== 'string' || !/^[0-9a-fA-F]{64}$/.test(tag)) {
    return false;
  }

  const input = buildHmacInput(direction, message, counter);
  const expectedTag = crypto.createHmac('sha256', key).update(input, 'utf8').digest();
  const providedTag = Buffer.from(tag, 'hex');

  if (expectedTag.length !== providedTag.length) {
    return false;
  }

  return crypto.timingSafeEqual(expectedTag, providedTag);
}
