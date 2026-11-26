/**
 * Client-side Diffie-Hellman Key Exchange (Practical 5)
 * -----------------------------------------------------
 * Uses BigInt and manual square-and-multiply modular exponentiation (modPow),
 * matching the server's RFC 3526 2048-bit MODP Group (Group 14, g = 2).
 *
 * Key derivation uses SHA-256 via the browser's built-in Web Crypto API
 * (window.crypto.subtle.digest).
 */

// Exact same RFC 3526 2048-bit prime modulus (p) and generator (g = 2) as server/dh.js
const RFC3526_2048_HEX =
  'FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1' +
  '29024E088A67CC74020BBEA63B139B22514A08798E3404DD' +
  'EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245' +
  'E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED' +
  'EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D' +
  'C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F' +
  '83655D23DCA3AD961C62F356208552BB9ED529077096966D' +
  '670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B' +
  'E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9' +
  'DE2BCBF6955817183995497CEA956AE515D2261898FA0510' +
  '15728E5A8AACAA68FFFFFFFFFFFFFFFF';

export const P = BigInt('0x' + RFC3526_2048_HEX);
export const G = 2n;

// 2048 bits = 256 bytes = 512 hex chars
const MODULUS_HEX_LENGTH = 512;

/**
 * Square-and-Multiply Modular Exponentiation: computes (base ^ exponent) mod modulus.
 * Reduces modulo p at every multiplication/squaring step so numbers stay manageable.
 */
export function modPow(base, exponent, modulus) {
  if (modulus <= 0n) {
    throw new Error('Modulus must be positive');
  }
  if (exponent < 0n) {
    throw new Error('Exponent must be non-negative');
  }
  if (modulus === 1n) {
    return 0n;
  }

  let result = 1n;
  let currentBase = ((base % modulus) + modulus) % modulus;
  let exp = exponent;

  while (exp > 0n) {
    if ((exp & 1n) === 1n) {
      result = (result * currentBase) % modulus;
    }
    exp >>= 1n;
    if (exp > 0n) {
      currentBase = (currentBase * currentBase) % modulus;
    }
  }

  return result;
}

/**
 * Converts a fixed-length hex string (even length) into a Uint8Array.
 */
function hexToBytes(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

/**
 * Step 1: Generate an ephemeral random 256-bit private key (c) using
 * browser cryptographic randomness (window.crypto.getRandomValues).
 */
export function generatePrivate() {
  while (true) {
    const randomBytes = new Uint8Array(32);
    globalThis.crypto.getRandomValues(randomBytes);
    const hex = Array.from(randomBytes)
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
    const candidate = BigInt('0x' + hex);
    if (candidate >= 2n && candidate < P - 1n) {
      return candidate;
    }
  }
}

/**
 * Step 2: Compute client's public value C = g^c mod p.
 */
export function computePublic(privateKey) {
  if (typeof privateKey !== 'bigint' || privateKey < 2n || privateKey >= P - 1n) {
    throw new Error('Invalid private key');
  }
  return modPow(G, privateKey, P);
}

/**
 * Step 3: Compute the shared secret S = (serverPublicKey)^c mod p.
 * Validates that the server's public key is strictly inside (1, P - 1)
 * to guard against invalid or trivial group elements.
 */
export function computeShared(privateKey, otherPublicKey) {
  if (typeof privateKey !== 'bigint' || privateKey < 2n || privateKey >= P - 1n) {
    throw new Error('Invalid private key');
  }
  if (
    typeof otherPublicKey !== 'bigint' ||
    otherPublicKey <= 1n ||
    otherPublicKey >= P - 1n
  ) {
    throw new Error('Invalid peer public key: must satisfy 1 < publicKey < P - 1');
  }
  return modPow(otherPublicKey, privateKey, P);
}

/**
 * Step 4 (Key Derivation): Hash the 256-byte big-endian shared secret
 * using SHA-256 via the Web Crypto API to produce a 32-byte session key.
 */
export async function deriveSessionKey(sharedSecret) {
  if (typeof sharedSecret !== 'bigint' || sharedSecret <= 0n || sharedSecret >= P) {
    throw new Error('Invalid shared secret');
  }
  const paddedHex = sharedSecret.toString(16).padStart(MODULUS_HEX_LENGTH, '0');
  const secretBytes = hexToBytes(paddedHex);
  const hashBuffer = await globalThis.crypto.subtle.digest('SHA-256', secretBytes);
  return new Uint8Array(hashBuffer);
}

/**
 * Computes a short, safe-to-display fingerprint (first 8 bytes of SHA-256(sessionKey))
 * matching the server's getKeyFingerprint() output.
 */
export async function getKeyFingerprint(sessionKey) {
  const hashBuffer = await globalThis.crypto.subtle.digest('SHA-256', sessionKey);
  const digest = new Uint8Array(hashBuffer);
  return Array.from(digest.subarray(0, 8))
    .map((b) => b.toString(16).padStart(2, '0').toUpperCase())
    .join(':');
}
