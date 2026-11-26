import crypto from 'node:crypto';

/**
 * Diffie-Hellman Key Exchange (Practical 5)
 * -----------------------------------------
 * Implemented manually using JavaScript BigInt and square-and-multiply
 * modular exponentiation (modPow), WITHOUT using crypto.createDiffieHellman.
 *
 * Group used: RFC 3526 Group 14 (2048-bit MODP Group)
 * - p (prime modulus): A standardized 2048-bit safe prime.
 * - g (generator): 2
 *
 * Security idea in simple terms:
 * Computing g^a mod p is easy (fast with square-and-multiply),
 * but recovering 'a' from (g^a mod p) is the Discrete Logarithm Problem,
 * which is computationally infeasible for a 2048-bit prime.
 */

// RFC 3526 Section 3: 2048-bit MODP Group (Group 14) prime modulus in hexadecimal.
// Both client and server hardcode the exact same public parameters (p and g).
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

// 2048 bits = 256 bytes = 512 hex characters.
// Used to pad the shared secret to a fixed byte length before hashing.
const MODULUS_HEX_LENGTH = 512;

/**
 * Modular Exponentiation using the Square-and-Multiply algorithm.
 * Computes (base ^ exponent) mod modulus efficiently without overflow.
 *
 * Why we need this:
 * Calculating base^exponent first would create an unimaginably huge number
 * (far larger than all atoms in the universe). Instead, we reduce modulo p
 * at every step so intermediate values never exceed p^2.
 */
export function modPow(base, exponent, modulus) {
  if (modulus <= 0n) {
    throw new Error('Modulus must be a positive BigInt');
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

  // Scan the binary bits of the exponent from least-significant to most-significant:
  // - If the current bit is 1, multiply result by currentBase (mod p).
  // - Always square currentBase (mod p) for the next bit position.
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
 * Step 1: Generate an ephemeral random private key (a).
 * Uses 256 random bits (32 bytes) from Node's CSPRNG (crypto.randomBytes),
 * which gives 128-bit security matching a 2048-bit MODP group.
 * Ensures the secret lies strictly in [2, P - 2].
 */
export function generatePrivate() {
  while (true) {
    const randomBytes = crypto.randomBytes(32);
    const candidate = BigInt('0x' + randomBytes.toString('hex'));
    if (candidate >= 2n && candidate < P - 1n) {
      return candidate;
    }
  }
}

/**
 * Step 2: Compute our public value A = g^a mod p.
 * Safe to send over an untrusted network because an attacker cannot
 * practically reverse modPow to discover the private key 'a'.
 */
export function computePublic(privateKey) {
  if (typeof privateKey !== 'bigint' || privateKey < 2n || privateKey >= P - 1n) {
    throw new Error('Invalid private key');
  }
  return modPow(G, privateKey, P);
}

/**
 * Step 3: Compute the shared Diffie-Hellman secret S = (otherPublic)^privateKey mod p.
 * Both sides compute the exact same number:
 * - Server: (g^c mod p)^s mod p = g^(c*s) mod p
 * - Client: (g^s mod p)^c mod p = g^(s*c) mod p
 *
 * Security check: Reject trivial/invalid public values (<= 1 or >= P - 1),
 * which could otherwise force the shared secret to 0, 1, or P - 1.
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
 * Step 4 (Key Derivation): Derive a 256-bit (32-byte) session key using SHA-256.
 *
 * Why hash the shared secret?
 * Raw DH shared secrets are algebraic elements modulo p and do not have
 * uniform bit distribution. Hashing the fixed-length 256-byte big-endian
 * secret with SHA-256 produces a clean, uniform 256-bit symmetric key
 * suitable for HMAC-SHA256.
 */
export function deriveSessionKey(sharedSecret) {
  if (typeof sharedSecret !== 'bigint' || sharedSecret <= 0n || sharedSecret >= P) {
    throw new Error('Invalid shared secret');
  }
  // Convert the BigInt into a fixed 256-byte big-endian buffer so both
  // Node.js and browser Web Crypto hash the exact same byte sequence.
  const paddedHex = sharedSecret.toString(16).padStart(MODULUS_HEX_LENGTH, '0');
  const secretBytes = Buffer.from(paddedHex, 'hex');
  return crypto.createHash('sha256').update(secretBytes).digest();
}

/**
 * Helper for debugging/viva verification:
 * Returns a short, non-secret fingerprint (first 8 bytes of SHA-256(sessionKey))
 * so both client and server can verify they derived the same key without
 * ever printing or transmitting the actual session key.
 */
export function getKeyFingerprint(sessionKey) {
  const digest = crypto.createHash('sha256').update(sessionKey).digest();
  return Array.from(digest.subarray(0, 8))
    .map((b) => b.toString(16).padStart(2, '0').toUpperCase())
    .join(':');
}
