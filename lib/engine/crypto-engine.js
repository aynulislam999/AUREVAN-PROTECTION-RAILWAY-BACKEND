/**
 * AUREVAN PROTECTION — Crypto Engine
 * ------------------------------------------------------------------
 * Real, standard cryptography only. No custom algorithms.
 *
 *  - Key derivation : PBKDF2-HMAC-SHA256  (random salt, 210,000 iterations)
 *  - Encryption     : AES-256-GCM          (random 96-bit IV, 128-bit auth tag)
 *  - Integrity      : SHA-256 content hashing
 *  - Signatures     : ECDSA P-256 / SHA-256 (manifest signing & verification)
 *
 * This file is isomorphic: it runs unmodified in the browser (global
 * `crypto`) and in Node.js (`globalThis.crypto = require('node:crypto').webcrypto`).
 * It is the SAME code path used by the frontend UI and by the automated
 * tests in /tests — so what is tested is exactly what ships.
 *
 * Container format (what gets written to a ".aurevan" encrypted blob):
 *
 *   bytes[0..3]   magic        "AVP1"
 *   bytes[4]      version      0x01
 *   bytes[5..20]  salt         16 bytes, random, per-encryption
 *   bytes[21..32] iv           12 bytes, random, per-encryption
 *   bytes[33..]   ciphertext   AES-256-GCM output (includes 16-byte auth tag)
 *
 * Everything after this header is opaque authenticated ciphertext — it
 * cannot be decrypted or modified without the password, and any single
 * bit flip anywhere is detected and rejected by GCM's authentication tag.
 */

const MAGIC = new Uint8Array([0x41, 0x56, 0x50, 0x31]); // "AVP1"
const VERSION = 0x01;
const SALT_LEN = 16;
const IV_LEN = 12;
const PBKDF2_ITERATIONS = 210000;

function concatBytes(...arrs) {
  const total = arrs.reduce((n, a) => n + a.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrs) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

function u8(view) {
  return view instanceof Uint8Array ? view : new Uint8Array(view);
}

export function bytesToBase64(bytes) {
  bytes = u8(bytes);
  if (typeof Buffer !== "undefined") return Buffer.from(bytes).toString("base64");
  let binary = "";
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary);
}

export function base64ToBytes(b64) {
  if (typeof Buffer !== "undefined") return new Uint8Array(Buffer.from(b64, "base64"));
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

async function deriveKey(password, salt, usages) {
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey(
    "raw",
    enc.encode(password),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt,
      iterations: PBKDF2_ITERATIONS,
      hash: "SHA-256",
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    usages
  );
}

/**
 * Encrypt arbitrary bytes (or a UTF-8 string) with a password.
 * Returns a Uint8Array in the AVP1 container format described above.
 */
export async function encrypt(data, password) {
  if (typeof data === "string") data = new TextEncoder().encode(data);
  const salt = crypto.getRandomValues(new Uint8Array(SALT_LEN));
  const iv = crypto.getRandomValues(new Uint8Array(IV_LEN));
  const key = await deriveKey(password, salt, ["encrypt"]);
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, data)
  );
  return concatBytes(MAGIC, new Uint8Array([VERSION]), salt, iv, ciphertext);
}

/**
 * Decrypt an AVP1 container. Throws on wrong password, truncated input,
 * unknown version, or ANY tampering with the ciphertext (GCM tag check).
 */
export async function decrypt(container, password) {
  container = u8(container);
  if (container.length < MAGIC.length + 1 + SALT_LEN + IV_LEN + 16) {
    throw new Error("AUREVAN_DECRYPT_ERROR: input too short to be a valid protected payload");
  }
  for (let i = 0; i < MAGIC.length; i++) {
    if (container[i] !== MAGIC[i]) {
      throw new Error("AUREVAN_DECRYPT_ERROR: missing AVP1 magic header — not an AUREVAN protected file");
    }
  }
  const version = container[4];
  if (version !== VERSION) {
    throw new Error(`AUREVAN_DECRYPT_ERROR: unsupported container version ${version}`);
  }
  let offset = 5;
  const salt = container.slice(offset, offset + SALT_LEN);
  offset += SALT_LEN;
  const iv = container.slice(offset, offset + IV_LEN);
  offset += IV_LEN;
  const ciphertext = container.slice(offset);

  const key = await deriveKey(password, salt, ["decrypt"]);
  try {
    const plaintext = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ciphertext);
    return new Uint8Array(plaintext);
  } catch (err) {
    // AES-GCM authentication failure covers BOTH a wrong password and any
    // tampering with the ciphertext — both are surfaced the same way,
    // which is correct: we must not leak which one it was.
    throw new Error("AUREVAN_DECRYPT_ERROR: authentication failed (wrong password or tampered/corrupted data)");
  }
}

/** SHA-256 hash of bytes or a UTF-8 string. Returns lowercase hex. */
export async function sha256Hex(data) {
  if (typeof data === "string") data = new TextEncoder().encode(data);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** Generate a fresh ECDSA P-256 signing keypair (used for manifest signing). */
export async function generateSigningKeyPair() {
  const keyPair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"]
  );
  const [pub, priv] = await Promise.all([
    crypto.subtle.exportKey("jwk", keyPair.publicKey),
    crypto.subtle.exportKey("jwk", keyPair.privateKey),
  ]);
  return { publicKeyJwk: pub, privateKeyJwk: priv };
}

async function importSigningKey(jwk, usage) {
  return crypto.subtle.importKey(
    "jwk",
    jwk,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    [usage]
  );
}

/** Sign a UTF-8 string (typically a canonical JSON manifest) with a private JWK. Returns base64 signature. */
export async function signString(message, privateKeyJwk) {
  const key = await importSigningKey(privateKeyJwk, "sign");
  const sig = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    new TextEncoder().encode(message)
  );
  return bytesToBase64(sig);
}

/** Verify a signature produced by signString(). Returns true/false — never throws on a bad signature. */
export async function verifyString(message, signatureB64, publicKeyJwk) {
  try {
    const key = await importSigningKey(publicKeyJwk, "verify");
    return await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      base64ToBytes(signatureB64),
      new TextEncoder().encode(message)
    );
  } catch {
    return false;
  }
}

export const CryptoEngineInfo = Object.freeze({
  encryption: "AES-256-GCM",
  keyDerivation: `PBKDF2-HMAC-SHA256 (${PBKDF2_ITERATIONS.toLocaleString()} iterations)`,
  signature: "ECDSA P-256 / SHA-256",
  integrityHash: "SHA-256",
});
